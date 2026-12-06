"""Admin login: argon2id passwords, random session tokens stored only as SHA-256, and lockout."""
from __future__ import annotations

import hashlib
import secrets
from datetime import datetime, timedelta, timezone
from typing import Callable

from ..core import InputError
from ..storage.repositories import Admin, AdminRepository, LoginAttemptRepository, SessionRepository
from .password_hasher import PasswordHasher

SESSION_TTL = timedelta(hours=8)
LOCKOUT_LIMIT = 5
LOCKOUT_WINDOW = timedelta(minutes=15)
MIN_PASSWORD = 10


class InvalidCredentials(Exception):
    pass


class LoginLocked(Exception):
    pass


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


class AuthService:
    def __init__(self, admins: AdminRepository, sessions: SessionRepository, attempts: LoginAttemptRepository,
                 hasher: PasswordHasher, clock: Callable[[], datetime] = _utcnow) -> None:
        self.admins = admins
        self.sessions = sessions
        self.attempts = attempts
        self.hasher = hasher
        self.clock = clock
        self._dummy_hash = hasher.hash(secrets.token_hex(16))

    def _now(self) -> float:
        return self.clock().timestamp()

    def bootstrap(self, username: str | None, password: str | None) -> None:
        """Create the first admin from environment variables. There is no sign-up page."""
        if username and password and self.admins.count() == 0:
            self.admins.create(username.strip(), self.hasher.hash(password))

    def login(self, username: str, password: str, ip: str) -> str:
        key = f"{ip}|{(username or '').strip().lower()}"
        since = self._now() - LOCKOUT_WINDOW.total_seconds()
        if self.attempts.count_since(key, since) >= LOCKOUT_LIMIT:
            raise LoginLocked()
        found = self.admins._password_hash((username or "").strip())
        # Verify even for unknown users so both paths take the same time.
        ok = self.hasher.verify(found[1] if found else self._dummy_hash, password or "") and found is not None
        if not ok:
            self.attempts.record(key, self._now())
            raise InvalidCredentials()
        admin_id, stored = found
        self.attempts.clear(key)
        if self.hasher.needs_rehash(stored):
            self.admins.set_password_hash(admin_id, self.hasher.hash(password))
        self.admins.touch_login(admin_id)
        self.sessions.delete_expired(self._now())
        token = secrets.token_urlsafe(32)
        self.sessions.create(token_hash(token), admin_id, self._now() + SESSION_TTL.total_seconds())
        return token

    def current_admin(self, token: str | None) -> Admin | None:
        if not token:
            return None
        row = self.sessions.get(token_hash(token))
        if not row or row["expires_at"] < self._now():
            return None
        return self.admins.get(row["admin_id"])

    def logout(self, token: str | None) -> None:
        if token:
            self.sessions.delete(token_hash(token))

    def change_password(self, admin_id: int, old: str, new: str, keep_token: str | None = None) -> None:
        stored = self.admins._password_hash_by_id(admin_id)
        if not stored or not self.hasher.verify(stored, old or ""):
            raise InvalidCredentials()
        if len(new or "") < MIN_PASSWORD:
            raise InputError("err_password_weak")
        self.admins.set_password_hash(admin_id, self.hasher.hash(new))
        self.sessions.delete_for_admin(admin_id, keep=token_hash(keep_token) if keep_token else None)
