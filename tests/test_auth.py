import hashlib
from datetime import datetime, timedelta, timezone

import pytest

from chawder_app.auth.auth_service import AuthService, InvalidCredentials, LoginLocked
from chawder_app.auth.password_hasher import PasswordHasher
from chawder_app.core import InputError
from chawder_app.storage.repositories import AdminRepository, LoginAttemptRepository, SessionRepository


class Clock:
    def __init__(self):
        self.now = datetime(2026, 12, 6, 12, 0, tzinfo=timezone.utc)

    def __call__(self):
        return self.now


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def auth(db, clock):
    service = AuthService(AdminRepository(db), SessionRepository(db), LoginAttemptRepository(db),
                          PasswordHasher(), clock=clock)
    service.bootstrap("admin", "correct horse battery")
    return service


def test_bootstrap_creates_once(db, auth):
    auth.bootstrap("someone", "another long password")
    assert AdminRepository(db).count() == 1


def test_bootstrap_skips_without_credentials(db, clock):
    service = AuthService(AdminRepository(db), SessionRepository(db), LoginAttemptRepository(db), PasswordHasher(), clock=clock)
    service.bootstrap("", None)
    assert AdminRepository(db).count() == 0


def test_login_success_returns_token_and_hash_stored(db, auth):
    token = auth.login("admin", "correct horse battery", "1.2.3.4")
    stored = db.query("SELECT token_hash FROM sessions")
    assert len(stored) == 1 and stored[0]["token_hash"] != token
    assert stored[0]["token_hash"] == hashlib.sha256(token.encode()).hexdigest()
    assert auth.current_admin(token).username == "admin"


def test_username_case_insensitive(auth):
    assert auth.login("ADMIN", "correct horse battery", "1.2.3.4")


def test_wrong_password_invalid(auth):
    with pytest.raises(InvalidCredentials):
        auth.login("admin", "wrong", "1.2.3.4")
    with pytest.raises(InvalidCredentials):
        auth.login("nobody", "wrong", "1.2.3.4")


def test_lockout_after_five(auth, clock):
    for _ in range(5):
        with pytest.raises(InvalidCredentials):
            auth.login("admin", "wrong", "1.2.3.4")
    with pytest.raises(LoginLocked):
        auth.login("admin", "correct horse battery", "1.2.3.4")
    assert auth.login("admin", "correct horse battery", "5.6.7.8")  # another IP is not locked
    clock.now += timedelta(minutes=16)
    assert auth.login("admin", "correct horse battery", "1.2.3.4")


def test_expired_session_rejected(auth, clock):
    token = auth.login("admin", "correct horse battery", "1.2.3.4")
    clock.now += timedelta(hours=8, minutes=1)
    assert auth.current_admin(token) is None
    assert auth.current_admin(None) is None and auth.current_admin("garbage") is None


def test_logout_invalidates(auth):
    token = auth.login("admin", "correct horse battery", "1.2.3.4")
    auth.logout(token)
    assert auth.current_admin(token) is None


def test_change_password_requires_old_and_min_length(auth):
    token = auth.login("admin", "correct horse battery", "1.2.3.4")
    other = auth.login("admin", "correct horse battery", "1.2.3.4")
    admin = auth.current_admin(token)
    with pytest.raises(InvalidCredentials):
        auth.change_password(admin.id, "wrong old", "a brand new password", keep_token=token)
    with pytest.raises(InputError) as err:
        auth.change_password(admin.id, "correct horse battery", "short", keep_token=token)
    assert err.value.message_key == "err_password_weak"
    auth.change_password(admin.id, "correct horse battery", "a brand new password", keep_token=token)
    assert auth.current_admin(other) is None and auth.current_admin(token) is not None
    assert auth.login("admin", "a brand new password", "1.2.3.4")


def test_hash_is_argon2id(db, auth):
    row = db.query_one("SELECT password_hash FROM admins")
    assert row["password_hash"].startswith("$argon2id$")
    assert "password_hash" not in vars(AdminRepository(db).get(1))
