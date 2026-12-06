"""Website security grade. Each check is a small SecurityCheck subclass; the auditor runs them all.

Only the TLS certificate and the response headers of the site root are read. The page body is never
downloaded, and private, loopback, link-local and reserved addresses are refused at every hop.
"""
from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl
from abc import ABC, abstractmethod
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable
from urllib.parse import urljoin, urlsplit

from ..core import InputError, ProviderUnavailable
from ..core.text import registrable_domain

TIMEOUT = 5.0


def _tls_context() -> ssl.SSLContext:
    """Verify against the Mozilla CA bundle (certifi) so results match on every platform."""
    import certifi
    return ssl.create_default_context(cafile=certifi.where())
MAX_REDIRECTS = 5


@dataclass(frozen=True)
class ProbeResponse:
    status: int
    headers: dict[str, str]
    cookies: list[str]
    location: str | None
    peer_ip: str


@dataclass(frozen=True)
class CertInfo:
    valid: bool
    issuer: str
    not_after: datetime | None
    hostname_ok: bool
    error: str | None = None


@dataclass
class CheckOutcome:
    id: str
    passed: bool | None
    message_key: str
    tip_key: str
    weight: int
    evidence: dict[str, Any] = field(default_factory=dict)


@dataclass
class AuditContext:
    host: str
    domain: str
    final: ProbeResponse | None
    plain_http: ProbeResponse | None
    cert: CertInfo | None
    host_txt: list[str]
    dmarc_txt: list[str]


# ---------------------------------------------------------------- probes
class SiteProbe(ABC):
    @abstractmethod
    def fetch_head(self, url: str) -> ProbeResponse:
        """One GET; read status and headers, never the body."""

    @abstractmethod
    def certificate(self, host: str) -> CertInfo: ...


def _is_public(address: str) -> bool:
    ip = ipaddress.ip_address(address)
    return not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved
                or ip.is_unspecified)


def _system_resolve(host: str) -> list[str]:
    try:
        return sorted({info[4][0] for info in socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)})
    except socket.gaierror as exc:
        raise ProviderUnavailable("site", "dns") from exc


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """Connects to an already-checked IP while still verifying the certificate for the hostname."""

    def __init__(self, host: str, ip: str, **kw: Any) -> None:
        super().__init__(host, timeout=TIMEOUT, **kw)
        self._ip = ip

    def connect(self) -> None:
        sock = socket.create_connection((self._ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host: str, ip: str) -> None:
        super().__init__(host, timeout=TIMEOUT)
        self._ip = ip

    def connect(self) -> None:
        self.sock = socket.create_connection((self._ip, self.port), self.timeout)


class SocketSiteProbe(SiteProbe):
    def __init__(self, resolve: Callable[[str], list[str]] = _system_resolve) -> None:
        self.resolve = resolve

    def _safe_ip(self, host: str) -> str:
        addresses = self.resolve(host)
        if not addresses:
            raise ProviderUnavailable("site", "no address")
        if not all(_is_public(a) for a in addresses):
            raise InputError("err_private_address")
        return addresses[0]

    def fetch_head(self, url: str) -> ProbeResponse:
        parts = urlsplit(url)
        host = parts.hostname or ""
        ip = self._safe_ip(host)
        if parts.scheme == "https":
            conn = _PinnedHTTPSConnection(host, ip, context=_tls_context())
        else:
            conn = _PinnedHTTPConnection(host, ip)
        try:
            conn.request("GET", parts.path or "/", headers={"User-Agent": "Chawder/3.0 (+security check)",
                                                           "Accept": "text/html"})
            response = conn.getresponse()
            headers = {k.lower(): v for k, v in response.getheaders()}
            cookies = [v for k, v in response.getheaders() if k.lower() == "set-cookie"]
            return ProbeResponse(response.status, headers, cookies, response.getheader("location"), ip)
        except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
            raise ProviderUnavailable("site", type(exc).__name__) from exc
        finally:
            conn.close()  # the body is never read

    def certificate(self, host: str) -> CertInfo:
        ip = self._safe_ip(host)
        context = _tls_context()
        try:
            with socket.create_connection((ip, 443), TIMEOUT) as sock:
                with context.wrap_socket(sock, server_hostname=host) as tls:
                    cert = tls.getpeercert()
        except ssl.SSLCertVerificationError as exc:
            return CertInfo(False, "", None, exc.verify_code != 62, exc.verify_message or str(exc))
        except (OSError, ssl.SSLError) as exc:
            raise ProviderUnavailable("site", type(exc).__name__) from exc
        issuer = dict(x[0] for x in cert.get("issuer", ())).get("organizationName", "")
        not_after = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), timezone.utc)
        return CertInfo(True, issuer, not_after, True, None)


# ---------------------------------------------------------------- checks
class SecurityCheck(ABC):
    id: str = ""
    weight: int = 1

    def outcome(self, passed: bool | None, **evidence: Any) -> CheckOutcome:
        return CheckOutcome(self.id, passed, f"c_{self.id}", f"t_{self.id}", self.weight, evidence)

    @abstractmethod
    def run(self, ctx: AuditContext) -> CheckOutcome: ...


class _HeaderCheck(SecurityCheck):
    header: str = ""

    def run(self, ctx: AuditContext) -> CheckOutcome:
        if ctx.final is None:
            return self.outcome(None)
        value = ctx.final.headers.get(self.header)
        return self.outcome(self.accept(value, ctx), value=value)

    def accept(self, value: str | None, ctx: AuditContext) -> bool:
        return bool(value)


class CertificateCheck(SecurityCheck):
    id, weight = "certificate", 30

    def run(self, ctx: AuditContext) -> CheckOutcome:
        cert = ctx.cert
        if cert is None:
            return self.outcome(None)
        days = (cert.not_after - datetime.now(timezone.utc)).days if cert.not_after else None
        ok = cert.valid and cert.hostname_ok and (days is None or days >= 0)
        return self.outcome(ok, issuer=cert.issuer, days_left=days, error=cert.error)


class HttpsRedirectCheck(SecurityCheck):
    id, weight = "https_redirect", 10

    def run(self, ctx: AuditContext) -> CheckOutcome:
        resp = ctx.plain_http
        if resp is None:
            return self.outcome(None)
        ok = 300 <= resp.status < 400 and (resp.location or "").lower().startswith("https://")
        return self.outcome(ok, status=resp.status, location=resp.location)


class HstsCheck(_HeaderCheck):
    id, weight, header = "hsts", 15, "strict-transport-security"

    def accept(self, value, ctx):
        if not value:
            return False
        for part in value.split(";"):
            name, _, num = part.strip().partition("=")
            if name.lower() == "max-age":
                return num.strip().isdigit() and int(num) > 0
        return False


class CspCheck(_HeaderCheck):
    id, weight, header = "csp", 15, "content-security-policy"


class FrameOptionsCheck(SecurityCheck):
    id, weight = "frame_options", 8

    def run(self, ctx):
        if ctx.final is None:
            return self.outcome(None)
        xfo = ctx.final.headers.get("x-frame-options")
        csp = ctx.final.headers.get("content-security-policy", "")
        return self.outcome(bool(xfo) or "frame-ancestors" in csp.lower(), value=xfo)


class ContentTypeOptionsCheck(_HeaderCheck):
    id, weight, header = "content_type_options", 5, "x-content-type-options"

    def accept(self, value, ctx):
        return (value or "").strip().lower() == "nosniff"


class ReferrerPolicyCheck(_HeaderCheck):
    id, weight, header = "referrer_policy", 4, "referrer-policy"


class PermissionsPolicyCheck(_HeaderCheck):
    id, weight, header = "permissions_policy", 3, "permissions-policy"


class CookieFlagsCheck(SecurityCheck):
    id, weight = "cookie_flags", 5

    def run(self, ctx):
        if ctx.final is None:
            return self.outcome(None)
        weak = [c.split("=", 1)[0] for c in ctx.final.cookies
                if "secure" not in c.lower() or "httponly" not in c.lower()]
        return self.outcome(not weak, cookies=len(ctx.final.cookies), weak=weak[:5])


class SpfCheck(SecurityCheck):
    id, weight = "spf", 5

    def run(self, ctx):
        record = next((t for t in ctx.host_txt if t.lower().startswith("v=spf1")), None)
        return self.outcome(record is not None, record=record)


class DmarcCheck(SecurityCheck):
    id, weight = "dmarc", 10

    def run(self, ctx):
        record = next((t for t in ctx.dmarc_txt if t.lower().startswith("v=dmarc1")), None)
        policy = None
        if record:
            for part in record.split(";"):
                k, _, v = part.strip().partition("=")
                if k.lower() == "p":
                    policy = v.strip().lower()
        return self.outcome(policy in ("reject", "quarantine"), record=record, policy=policy)


DEFAULT_CHECKS: tuple[type[SecurityCheck], ...] = (
    CertificateCheck, HttpsRedirectCheck, HstsCheck, CspCheck, FrameOptionsCheck, ContentTypeOptionsCheck,
    ReferrerPolicyCheck, PermissionsPolicyCheck, CookieFlagsCheck, SpfCheck, DmarcCheck)


EMAIL_CHECKS = {"spf", "dmarc"}


def grade_for(score: int) -> str:
    for letter, floor in (("A", 90), ("B", 80), ("C", 70), ("D", 60)):
        if score >= floor:
            return letter
    return "F"


class SiteSecurityAuditor:
    def __init__(self, probe: SiteProbe, dns, checks: list[SecurityCheck] | None = None) -> None:
        self.probe = probe
        self.dns = dns
        self.checks = checks if checks is not None else [cls() for cls in DEFAULT_CHECKS]

    def _follow(self, url: str) -> tuple[ProbeResponse | None, bool]:
        response = None
        for hop in range(MAX_REDIRECTS + 1):
            response = self.probe.fetch_head(url)
            if not (300 <= response.status < 400 and response.location):
                return response, False
            if hop == MAX_REDIRECTS:
                break
            url = urljoin(url, response.location)
            if not url.lower().startswith(("http://", "https://")):
                break
        return response, True

    def _safe(self, fn, *args):
        try:
            return fn(*args)
        except ProviderUnavailable:
            return None

    def audit(self, url: str) -> dict[str, Any]:
        host = (urlsplit(url).hostname or "").lower()
        domain = registrable_domain(host)
        final, limited = (None, False)
        try:
            final, limited = self._follow(f"https://{host}/")
        except ProviderUnavailable:
            pass
        ctx = AuditContext(
            host=host, domain=domain, final=final,
            plain_http=self._safe(self.probe.fetch_head, f"http://{host}/"),
            cert=self._safe(self.probe.certificate, host),
            host_txt=self._safe(self.dns.txt, domain) or [],
            dmarc_txt=self._safe(self.dns.txt, f"_dmarc.{domain}") or [])
        outcomes = []
        for check in self.checks:
            try:
                outcomes.append(check.run(ctx))
            except Exception:  # one broken check must not sink the whole grade
                outcomes.append(check.outcome(None))
        checked = [o for o in outcomes if o.passed is not None]
        total = sum(o.weight for o in checked)
        score = round(100 * sum(o.weight for o in checked if o.passed) / total) if total else 0
        # SPF and DMARC come from DNS and still run when the website itself is down;
        # grading a site we could not reach on email records alone would be misleading.
        reachable = any(o.passed is not None for o in outcomes if o.id not in EMAIL_CHECKS)
        return {"grade": grade_for(score) if reachable else None, "score": score if reachable else None,
                "reachable": reachable, "host": host,
                "redirect_limit_reached": limited, "checks": [asdict(o) for o in outcomes]}
