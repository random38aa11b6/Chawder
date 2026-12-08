"""UrlScanner: checks a link's reputation and structure. It never opens the link."""
from __future__ import annotations

import ipaddress
from collections.abc import Mapping
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout
from urllib.parse import urlsplit

from ..core import Finding, InputError, ProviderUnavailable, ScanResult, Scanner, Severity, Verdict
from ..core.text import (SKELETON, has_bidi_controls, homoglyph_reason, normalize_url_input,
                         registrable_domain)
from ..providers.reputation import ReputationHit, ReputationSource

if TYPE_CHECKING:
    from .site_security import SiteSecurityAuditor

BRANDS = ("paypal", "google", "microsoft", "apple", "facebook", "instagram", "whatsapp", "netflix", "amazon",
          "outlook", "office365", "icloud", "telegram", "binance", "dhl", "fedex", "fib", "asiacell", "korek",
          "zain", "fastpay", "visa", "mastercard")
POPULAR_RANK = 50_000
# Besides the hand-made brand list, the names of the most visited sites are guarded against one-letter
# copies (youtude.com, youtbue.com). Only the close-copy rules apply to these, not "contains the name".
COPY_GUARD_TOP = 1_000
COPY_GUARD_MIN_LEN = 6
NEW_DOMAIN_DAYS = 30


def _edit_distance_one(a: str, b: str) -> bool:
    if abs(len(a) - len(b)) > 1 or a == b:
        return False
    if len(a) == len(b):
        diff = [i for i, (x, y) in enumerate(zip(a, b)) if x != y]
        return len(diff) == 1 or (len(diff) == 2 and diff[1] == diff[0] + 1
                                  and a[diff[0]] == b[diff[1]] and a[diff[1]] == b[diff[0]])  # swapped pair
    short, long_ = sorted((a, b), key=len)
    return any(long_[:i] + long_[i + 1:] == short for i in range(len(long_)))


# Shared worker threads. A scan must finish well inside the 60 s function limit, so slow
# outside calls run side by side and the site audit gets a hard deadline.
_POOL = ThreadPoolExecutor(max_workers=16, thread_name_prefix="chawder-scan")
AUDIT_TIMEOUT = 15.0


class UrlScanner(Scanner):
    kind = "url"

    def __init__(self, sources: list[ReputationSource], top_sites, rdap, dns,
                 auditor: "SiteSecurityAuditor | None" = None, brands: tuple[str, ...] = BRANDS,
                 audit_timeout: float = AUDIT_TIMEOUT) -> None:
        self.sources = sources
        self.top_sites = top_sites
        self.rdap = rdap
        self.dns = dns
        self.auditor = auditor
        self.brands = brands
        self.audit_timeout = audit_timeout
        top = getattr(top_sites, "top", None)
        ranked = top(POPULAR_RANK) if top else []
        names = {d.split(".")[0] for d in ranked[:COPY_GUARD_TOP]}
        self.popular_names = tuple(sorted(n for n in names if len(n) >= COPY_GUARD_MIN_LEN and n.isalpha()
                                          and n not in brands))
        # a name that is itself well known (google.hk, mail.dk) is a real site on another ending, not a copy
        self.known_names = frozenset(d.split(".")[0] for d in ranked)

    def scan(self, request: Mapping[str, Any]) -> ScanResult:
        return self.scan_url(str(request.get("url", "")), audit=bool(request.get("audit", True)))

    # -- the pipeline -------------------------------------------------------
    def scan_url(self, raw: str, *, audit: bool = True) -> ScanResult:
        bidi = has_bidi_controls(raw)
        url = normalize_url_input(raw)
        try:
            parts = urlsplit(url)
            host = (parts.hostname or "").strip(".")
            port = f":{parts.port}" if parts.port else ""
        except ValueError:  # bad port such as :99999 or :abc, or an unclosed [ipv6 bracket
            raise InputError("err_no_url") from None
        if not host:
            raise InputError("err_no_url")
        unicode_host = self._unicode(host)
        is_ip = self._is_ip(host)
        domain = host if is_ip else registrable_domain(unicode_host)
        clean_url = f"{parts.scheme.lower()}://{self._ascii(host)}{port}{parts.path or '/'}" + \
                    (f"?{parts.query}" if parts.query else "") + (f"#{parts.fragment}" if parts.fragment else "")

        result = ScanResult(kind=self.kind, target=clean_url, verdict=Verdict.NO_THREATS_DETECTED)
        result.details.update(url=clean_url, unicode_host=unicode_host, registrable_domain=domain,
                              parts=self._parts(parts, unicode_host, domain, is_ip),
                              homoglyph_positions=[], rank=None, domain_created=None, registrar=None,
                              resolves=None, site_security=None)
        result.add_pivot("url", clean_url)
        result.add_pivot("host", unicode_host)
        result.add_pivot("domain", domain)

        self._structure(result, raw_had_bidi=bidi, host=host, unicode_host=unicode_host, parts=parts,
                        domain=domain, is_ip=is_ip)
        # The slow lookups (domain registration, DNS) start at once and run side by side with the blocklists;
        # the website checkup starts as soon as no blocklist has flagged the link, so a known phishing site is
        # never contacted. The results are still applied in the same order as before.
        registration = _POOL.submit(self.rdap.domain, domain) if not is_ip else None
        resolved = _POOL.submit(self.dns.resolve, self._ascii(host), "A") if not is_ip else None
        hits = self._reputation(result, clean_url, unicode_host)
        future = _POOL.submit(self.auditor.audit, clean_url) if audit and self.auditor and not hits else None
        if not is_ip:
            self._popularity(result, domain)
            self._registration(result, domain, registration)
            self._dns(result, host, resolved)
        else:
            result.add_pivot("ip", host)
        result.verdict = self._decide(result, hits)
        if future and not result.verdict.is_threat:
            try:
                result.details["site_security"] = future.result(timeout=self.audit_timeout)
                result.checks_run.append("site_security")
            except (ProviderUnavailable, InputError, OSError, FutureTimeout):
                result.checks_failed.append("site_security")  # a slow site is left to finish on its own
        return result

    # -- steps --------------------------------------------------------------
    @staticmethod
    def _unicode(host: str) -> str:
        labels = []
        for label in host.lower().split("."):
            if label.startswith("xn--"):
                try:
                    label = label.encode("ascii").decode("idna")
                except UnicodeError:
                    pass
            labels.append(label)
        return ".".join(labels)

    @staticmethod
    def _ascii(host: str) -> str:
        host = host.lower()
        if host.isascii():
            return host
        try:
            return host.encode("idna").decode("ascii")
        except UnicodeError:
            return host

    @staticmethod
    def _is_ip(host: str) -> bool:
        try:
            ipaddress.ip_address(host.strip("[]"))
            return True
        except ValueError:
            return False

    @staticmethod
    def _parts(parts, unicode_host: str, domain: str, is_ip: bool) -> list[dict[str, str]]:
        out = [{"label": "protocol", "text": f"{parts.scheme.lower()}://"}]
        if not is_ip and unicode_host != domain and unicode_host.endswith("." + domain):
            out.append({"label": "subdomain", "text": unicode_host[: -len(domain) - 1]})
        out.append({"label": "domain", "text": unicode_host if is_ip else domain})
        if parts.path and parts.path != "/":
            out.append({"label": "path", "text": parts.path})
        if parts.query:
            out.append({"label": "query", "text": "?" + parts.query})
        return out

    def _structure(self, result: ScanResult, *, raw_had_bidi: bool, host: str, unicode_host: str, parts,
                   domain: str, is_ip: bool) -> None:
        add = result.findings.append
        if raw_had_bidi:
            add(Finding.of("bidi_control", Severity.HIGH))
        if "@" in (parts.netloc or ""):
            add(Finding.of("userinfo_at", Severity.HIGH, shown=parts.netloc.split("@")[0]))
        if is_ip:
            add(Finding.of("ip_host", Severity.MEDIUM, ip=host))
            return
        if any(label.startswith("xn--") for label in host.split(".")):
            add(Finding.of("punycode", Severity.MEDIUM, ascii=host, unicode=unicode_host))
        reason = homoglyph_reason(unicode_host)
        if reason:
            positions = [i for i, c in enumerate(unicode_host) if c.isalpha() and not c.isascii()]
            result.details["homoglyph_positions"] = positions
            add(Finding.of("homoglyph", Severity.HIGH, reason=reason,
                           looks_like=unicode_host.translate(SKELETON)))
        if len(unicode_host.split(".")) > 4:
            add(Finding.of("many_subdomains", Severity.MEDIUM, labels=len(unicode_host.split("."))))
        brand = self._brand_lookalike(unicode_host, domain)
        if brand:
            add(Finding.of("brand_lookalike", Severity.HIGH, brand=brand, real_domain=domain))

    def _brand_lookalike(self, unicode_host: str, domain: str) -> str | None:
        main = domain.split(".")[0]
        skeleton = main.translate(SKELETON)
        rank = self.top_sites.rank(domain)
        if rank is not None and rank <= POPULAR_RANK:
            return None
        sub = unicode_host[: -len(domain)].translate(SKELETON) if unicode_host.endswith(domain) else ""
        for brand in self.brands:
            if skeleton == brand and main != brand:
                return brand  # e.g. pаypal with a Cyrillic letter
            if brand in sub.replace("-", ".").split(".") or (len(brand) >= 5 and brand in skeleton
                                                               and skeleton != brand):
                return brand  # paypal.evil.co, paypal-secure.co
            if len(brand) >= 5 and _edit_distance_one(skeleton, brand):
                return brand  # paypa1, gooogle
        for name in () if main in self.known_names else self.popular_names:
            if (skeleton == name and main != name) or _edit_distance_one(skeleton, name):
                return name  # youtude, youtbue, yоutube with a Cyrillic о
        return None

    def _reputation(self, result: ScanResult, url: str, host: str) -> list[ReputationHit]:
        hits = []
        sources = [s for s in self.sources if s.enabled]
        futures = [_POOL.submit(s.check, url, host) for s in sources]  # asked at the same time
        for source, future in zip(sources, futures):
            result.checks_run.append(source.name)
            try:
                hit = future.result()
            except ProviderUnavailable:
                result.checks_failed.append(source.name)
                continue
            if hit:
                hits.append(hit)
                code = "vt_detections" if hit.source == "virustotal" else "blocklisted"
                severity = Severity.MEDIUM if hit.category == "suspicious" else Severity.CRITICAL
                result.findings.append(Finding.of(code, severity, source=hit.source, category=hit.category,
                                                  detail=hit.detail))
        return hits

    def _popularity(self, result: ScanResult, domain: str) -> None:
        rank = self.top_sites.rank(domain)
        result.details["rank"] = rank
        if rank is not None and rank <= POPULAR_RANK:
            result.findings.append(Finding.of("popular_site", Severity.INFO, rank=rank))

    def _registration(self, result: ScanResult, domain: str, pending=None) -> None:
        result.checks_run.append("rdap")
        try:
            info = pending.result() if pending else self.rdap.domain(domain)
        except ProviderUnavailable:
            result.checks_failed.append("rdap")
            return
        if not info:
            return
        result.details["registrar"] = info.registrar
        if info.created:
            created = info.created if info.created.tzinfo else info.created.replace(tzinfo=timezone.utc)
            result.details["domain_created"] = created.date().isoformat()
            age = (datetime.now(timezone.utc) - created).days
            if age < NEW_DOMAIN_DAYS:
                result.findings.append(Finding.of("new_domain", Severity.MEDIUM, days=age))

    def _dns(self, result: ScanResult, host: str, pending=None) -> None:
        result.checks_run.append("dns")
        try:
            addresses = pending.result() if pending else self.dns.resolve(self._ascii(host), "A")
        except ProviderUnavailable:
            result.checks_failed.append("dns")
            return
        result.details["resolves"] = bool(addresses)
        for ip in addresses[:4]:
            result.add_pivot("ip", ip)
        if not addresses:
            result.findings.append(Finding.of("does_not_resolve", Severity.MEDIUM))

    def _decide(self, result: ScanResult, hits: list[ReputationHit]) -> Verdict:
        if any(h.category == "malware" for h in hits):
            return Verdict.KNOWN_MALWARE
        if any(h.category == "phishing" for h in hits):
            return Verdict.KNOWN_PHISHING
        if result.has_severity(Severity.HIGH) or any(h.category == "suspicious" for h in hits):
            return Verdict.SUSPICIOUS
        ran = [s.name for s in self.sources if s.enabled]
        failed = [n for n in result.checks_failed if n in ran]
        if ran and len(failed) * 2 > len(ran):
            return Verdict.INCOMPLETE
        return Verdict.NO_THREATS_DETECTED
