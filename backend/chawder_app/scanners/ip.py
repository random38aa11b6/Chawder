"""IpScanner: where an IP address is, who runs it, what it exposes, and whether it is on a blocklist."""
from __future__ import annotations

import ipaddress
import re
from collections.abc import Mapping
from typing import Any

from ..core import Finding, InputError, ProviderUnavailable, ScanResult, Scanner, Severity, Verdict

RISKY_PORTS = {21: "FTP", 23: "Telnet", 445: "SMB", 1433: "MSSQL", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
               5900: "VNC", 6379: "Redis", 9200: "Elasticsearch", 27017: "MongoDB"}
_HOSTNAME = re.compile(r"^(?=.{1,253}$)([a-z0-9-]{1,63}\.)+[a-z]{2,63}$", re.IGNORECASE)


class IpScanner(Scanner):
    kind = "ip"

    def __init__(self, geo, internetdb, blocklist, rdap, dns) -> None:
        self.geo = geo
        self.internetdb = internetdb
        self.blocklist = blocklist
        self.rdap = rdap
        self.dns = dns

    def _resolve_query(self, query: str) -> tuple[str, str | None]:
        query = query.strip().strip("[]")
        try:
            return str(ipaddress.ip_address(query)), None
        except ValueError:
            pass
        host = re.sub(r"^https?://", "", query, flags=re.IGNORECASE).split("/")[0].split(":")[0].lower()
        if not _HOSTNAME.match(host) or re.fullmatch(r"[\d.]+", host):
            raise InputError("err_bad_ip")
        try:
            answers = self.dns.resolve(host, "A") or self.dns.resolve(host, "AAAA")
        except ProviderUnavailable as exc:
            raise InputError("err_bad_ip") from exc
        if not answers:
            raise InputError("err_bad_ip")
        return answers[0], host

    @staticmethod
    def _is_private(ip: str) -> bool:
        address = ipaddress.ip_address(ip)
        return not address.is_global

    def scan(self, request: Mapping[str, Any]) -> ScanResult:
        ip, resolved_from = self._resolve_query(str(request.get("query") or ""))
        result = ScanResult(self.kind, ip, Verdict.NO_THREATS_DETECTED)
        result.add_pivot("ip", ip)
        result.details.update(ip=ip, version=ipaddress.ip_address(ip).version, resolved_from=resolved_from,
                              country=None, city=None, isp=None, asn=None, network_name=None, lat=None, lon=None,
                              ports=[], vulns=[], tags=[], hostnames=[])
        if resolved_from:
            result.add_pivot("host", resolved_from)
        if self._is_private(ip):
            result.findings.append(Finding.of("private_address", Severity.INFO))
            return result

        self._step(result, "blocklist", lambda: self._blocklist(result, ip))
        self._step(result, "geo", lambda: self._geo(result, ip))
        self._step(result, "rdap", lambda: self._network(result, ip))
        self._step(result, "internetdb", lambda: self._exposure(result, ip))
        if result.has_severity(Severity.HIGH):
            result.verdict = Verdict.SUSPICIOUS
        elif {"blocklist", "internetdb"} <= set(result.checks_failed):
            result.verdict = Verdict.INCOMPLETE
        return result

    @staticmethod
    def _step(result: ScanResult, name: str, fn) -> None:
        result.checks_run.append(name)
        try:
            fn()
        except ProviderUnavailable:
            result.checks_failed.append(name)

    def _blocklist(self, result: ScanResult, ip: str) -> None:
        if self.blocklist.contains(ip):
            result.findings.append(Finding.of("blocklisted_ip", Severity.HIGH, list="FireHOL level1"))

    def _geo(self, result: ScanResult, ip: str) -> None:
        info = self.geo.lookup(ip)
        if not info:
            return
        result.details.update(country=info.country, city=info.city, isp=info.isp, asn=info.asn, lat=info.lat,
                              lon=info.lon)
        if info.proxy:
            result.findings.append(Finding.of("proxy_or_vpn", Severity.INFO))
        if info.hosting:
            result.findings.append(Finding.of("hosting_provider", Severity.INFO, isp=info.isp))

    def _network(self, result: ScanResult, ip: str) -> None:
        net = self.rdap.ip(ip)
        if net:
            result.details["network_name"] = net.name
            result.details["asn"] = result.details["asn"] or net.asn
            result.details["country"] = result.details["country"] or net.country

    def _exposure(self, result: ScanResult, ip: str) -> None:
        data = self.internetdb.lookup(ip) or {}
        ports = sorted(int(p) for p in data.get("ports", []))
        vulns = list(data.get("vulns", []))
        result.details.update(ports=ports, vulns=vulns[:50], tags=data.get("tags", []),
                              hostnames=data.get("hostnames", [])[:20])
        for port in ports:
            if port in RISKY_PORTS:
                result.findings.append(Finding.of("risky_port", Severity.MEDIUM, port=port, service=RISKY_PORTS[port]))
        if vulns:
            result.findings.append(Finding.of("known_cves", Severity.MEDIUM, count=len(vulns), sample=vulns[:5]))

    def describe_visitor(self, ip: str) -> dict[str, Any]:
        """For the home page's "what this website knows about you". Never saved or logged."""
        info: dict[str, Any] = {"ip": ip, "country": None, "city": None, "isp": None, "asn": None,
                                "proxy": None, "hosting": None, "lat": None, "lon": None}
        try:
            if not ip or self._is_private(ip):
                return info
        except ValueError:
            return info
        try:
            geo = self.geo.lookup(ip)
        except ProviderUnavailable:
            geo = None
        if geo:
            info.update(country=geo.country, city=geo.city, isp=geo.isp, asn=geo.asn, proxy=geo.proxy,
                        hosting=geo.hosting, lat=geo.lat, lon=geo.lon)
        return info
