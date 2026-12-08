"""Builds every object the API needs, once per warm function instance (composition root)."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..ai import ExplanationAssistant, Redactor, TemplateExplainer
from ..auth.auth_service import AuthService
from ..auth.password_hasher import PasswordHasher
from ..config import Settings, make_database
from ..faces.face_service import FaceMatcher, FaceService
from ..incidents import IncidentService
from ..live import LiveThreatMap
from ..password_lab.lab import PasswordLab
from ..providers.circl import CirclHashLookup
from ..providers.doh import DohResolver
from ..providers.gemini import GeminiModel, LanguageModel
from ..providers.http import HttpClient
from ..providers.ip_intel import InternetDb, IpBlocklist, IpGeo
from ..providers.rdap import RdapClient
from ..providers.reputation import OpenPhishFeed, PhishingArmyCount, PhishingDomainList, SafeBrowsing, TopSites, VirusTotalUrlSource
from ..providers.virustotal import VirusTotalClient
from ..scanners.file import AntivirusEngine, FileScanner, VirusTotalEngine
from ..scanners.hidden_data import HiddenDataInspector
from ..scanners.ip import IpScanner
from ..scanners.qr import QrScanner
from ..scanners.registry import ScannerRegistry
from ..scanners.site_security import SiteSecurityAuditor, SocketSiteProbe
from ..scanners.url import UrlScanner
from ..storage.database import Database
from ..storage.repositories import (AdminRepository, AiUsageRepository, CacheRepository, FaceRepository,
                                    IncidentStateRepository, LoginAttemptRepository, ScanRepository,
                                    SessionRepository)

REPO_ROOT = Path(__file__).resolve().parents[3]


def _repo_path(value: str) -> Path:
    path = Path(value)
    return path if path.is_absolute() else REPO_ROOT / path


def _locales_dir(settings: Settings) -> Path:
    if settings.locales_dir:
        return _repo_path(settings.locales_dir)
    built = REPO_ROOT / "dist" / "locales"
    return built if built.is_dir() else REPO_ROOT / "src" / "locales"


@dataclass
class Container:
    settings: Settings
    db: Database
    scans: ScanRepository
    registry: ScannerRegistry
    file_scanner: FileScanner
    hidden: HiddenDataInspector
    ip_scanner: IpScanner
    password_lab: PasswordLab
    faces: FaceRepository
    face_service: FaceService
    auth: AuthService
    assistant: ExplanationAssistant
    incidents: IncidentService
    live: LiveThreatMap

    @classmethod
    def assemble(cls, settings: Settings, db: Database, *, url_scanner: Any, file_engine: AntivirusEngine,
                 known_good: Any, ip_scanner: IpScanner, model: LanguageModel | None, live: LiveThreatMap,
                 explainer: TemplateExplainer) -> "Container":
        """Wires the object graph from already-built providers; tests pass doubles here."""
        db.migrate()
        scans = ScanRepository(db)
        file_scanner = FileScanner(file_engine, known_good)
        hidden = HiddenDataInspector()
        registry = ScannerRegistry()
        for scanner in (url_scanner, QrScanner(url_scanner), file_scanner, hidden, ip_scanner):
            registry.register(scanner)
        faces = FaceRepository(db)
        auth = AuthService(AdminRepository(db), SessionRepository(db), LoginAttemptRepository(db), PasswordHasher())
        auth.bootstrap(settings.admin_username, settings.admin_password)
        assistant = ExplanationAssistant(model, explainer, Redactor(), AiUsageRepository(db))
        return cls(settings=settings, db=db, scans=scans, registry=registry, file_scanner=file_scanner,
                   hidden=hidden, ip_scanner=ip_scanner, password_lab=PasswordLab(), faces=faces,
                   face_service=FaceService(faces, FaceMatcher(settings.face_threshold)), auth=auth,
                   assistant=assistant, incidents=IncidentService(scans, IncidentStateRepository(db), registry),
                   live=live)

    @classmethod
    def build(cls, settings: Settings) -> "Container":
        """The real thing: live providers, keys from the environment."""
        db = make_database(settings)
        cache = CacheRepository(db)
        http = HttpClient(timeout=6.0, name="chawder")
        data = _repo_path(settings.data_dir)
        dns = DohResolver(http, cache)
        rdap = RdapClient(http, cache)
        geo = IpGeo(http, cache)
        vt = VirusTotalClient(HttpClient(timeout=20.0, name="virustotal"), settings.virustotal_key, cache)
        feed = OpenPhishFeed(http, cache)
        sources = [PhishingDomainList(str(data / "phish-domains.txt")), feed,
                   SafeBrowsing(http, settings.safe_browsing_key), VirusTotalUrlSource(vt)]
        auditor = SiteSecurityAuditor(SocketSiteProbe(), dns)
        url_scanner = UrlScanner(sources, TopSites(str(data / "top-sites.txt")), rdap, dns, auditor=auditor)
        ip_scanner = IpScanner(geo, InternetDb(http, cache), IpBlocklist(str(data / "firehol_level1.netset")),
                               rdap, dns)
        model = (GeminiModel(HttpClient(timeout=20.0, name="gemini"), settings.gemini_api_key, settings.gemini_model)
                 if settings.gemini_api_key else None)
        return cls.assemble(settings, db, url_scanner=url_scanner, file_engine=VirusTotalEngine(vt),
                            known_good=CirclHashLookup(http), ip_scanner=ip_scanner, model=model,
                            live=LiveThreatMap(feed, dns, geo, cache, tally=PhishingArmyCount(http, cache)),
                            explainer=TemplateExplainer.from_dir(_locales_dir(settings)))

    def health(self) -> dict[str, Any]:
        return {"ok": True, "database": self.db.name, "ai": self.assistant.model is not None,
                "virustotal": bool(self.settings.virustotal_key)}
