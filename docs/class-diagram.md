# Class diagram

The Python back end (`backend/chawder_app`). Small value objects such as `Finding`, `ScanResult`, `VtReport` and `GeoInfo` are left out to keep the diagram readable.

```mermaid
classDiagram
    direction LR

    class Scanner {
        <<abstract>>
        +kind: str
        +scan(request) ScanResult
    }
    class ScannerRegistry {
        +register(scanner)
        +get(kind) Scanner
    }
    class UrlScanner
    class QrScanner
    class FileScanner
    class HiddenDataInspector
    class IpScanner
    Scanner <|-- UrlScanner
    Scanner <|-- QrScanner
    Scanner <|-- FileScanner
    Scanner <|-- HiddenDataInspector
    Scanner <|-- IpScanner
    ScannerRegistry o-- Scanner
    QrScanner *-- UrlScanner

    class ReputationSource {
        <<abstract>>
        +check(url, host) ReputationHit
    }
    ReputationSource <|-- PhishingDomainList
    ReputationSource <|-- OpenPhishFeed
    ReputationSource <|-- SafeBrowsing
    ReputationSource <|-- VirusTotalUrlSource
    UrlScanner o-- ReputationSource
    UrlScanner --> TopSites
    UrlScanner --> RdapClient
    UrlScanner --> DohResolver
    UrlScanner *-- SiteSecurityAuditor

    class SiteSecurityAuditor {
        +audit(url) dict
    }
    class SiteProbe {
        <<abstract>>
        +fetch_head(url) ProbeResponse
        +certificate(host) CertInfo
    }
    SiteProbe <|-- SocketSiteProbe
    SiteSecurityAuditor --> SiteProbe
    class SecurityCheck {
        <<abstract>>
        +id: str
        +weight: int
        +run(ctx) CheckOutcome
    }
    SiteSecurityAuditor o-- SecurityCheck
    SecurityCheck <|-- _HeaderCheck
    SecurityCheck <|-- CertificateCheck
    SecurityCheck <|-- HttpsRedirectCheck
    SecurityCheck <|-- FrameOptionsCheck
    SecurityCheck <|-- CookieFlagsCheck
    SecurityCheck <|-- SpfCheck
    SecurityCheck <|-- DmarcCheck
    _HeaderCheck <|-- HstsCheck
    _HeaderCheck <|-- CspCheck
    _HeaderCheck <|-- ContentTypeOptionsCheck
    _HeaderCheck <|-- ReferrerPolicyCheck
    _HeaderCheck <|-- PermissionsPolicyCheck

    class AntivirusEngine {
        <<abstract>>
        +lookup(sha256) VtReport
        +submit(name, data) str
        +poll(analysis_id)
    }
    AntivirusEngine <|-- VirusTotalEngine
    VirusTotalEngine --> VirusTotalClient
    FileScanner --> AntivirusEngine
    FileScanner --> CirclHashLookup
    HiddenDataInspector *-- LsbCodec
    IpScanner --> IpGeo
    IpScanner --> InternetDb
    IpScanner --> IpBlocklist

    class PasswordAlgorithm {
        <<abstract>>
        +name: str
        +family: str
        +process(password) AlgorithmOutput
        #_compute(password)
    }
    PasswordAlgorithm <|-- _Digest
    _Digest <|-- Md5
    _Digest <|-- Sha1
    _Digest <|-- Sha256
    PasswordAlgorithm <|-- Pbkdf2
    PasswordAlgorithm <|-- Bcrypt
    PasswordAlgorithm <|-- Scrypt
    PasswordAlgorithm <|-- Argon2id
    PasswordAlgorithm <|-- _Aead
    _Aead <|-- AesGcm
    _Aead <|-- ChaCha20Poly1305
    PasswordLab o-- PasswordAlgorithm

    class LanguageModel {
        <<abstract>>
        +generate(system, contents) str
    }
    LanguageModel <|-- GeminiModel
    ExplanationAssistant --> LanguageModel
    ExplanationAssistant --> TemplateExplainer
    ExplanationAssistant --> Redactor
    ExplanationAssistant --> AiUsageRepository

    class Database {
        <<abstract>>
        +execute(sql, params)
        +query(sql, params) list
        +migrate()
    }
    Database <|-- SqliteDatabase
    Database <|-- PostgresDatabase
    ScanRepository --> Database
    CacheRepository --> Database
    FaceRepository --> Database
    AdminRepository --> Database
    SessionRepository --> Database
    LoginAttemptRepository --> Database
    IncidentStateRepository --> Database
    AiUsageRepository --> Database

    FaceService --> FaceRepository
    FaceService *-- FaceMatcher
    AuthService --> AdminRepository
    AuthService --> SessionRepository
    AuthService --> LoginAttemptRepository
    AuthService *-- PasswordHasher
    IncidentService --> ScanRepository
    IncidentService --> IncidentStateRepository
    IncidentService --> ScannerRegistry
    LiveThreatMap --> OpenPhishFeed
    LiveThreatMap --> IpGeo

    class Container {
        +assemble(...)$ Container
        +build(settings)$ Container
        +health() dict
    }
    Container *-- ScannerRegistry
    Container *-- PasswordLab
    Container *-- FaceService
    Container *-- AuthService
    Container *-- ExplanationAssistant
    Container *-- IncidentService
    Container *-- LiveThreatMap
    Container --> Settings
```
