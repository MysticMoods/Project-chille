"""Data models and schema definitions for the Threat Intelligence & Binary Inspection Service."""

from __future__ import annotations
from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import List, Dict, Any, Optional
import json


class Severity(str, Enum):
    SAFE = "SAFE"
    SUSPICIOUS = "SUSPICIOUS"
    HIGH_RISK = "HIGH_RISK"
    CRITICAL_MALICIOUS = "CRITICAL_MALICIOUS"
    SUSPICIOUS_OPAQUE = "SUSPICIOUS_OPAQUE"


class PayloadFormat(str, Enum):
    APK = "APK"
    ZIP_ARCHIVE = "ZIP_ARCHIVE"
    RAR_ARCHIVE = "RAR_ARCHIVE"
    ICS_CALENDAR = "ICS_CALENDAR"
    MOBILECONFIG = "MOBILECONFIG"
    PDF_DOCUMENT = "PDF_DOCUMENT"
    UNKNOWN_BINARY = "UNKNOWN_BINARY"


class SignatureStatus(str, Enum):
    VALID_VERIFIED = "VALID_VERIFIED"
    DEBUG_KEYSTORE = "DEBUG_KEYSTORE"
    SELF_SIGNED_UNKNOWN = "SELF_SIGNED_UNKNOWN"
    SPOOFED_MISMATCH = "SPOOFED_MISMATCH"
    UNSIGNED = "UNSIGNED"


class DeliveryVector(str, Enum):
    DRIVE_BY = "drive_by"
    DECEPTIVE = "deceptive"
    EXPLICIT = "explicit"


@dataclass
class CertInfo:
    fingerprint_sha256: Optional[str] = None
    subject_dn: Optional[str] = None
    issuer_dn: Optional[str] = None
    serial_number: Optional[str] = None
    not_before: Optional[str] = None
    not_after: Optional[str] = None
    status: SignatureStatus = SignatureStatus.UNSIGNED
    is_debug: bool = False
    scheme: str = "none"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "fingerprint_sha256": self.fingerprint_sha256,
            "subject_dn": self.subject_dn,
            "issuer_dn": self.issuer_dn,
            "serial_number": self.serial_number,
            "not_before": self.not_before,
            "not_after": self.not_after,
            "status": self.status.value if isinstance(self.status, SignatureStatus) else self.status,
            "is_debug": self.is_debug,
            "scheme": self.scheme,
        }


@dataclass
class AXMLParseResult:
    package_name: Optional[str] = None
    version_code: Optional[int] = None
    version_name: Optional[str] = None
    min_sdk_version: Optional[int] = None
    target_sdk_version: Optional[int] = None
    permissions: List[str] = field(default_factory=list)
    application_flags: Dict[str, Any] = field(default_factory=dict)
    components: Dict[str, List[str]] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ScoringBreakdown:
    base_permission_scores: Dict[str, float] = field(default_factory=dict)
    base_sum: float = 0.0
    synergies_triggered: List[Dict[str, Any]] = field(default_factory=list)
    synergy_sum: float = 0.0
    delivery_multiplier: float = 1.0
    cert_multiplier: float = 1.0
    target_sdk_penalty: float = 0.0
    flag_penalties: float = 0.0
    raw_score: float = 0.0
    final_score: int = 0
    verdict: Severity = Severity.SAFE

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["verdict"] = self.verdict.value if isinstance(self.verdict, Severity) else self.verdict
        return d


@dataclass
class ThreatAnalysisResult:
    file_name: str
    format: PayloadFormat
    mime_type: str
    file_size_bytes: int
    sha256: str
    sha1: str
    md5: str
    risk_score: float
    severity: Severity
    verdict: str
    delivery_vector: str
    file_path: Optional[str] = None
    package_metadata: Optional[Dict[str, Any]] = None
    heuristic_breakdown: Dict[str, Any] = field(default_factory=dict)
    extracted_archive_info: Optional[Dict[str, Any]] = None
    non_apk_details: Optional[Dict[str, Any]] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "file_name": self.file_name,
            "file_path": self.file_path,
            "format": self.format.value if isinstance(self.format, PayloadFormat) else self.format,
            "mime_type": self.mime_type,
            "file_size_bytes": self.file_size_bytes,
            "sha256": self.sha256,
            "sha1": self.sha1,
            "md5": self.md5,
            "risk_score": self.risk_score,
            "severity": self.severity.value if isinstance(self.severity, Severity) else self.severity,
            "verdict": self.verdict,
            "delivery_vector": self.delivery_vector,
            "package_metadata": self.package_metadata,
            "heuristic_breakdown": self.heuristic_breakdown,
            "extracted_archive_info": self.extracted_archive_info,
            "non_apk_details": self.non_apk_details,
        }

    def to_json(self, indent: Optional[int] = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, default=str)
