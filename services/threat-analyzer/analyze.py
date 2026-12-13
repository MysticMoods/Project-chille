#!/usr/bin/env python3
"""Project Chille: Threat Intelligence & Binary Inspection Service.

Provides a unified programmatic API and CLI for static analysis,
password-protected archive decryption, AXML manifest decoding,
non-APK mobile payload evaluation, and mathematical risk scoring.
"""

from __future__ import annotations
import sys
import os
import io
import json
import argparse
import hashlib
from typing import Dict, Any, Optional, List, Tuple

# Ensure threat-analyzer package directory is in sys.path
package_dir = os.path.dirname(os.path.abspath(__file__))
if package_dir not in sys.path:
    sys.path.insert(0, package_dir)

from models import (
    Severity,
    PayloadFormat,
    ThreatAnalysisResult,
    SignatureStatus,
    DeliveryVector,
)
from parsers.axml import parse_axml
from parsers.apk import inspect_apk, compute_hashes
from parsers.archive import inspect_archive, scrape_passwords_from_dom
from parsers.non_apk.ics import evaluate_ics
from parsers.non_apk.mobileconfig import evaluate_mobileconfig
from parsers.non_apk.pdf import evaluate_pdf
from scoring.engine import evaluate_apk_risk


def detect_payload_format(data: bytes, filename: Optional[str] = None) -> Tuple[PayloadFormat, str]:
    """Detect file format and MIME type from magic bytes and filename extension."""
    fname_lower = (filename or "").lower()

    if fname_lower.endswith(".apk"):
        return PayloadFormat.APK, "application/vnd.android.package-archive"
    if fname_lower.endswith(".mobileconfig"):
        return PayloadFormat.MOBILECONFIG, "application/x-apple-aspen-config"
    if fname_lower.endswith(".ics"):
        return PayloadFormat.ICS_CALENDAR, "text/calendar"
    if fname_lower.endswith(".pdf"):
        return PayloadFormat.PDF_DOCUMENT, "application/pdf"
    if fname_lower.endswith(".zip"):
        return PayloadFormat.ZIP_ARCHIVE, "application/zip"

    # Magic byte sniffing
    if data.startswith(b"PK\x03\x04"):
        # Check if contains AndroidManifest.xml -> APK
        if b"AndroidManifest.xml" in data:
            return PayloadFormat.APK, "application/vnd.android.package-archive"
        return PayloadFormat.ZIP_ARCHIVE, "application/zip"

    if data.startswith(b"%PDF-"):
        return PayloadFormat.PDF_DOCUMENT, "application/pdf"

    if b"BEGIN:VCALENDAR" in data[:1024]:
        return PayloadFormat.ICS_CALENDAR, "text/calendar"

    if data.strip().startswith(b"<?xml") and b"<plist" in data[:2048]:
        return PayloadFormat.MOBILECONFIG, "application/x-apple-aspen-config"

    # Check DER/CMS signed envelope for mobileconfig
    if data.startswith(b"\x30\x82") and b"com.apple." in data:
        return PayloadFormat.MOBILECONFIG, "application/x-apple-aspen-config"

    return PayloadFormat.UNKNOWN_BINARY, "application/octet-stream"


def analyze_payload(
    data: bytes | io.BytesIO | str,
    filename: Optional[str] = None,
    delivery_vector: str = "explicit",
    dom_content: Optional[str | List[str]] = None,
    target_sdk_override: Optional[int] = None,
) -> ThreatAnalysisResult:
    """Analyze file or byte buffer and generate structured ThreatAnalysisResult."""
    file_path: Optional[str] = None
    if isinstance(data, str):
        file_path = os.path.abspath(data)
        if not filename:
            filename = os.path.basename(file_path)
        with open(file_path, "rb") as f:
            raw_bytes = f.read()
    elif isinstance(data, io.BytesIO):
        raw_bytes = data.getvalue()
        if not filename:
            filename = "buffer.bin"
    elif isinstance(data, bytes):
        raw_bytes = data
        if not filename:
            filename = "buffer.bin"
    else:
        raw_bytes = bytes(data)
        if not filename:
            filename = "buffer.bin"

    file_size = len(raw_bytes)
    hashes_dict = compute_hashes(raw_bytes)
    detected_format, mime_type = detect_payload_format(raw_bytes, filename)

    package_metadata: Optional[Dict[str, Any]] = None
    heuristic_breakdown: Dict[str, Any] = {}
    extracted_archive_info: Optional[Dict[str, Any]] = None
    non_apk_details: Optional[Dict[str, Any]] = None

    risk_score = 0.0
    verdict_str = Severity.SAFE.value
    severity_enum = Severity.SAFE

    # Vector 1: Android Application Package (.apk)
    if detected_format == PayloadFormat.APK:
        try:
            apk_info = inspect_apk(raw_bytes)
            manifest = apk_info["manifest"]
            cert_info = apk_info["cert_info"]

            target_sdk = target_sdk_override if target_sdk_override is not None else manifest.target_sdk_version

            scoring = evaluate_apk_risk(
                permissions=manifest.permissions,
                target_sdk_version=target_sdk,
                delivery_vector=delivery_vector,
                cert_status=cert_info.status,
                application_flags=manifest.application_flags,
            )

            risk_score = float(scoring.final_score)
            verdict_str = scoring.verdict.value
            severity_enum = scoring.verdict
            heuristic_breakdown = scoring.to_dict()

            package_metadata = {
                "package_name": manifest.package_name,
                "version_code": manifest.version_code,
                "version_name": manifest.version_name,
                "target_sdk_version": manifest.target_sdk_version,
                "min_sdk_version": manifest.min_sdk_version,
                "permissions": manifest.permissions,
                "application_flags": manifest.application_flags,
                "components": manifest.components,
                "cert_fingerprint_sha256": cert_info.fingerprint_sha256,
                "cert_subject_dn": cert_info.subject_dn,
                "cert_status": cert_info.status.value if isinstance(cert_info.status, SignatureStatus) else str(cert_info.status),
                "cert_scheme": cert_info.scheme,
                "classes_dex_count": apk_info["classes_dex_count"],
                "has_native_libraries": apk_info["has_native_libraries"],
            }
        except Exception as e:
            risk_score = 40.0
            verdict_str = Severity.SUSPICIOUS.value
            severity_enum = Severity.SUSPICIOUS
            heuristic_breakdown = {"error": f"Failed to inspect APK archive: {e}"}

    # Vector 2: Encrypted or Plain ZIP Archive (.zip)
    elif detected_format == PayloadFormat.ZIP_ARCHIVE:
        arc_res = inspect_archive(raw_bytes, dom_content=dom_content)
        extracted_archive_info = arc_res.to_dict()

        if arc_res.is_zip_bomb:
            risk_score = 100.0
            verdict_str = Severity.CRITICAL_MALICIOUS.value
            severity_enum = Severity.CRITICAL_MALICIOUS
            heuristic_breakdown = {
                "threat_type": "COMPRESSION_BOMB",
                "details": arc_res.error_message,
                "compression_ratio": arc_res.compression_ratio,
            }
        elif arc_res.extracted_apk_bytes:
            # We found and decrypted an embedded APK!
            apk_bytes = arc_res.extracted_apk_bytes
            apk_info = inspect_apk(apk_bytes)
            manifest = apk_info["manifest"]
            cert_info = apk_info["cert_info"]

            target_sdk = target_sdk_override if target_sdk_override is not None else manifest.target_sdk_version

            scoring = evaluate_apk_risk(
                permissions=manifest.permissions,
                target_sdk_version=target_sdk,
                delivery_vector=delivery_vector,
                cert_status=cert_info.status,
                application_flags=manifest.application_flags,
            )

            risk_score = float(scoring.final_score)
            verdict_str = scoring.verdict.value
            severity_enum = scoring.verdict
            heuristic_breakdown = scoring.to_dict()
            heuristic_breakdown["shielded_in_encrypted_archive"] = True
            heuristic_breakdown["password_used"] = arc_res.password_used

            package_metadata = {
                "package_name": manifest.package_name,
                "version_code": manifest.version_code,
                "version_name": manifest.version_name,
                "target_sdk_version": manifest.target_sdk_version,
                "min_sdk_version": manifest.min_sdk_version,
                "permissions": manifest.permissions,
                "application_flags": manifest.application_flags,
                "cert_fingerprint_sha256": cert_info.fingerprint_sha256,
                "cert_status": cert_info.status.value if isinstance(cert_info.status, SignatureStatus) else str(cert_info.status),
                "cert_scheme": cert_info.scheme,
            }
        elif arc_res.is_encrypted and not arc_res.decrypted_successfully:
            # Password-protected archive with unknown password
            risk_score = 55.0
            verdict_str = Severity.SUSPICIOUS.value
            severity_enum = Severity.SUSPICIOUS
            heuristic_breakdown = {
                "threat_type": "OPAQUE_ENCRYPTED_ARCHIVE",
                "details": "Encrypted archive payload could not be unlocked with candidate passwords",
            }
        else:
            risk_score = 10.0
            verdict_str = Severity.SAFE.value
            severity_enum = Severity.SAFE
            heuristic_breakdown = {"entries": arc_res.entry_names}

    # Vector 3: Apple Configuration Profile (.mobileconfig)
    elif detected_format == PayloadFormat.MOBILECONFIG:
        eval_res = evaluate_mobileconfig(raw_bytes)
        non_apk_details = eval_res
        risk_score = eval_res["risk_score"]
        verdict_str = eval_res["verdict"]
        severity_enum = eval_res["severity"]
        heuristic_breakdown = {
            "threat_details": eval_res.get("threat_details", []),
            "payload_types": eval_res.get("payload_types", []),
        }

    # Vector 4: iCalendar Spam (.ics)
    elif detected_format == PayloadFormat.ICS_CALENDAR:
        eval_res = evaluate_ics(raw_bytes)
        non_apk_details = eval_res
        risk_score = eval_res["risk_score"]
        verdict_str = eval_res["verdict"]
        severity_enum = eval_res["severity"]
        heuristic_breakdown = eval_res.get("scoring_breakdown", {})

    # Vector 5: Portable Document Format (.pdf)
    elif detected_format == PayloadFormat.PDF_DOCUMENT:
        eval_res = evaluate_pdf(raw_bytes)
        non_apk_details = eval_res
        risk_score = eval_res["risk_score"]
        verdict_str = eval_res["verdict"]
        severity_enum = eval_res["severity"]
        heuristic_breakdown = {
            "structural_indicators": eval_res.get("structural_indicators", {}),
            "matched_phishing_keywords": eval_res.get("matched_phishing_keywords", []),
            "has_digital_signature": eval_res.get("has_digital_signature", False),
        }

    else:
        risk_score = 0.0
        verdict_str = Severity.SAFE.value
        severity_enum = Severity.SAFE

    return ThreatAnalysisResult(
        file_name=filename,
        file_path=file_path,
        format=detected_format,
        mime_type=mime_type,
        file_size_bytes=file_size,
        sha256=hashes_dict["sha256"],
        sha1=hashes_dict["sha1"],
        md5=hashes_dict["md5"],
        risk_score=risk_score,
        severity=severity_enum,
        verdict=verdict_str,
        delivery_vector=delivery_vector,
        package_metadata=package_metadata,
        heuristic_breakdown=heuristic_breakdown,
        extracted_archive_info=extracted_archive_info,
        non_apk_details=non_apk_details,
    )


def main() -> None:
    """CLI entrypoint."""
    parser = argparse.ArgumentParser(
        description="Project Chille: Mobile Threat Intelligence & Binary Inspection CLI",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("file_path", help="Path to file to inspect (.apk, .zip, .mobileconfig, .ics, .pdf)")
    parser.add_argument(
        "--delivery",
        choices=["drive_by", "deceptive", "explicit"],
        default="explicit",
        help="Contextual delivery vector (default: explicit; drive_by triggers 1.45x multiplier)",
    )
    parser.add_argument(
        "--dom-text",
        dest="dom_text",
        default=None,
        help="Rendered DOM text or HTML from download page for archive password scraping",
    )
    parser.add_argument(
        "--target-sdk",
        dest="target_sdk",
        type=int,
        default=None,
        help="Override target SDK version for evaluation",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        default=True,
        help="Output result as JSON (default: True)",
    )
    parser.add_argument(
        "--pretty",
        action="store_true",
        default=True,
        help="Pretty-print JSON output with indentation",
    )
    parser.add_argument(
        "--fail-on-threat",
        action="store_true",
        help="Exit with return code 2 if verdict is HIGH_RISK or CRITICAL_MALICIOUS",
    )

    args = parser.parse_args()

    if not os.path.exists(args.file_path):
        print(f"Error: File not found: {args.file_path}", file=sys.stderr)
        sys.exit(1)

    result = analyze_payload(
        data=args.file_path,
        delivery_vector=args.delivery,
        dom_content=args.dom_text,
        target_sdk_override=args.target_sdk,
    )

    indent = 2 if args.pretty else None
    print(result.to_json(indent=indent))

    if args.fail_on_threat and result.severity in (Severity.HIGH_RISK, Severity.CRITICAL_MALICIOUS):
        sys.exit(2)
    sys.exit(0)


if __name__ == "__main__":
    main()
