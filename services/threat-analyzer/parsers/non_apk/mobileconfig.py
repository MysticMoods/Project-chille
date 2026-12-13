"""Apple Configuration Profile (.mobileconfig) static threat evaluator.

Detects rogue Root CA certificate injection, global proxy/VPN redirection,
and unauthorized MDM takeovers per RESEARCH-02-THREAT-INTEL Section 4.2.
"""

from __future__ import annotations
import plistlib
import re
from typing import Dict, Any, List, Optional
from models import Severity

# Critical PayloadType Severity Matrix
CRITICAL_PAYLOAD_SCORES: Dict[str, float] = {
    "com.apple.security.root": 100.0,      # Root CA injection -> MITM HTTPS interception
    "com.apple.mdm": 100.0,                # Rogue MDM -> Remote wipe & silent app install
    "com.apple.vpn.managed": 95.0,         # Remote VPN -> Traffic redirection
    "com.apple.proxy.http.global": 95.0,   # Global HTTP Proxy -> Traffic redirection
    "com.apple.security.pkcs12": 85.0,     # Injected PKCS#12 Private Keys
    "com.apple.webClip.managed": 80.0,     # Non-removable phishing home screen clip
    "com.apple.wifi.managed": 65.0,        # Insecure / auto-connecting rogue Wi-Fi
}


def unwrap_mobileconfig_plist(data: bytes) -> bytes:
    """Extract raw XML plist from either plaintext or CMS/PKCS#7 envelope."""
    # Check if raw XML
    if data.strip().startswith(b"<?xml") or data.strip().startswith(b"<!DOCTYPE") or data.strip().startswith(b"<plist"):
        return data

    # CMS Signed envelope: search for embedded XML plist slice
    plist_start = data.find(b"<?xml")
    if plist_start == -1:
        plist_start = data.find(b"<plist")

    if plist_start != -1:
        plist_end = data.rfind(b"</plist>")
        if plist_end != -1:
            return data[plist_start:plist_end + 8]

    return data


def evaluate_mobileconfig(data: bytes | str) -> Dict[str, Any]:
    """Inspect and score an Apple Configuration Profile (.mobileconfig)."""
    if isinstance(data, str):
        raw_bytes = data.encode("utf-8")
    else:
        raw_bytes = bytes(data)

    plist_bytes = unwrap_mobileconfig_plist(raw_bytes)

    try:
        plist = plistlib.loads(plist_bytes)
    except Exception as e:
        return {
            "format": "INVALID_MOBILECONFIG",
            "risk_score": 0.0,
            "verdict": Severity.SAFE.value,
            "error": f"Failed to parse property list: {e}",
        }

    if not isinstance(plist, dict):
        return {
            "format": "INVALID_MOBILECONFIG",
            "risk_score": 0.0,
            "verdict": Severity.SAFE.value,
            "error": "Root plist object is not a dictionary",
        }

    display_name = plist.get("PayloadDisplayName")
    identifier = plist.get("PayloadIdentifier")
    uuid = plist.get("PayloadUUID")
    organization = plist.get("PayloadOrganization")

    # Extract PayloadContent
    payload_content = plist.get("PayloadContent")
    if isinstance(payload_content, dict):
        payloads = [payload_content]
    elif isinstance(payload_content, list):
        payloads = [p for p in payload_content if isinstance(p, dict)]
    else:
        payloads = []

    detected_types: List[str] = []
    highest_score = 0.0
    threat_details: List[Dict[str, Any]] = []

    for p in payloads:
        ptype = str(p.get("PayloadType", ""))
        detected_types.append(ptype)

        if ptype in CRITICAL_PAYLOAD_SCORES:
            score = CRITICAL_PAYLOAD_SCORES[ptype]
            if score > highest_score:
                highest_score = score

            desc = ""
            if ptype == "com.apple.security.root":
                desc = "Installs an untrusted Root CA into device trust store, allowing full HTTPS decryption (MitM)."
            elif ptype == "com.apple.mdm":
                desc = "Enrolls device in rogue MDM server, enabling full remote wipe and silent APK/app installation."
            elif ptype in ("com.apple.vpn.managed", "com.apple.proxy.http.global"):
                desc = "Forces all network traffic to route through remote attacker-controlled proxy/VPN."
            elif ptype == "com.apple.security.pkcs12":
                desc = "Injects cryptographic identity and private keys."
            elif ptype == "com.apple.webClip.managed":
                desc = "Installs non-removable homescreen icon mimicking apps for credential harvesting."
            elif ptype == "com.apple.wifi.managed":
                desc = "Forces device to auto-connect to rogue Wi-Fi access points."

            threat_details.append({
                "payload_type": ptype,
                "score": score,
                "description": desc,
            })

    # If no recognized offensive types, check if any payload was present
    if not threat_details and payloads:
        highest_score = 25.0  # Unverified profile with unknown types

    final_score = max(0, min(100, round(highest_score)))

    # Classification
    if final_score <= 29:
        verdict = Severity.SAFE
    elif final_score <= 59:
        verdict = Severity.SUSPICIOUS
    elif final_score <= 79:
        verdict = Severity.HIGH_RISK
    else:
        verdict = Severity.CRITICAL_MALICIOUS

    return {
        "format": "MOBILECONFIG",
        "display_name": display_name,
        "identifier": identifier,
        "uuid": uuid,
        "organization": organization,
        "payload_types": detected_types,
        "threat_details": threat_details,
        "risk_score": float(final_score),
        "verdict": verdict.value,
        "severity": verdict,
    }
