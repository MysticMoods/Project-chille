"""Weight tables, synergy rules, and threshold constants for Project Chille scoring engine.

Based on Research Document RESEARCH-02-THREAT-INTEL Section 2.
"""

from typing import Dict, Any

# Individual Base Permission Weights (w_i)
PERMISSION_WEIGHTS: Dict[str, float] = {
    "BIND_ACCESSIBILITY_SERVICE": 35.0,
    "SYSTEM_ALERT_WINDOW": 18.0,
    "RECEIVE_SMS": 20.0,
    "READ_SMS": 16.0,
    "SEND_SMS": 15.0,
    "REQUEST_INSTALL_PACKAGES": 22.0,
    "RECEIVE_BOOT_COMPLETED": 8.0,
    "RECORD_AUDIO": 12.0,
    "ACCESS_FINE_LOCATION": 8.0,
    "READ_CONTACTS": 10.0,
    "WRITE_EXTERNAL_STORAGE": 6.0,
    "BIND_DEVICE_ADMIN": 25.0,
    "RECEIVE_MMS": 10.0,
    "CAMERA": 8.0,
    "FOREGROUND_SERVICE": 4.0,
    "WAKE_LOCK": 2.0,
    "READ_EXTERNAL_STORAGE": 4.0,
    "INTERNET": 0.0,  # Zero base weight, acts as multiplier/catalyst in toxic synergies
}

# Delivery Vector Multipliers (M_delivery)
DELIVERY_MULTIPLIERS: Dict[str, float] = {
    "drive_by": 1.45,
    "deceptive": 1.25,
    "explicit": 1.00,
}

# Certificate Reputation Multipliers (M_cert)
CERT_MULTIPLIERS: Dict[str, float] = {
    "SPOOFED_MISMATCH": 1.50,
    "DEBUG_KEYSTORE": 1.35,
    "SELF_SIGNED_UNKNOWN": 1.15,
    "VALID_VERIFIED": 0.50,
    "UNSIGNED": 1.00,
}

# Target SDK Evasion Adjustment (Delta_targetSdk)
def get_target_sdk_penalty(target_sdk: int | None) -> float:
    """Return penalty for apps targeting obsolete Android SDK levels."""
    if target_sdk is None:
        return 0.0
    if target_sdk < 23:
        return 20.0
    if target_sdk < 29:
        return 12.0
    return 0.0


# Application Security Flags Penalties
def get_application_flags_penalty(flags: Dict[str, Any]) -> float:
    """Return penalty for dangerous application manifest flags."""
    penalty = 0.0
    if flags.get("debuggable") is True:
        penalty += 10.0
    if flags.get("usesCleartextTraffic") is True:
        penalty += 5.0
    return penalty


# Verdict Score Thresholds
VERDICT_THRESHOLDS = (
    (29, "SAFE"),
    (59, "SUSPICIOUS"),
    (79, "HIGH_RISK"),
    (100, "CRITICAL_MALICIOUS"),
)
