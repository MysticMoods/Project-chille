"""Mathematical Risk Scoring Engine for Project Chille.

Implements the exact formula from RESEARCH-02-THREAT-INTEL Section 2.3:
R_APK = min(100, round((sum(w_i * p_i) + sum(Gamma_k)) * M_delivery * M_cert + Delta_targetSdk + Delta_flags))
"""

from __future__ import annotations
from typing import List, Dict, Any, Optional, Set

from models import Severity, ScoringBreakdown, SignatureStatus, DeliveryVector
from scoring.weights import (
    PERMISSION_WEIGHTS,
    DELIVERY_MULTIPLIERS,
    CERT_MULTIPLIERS,
    get_target_sdk_penalty,
    get_application_flags_penalty,
)


def normalize_permission(perm: str) -> str:
    """Normalize Android permission string by stripping prefix and uppercasing."""
    p = perm.strip()
    if p.startswith("android.permission."):
        return p[len("android.permission."):].upper()
    return p.upper()


def evaluate_apk_risk(
    permissions: List[str],
    target_sdk_version: Optional[int] = None,
    delivery_vector: str = "explicit",
    cert_status: SignatureStatus | str = SignatureStatus.UNSIGNED,
    application_flags: Optional[Dict[str, Any]] = None,
) -> ScoringBreakdown:
    """Calculate mathematical risk score (0-100) and itemized breakdown."""
    if application_flags is None:
        application_flags = {}

    norm_perms: Set[str] = {normalize_permission(p) for p in permissions}

    # 1. Base Permission Weights (w_i * p_i)
    base_scores: Dict[str, float] = {}
    base_sum = 0.0

    for perm, weight in PERMISSION_WEIGHTS.items():
        if perm in norm_perms:
            base_scores[perm] = weight
            base_sum += weight

    # 2. Toxic Synergy Functions (Gamma_k)
    synergies: List[Dict[str, Any]] = []
    synergy_sum = 0.0

    has_net = "INTERNET" in norm_perms
    has_overlay = "SYSTEM_ALERT_WINDOW" in norm_perms
    has_rcv_sms = "RECEIVE_SMS" in norm_perms
    has_rd_sms = "READ_SMS" in norm_perms
    has_snd_sms = "SEND_SMS" in norm_perms
    has_acc = "BIND_ACCESSIBILITY_SERVICE" in norm_perms
    has_inst = "REQUEST_INSTALL_PACKAGES" in norm_perms
    has_boot = "RECEIVE_BOOT_COMPLETED" in norm_perms
    has_wext = "WRITE_EXTERNAL_STORAGE" in norm_perms
    has_cont = "READ_CONTACTS" in norm_perms

    # Gamma_1: Banking Triad (+25.0)
    # Research: SYSTEM_ALERT_WINDOW + RECEIVE_SMS + INTERNET
    # Prompt: READ_SMS + RECEIVE_BOOT_COMPLETED + INTERNET
    # Trigger if network active AND SMS intercept AND (overlay OR auto-boot persistence)
    if has_net and (has_rcv_sms or has_rd_sms) and (has_overlay or has_boot):
        matched_perms = ["INTERNET"]
        if has_rcv_sms:
            matched_perms.append("RECEIVE_SMS")
        if has_rd_sms:
            matched_perms.append("READ_SMS")
        if has_overlay:
            matched_perms.append("SYSTEM_ALERT_WINDOW")
        if has_boot:
            matched_perms.append("RECEIVE_BOOT_COMPLETED")

        synergies.append({
            "name": "Banking Triad (OTP/Credential Harvesting)",
            "bonus_points": 25.0,
            "permissions": matched_perms,
            "description": "Combination of SMS interception, network transmission, and UI overlays or background persistence.",
        })
        synergy_sum += 25.0

    # Gamma_2: Autonomous RAT Quad (+30.0)
    # Research: BIND_ACCESSIBILITY_SERVICE + REQUEST_INSTALL_PACKAGES (+ overlay/net/boot)
    if has_acc and has_inst:
        matched_perms = ["BIND_ACCESSIBILITY_SERVICE", "REQUEST_INSTALL_PACKAGES"]
        if has_overlay:
            matched_perms.append("SYSTEM_ALERT_WINDOW")
        if has_net:
            matched_perms.append("INTERNET")
        if has_boot:
            matched_perms.append("RECEIVE_BOOT_COMPLETED")

        synergies.append({
            "name": "Autonomous RAT Quad (Silent Takeover & Staging)",
            "bonus_points": 30.0,
            "permissions": matched_perms,
            "description": "Accessibility service combined with package installation enables unprompted clicks and secondary malware drops.",
        })
        synergy_sum += 30.0

    # Gamma_3: Unprompted Dropper (+20.0)
    if has_inst and has_wext and has_boot:
        synergies.append({
            "name": "Unprompted Dropper / Stager",
            "bonus_points": 20.0,
            "permissions": ["REQUEST_INSTALL_PACKAGES", "WRITE_EXTERNAL_STORAGE", "RECEIVE_BOOT_COMPLETED"],
            "description": "Background boot execution with external storage writes and arbitrary package installation.",
        })
        synergy_sum += 20.0

    # Gamma_4: SMS Worm / Contact Harvester (+15.0)
    if has_cont and has_snd_sms:
        synergies.append({
            "name": "SMS Worm & Contact Harvester",
            "bonus_points": 15.0,
            "permissions": ["READ_CONTACTS", "SEND_SMS"],
            "description": "Address book exfiltration coupled with outbound background SMS transmission.",
        })
        synergy_sum += 15.0

    # 3. Multipliers
    # Normalize delivery vector
    d_vec = delivery_vector.lower()
    if d_vec in DELIVERY_MULTIPLIERS:
        m_delivery = DELIVERY_MULTIPLIERS[d_vec]
    elif "drive" in d_vec:
        m_delivery = DELIVERY_MULTIPLIERS["drive_by"]
    elif "decept" in d_vec:
        m_delivery = DELIVERY_MULTIPLIERS["deceptive"]
    else:
        m_delivery = DELIVERY_MULTIPLIERS["explicit"]

    # Normalize certificate status
    c_status = cert_status.value if isinstance(cert_status, SignatureStatus) else str(cert_status)
    m_cert = CERT_MULTIPLIERS.get(c_status, 1.00)

    # 4. Target SDK & Flags Penalties
    target_sdk_penalty = get_target_sdk_penalty(target_sdk_version)
    flags_penalty = get_application_flags_penalty(application_flags)

    # 5. Core Mathematical Formula
    subtotal = (base_sum + synergy_sum) * m_delivery * m_cert
    raw_score = subtotal + target_sdk_penalty + flags_penalty
    clamped_score = max(0, min(100, round(raw_score)))

    # 6. Verdict Threshold Classification
    if clamped_score <= 29:
        verdict = Severity.SAFE
    elif clamped_score <= 59:
        verdict = Severity.SUSPICIOUS
    elif clamped_score <= 79:
        verdict = Severity.HIGH_RISK
    else:
        verdict = Severity.CRITICAL_MALICIOUS

    return ScoringBreakdown(
        base_permission_scores=base_scores,
        base_sum=base_sum,
        synergies_triggered=synergies,
        synergy_sum=synergy_sum,
        delivery_multiplier=m_delivery,
        cert_multiplier=m_cert,
        target_sdk_penalty=target_sdk_penalty,
        flag_penalties=flags_penalty,
        raw_score=round(raw_score, 2),
        final_score=clamped_score,
        verdict=verdict,
    )
