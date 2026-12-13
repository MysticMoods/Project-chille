"""Portable Document Format (.pdf) static threat evaluator.

Screens for offensive dictionary keys (/Launch, /JavaScript, /EmbeddedFiles)
and invoice phishing patterns without digital signatures per RESEARCH-02-THREAT-INTEL Section 4.3.
"""

from __future__ import annotations
import re
from typing import Dict, Any, List
from models import Severity

PDF_STRUCTURAL_INDICATORS: Dict[str, float] = {
    "/Launch": 50.0,         # Triggers local application or system command
    "/EmbeddedFiles": 45.0,  # Secondary dropper payload contained inside PDF
    "/JavaScript": 40.0,     # Embedded executable JavaScript stream
    "/JS": 40.0,             # Shorthand JavaScript stream
    "/OpenAction": 35.0,     # Automatic execution upon opening document
    "/SubmitForm": 30.0,     # Transmits form data to remote URL
    "/AA": 25.0,             # Additional Actions on page view/scroll/close
}

INVOICE_PHISHING_KEYWORDS = [
    "call support immediately",
    "toll free number",
    "invoice paid successfully",
    "refund department",
    "subscription renewed",
    "geek squad",
    "norton 360",
    "mcafee total protection",
    "paypal inc",
    "metamask security",
]

URL_REGEX = re.compile(r"https?://[a-zA-Z0-9\-._~:/?#\[\]@!$&'()*+,;=%]+", re.IGNORECASE)


def evaluate_pdf(data: bytes | str) -> Dict[str, Any]:
    """Inspect and score a PDF payload."""
    if isinstance(data, str):
        raw_bytes = data.encode("latin-1", errors="replace")
    else:
        raw_bytes = bytes(data)

    if not raw_bytes.startswith(b"%PDF-"):
        return {
            "format": "INVALID_PDF",
            "risk_score": 0.0,
            "verdict": Severity.SAFE.value,
            "error": "Missing %PDF- header magic",
        }

    # Decode text for scanning
    latin_text = raw_bytes.decode("latin-1", errors="ignore")
    lower_text = latin_text.lower()

    # Audit structural indicators
    detected_indicators: Dict[str, float] = {}
    structural_score = 0.0

    for token, weight in PDF_STRUCTURAL_INDICATORS.items():
        if token.encode("latin-1") in raw_bytes:
            detected_indicators[token] = weight
            structural_score = max(structural_score, weight)

    # Check for digital signature (/Sig or /ByteRange)
    has_signature = b"/Sig" in raw_bytes or b"/ByteRange" in raw_bytes

    # Check for invoice phishing text
    matched_phish_words = [kw for kw in INVOICE_PHISHING_KEYWORDS if kw in lower_text]
    phishing_penalty = 0.0
    if matched_phish_words and not has_signature:
        phishing_penalty = 35.0

    # Extract embedded URLs
    urls = URL_REGEX.findall(latin_text)
    embedded_urls = list(set(u.strip().rstrip(".,;)") for u in urls))
    url_penalty = min(20.0, len(embedded_urls) * 5.0)

    raw_score = structural_score + phishing_penalty + url_penalty
    final_score = max(0, min(100, round(raw_score)))

    if final_score <= 29:
        verdict = Severity.SAFE
    elif final_score <= 59:
        verdict = Severity.SUSPICIOUS
    elif final_score <= 79:
        verdict = Severity.HIGH_RISK
    else:
        verdict = Severity.CRITICAL_MALICIOUS

    return {
        "format": "PDF_DOCUMENT",
        "has_digital_signature": has_signature,
        "structural_indicators": detected_indicators,
        "matched_phishing_keywords": matched_phish_words,
        "embedded_urls": embedded_urls,
        "risk_score": float(final_score),
        "verdict": verdict.value,
        "severity": verdict,
    }
