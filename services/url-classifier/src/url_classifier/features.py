"""Deterministic URL tokenization and 32-dim structural feature extraction."""

from __future__ import annotations

import ipaddress
import math
import re
import unicodedata
from dataclasses import dataclass
from urllib.parse import parse_qsl, urlsplit

import tldextract

from .constants import (
    ARCHIVE_EXTS,
    AUTH_TOKEN_PARAM_KEYS,
    BRAND_KEYWORDS,
    EXECUTABLE_EXTS,
    HIGH_RISK_TLDS,
    LURE_KEYWORDS,
    MAX_URL_LEN,
    NON_ASCII_ID,
    NUM_STRUCTURAL_FEATURES,
    PAD_ID,
    REDIRECT_PARAM_KEYS,
    UNK_ID,
    URL_SHORTENERS,
)

# Offline-safe tldextract instance using bundled PSL snapshot (no network calls)
_TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())

_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")

_CONFUSABLE_TRANS = str.maketrans(
    {
        "\u0430": "a",  # Cyrillic а
        "\u0435": "e",  # Cyrillic е
        "\u043e": "o",  # Cyrillic о
        "\u0440": "p",  # Cyrillic р
        "\u0441": "c",  # Cyrillic с
        "\u0456": "i",  # Cyrillic і
        "\u0445": "x",  # Cyrillic х
        "\u0443": "y",  # Cyrillic у
        "\u0455": "s",  # Cyrillic ѕ
        "\u0458": "j",  # Cyrillic ј
        "\u03b1": "a",  # Greek α
        "\u03bf": "o",  # Greek ο
        "\u03c1": "p",  # Greek ρ
        "\u03b5": "e",  # Greek ε
        "\u03ba": "k",  # Greek κ
    }
)


def fold_confusables(text: str) -> str:
    """Fold common Cyrillic/Greek lookalike characters into ASCII skeletons."""
    return text.translate(_CONFUSABLE_TRANS)


@dataclass(frozen=True)
class EncodedUrl:
    """Encoded sequence + structural feature vector + human-readable signals."""

    char_ids: list[int]
    structural: list[float]
    signals: list[str]
    etld_plus_one: str
    normalized_url: str


def shannon_entropy(text: str) -> float:
    """Compute base-2 Shannon entropy of a string."""
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(text)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy


def _normalize_raw_url(raw_url: str) -> str:
    trimmed = raw_url.strip()
    if not _SCHEME_RE.match(trimmed):
        return f"http://{trimmed}"
    return trimmed


def encode_url_chars(url: str, max_len: int = MAX_URL_LEN) -> list[int]:
    """Encode URL characters into fixed-length integer IDs."""
    ids = [PAD_ID] * max_len
    limit = min(len(url), max_len)
    for i in range(limit):
        code = ord(url[i])
        if 32 <= code <= 126:
            ids[i] = code - 30  # 32 -> 2 .. 126 -> 96
        elif code > 126:
            ids[i] = NON_ASCII_ID
        else:
            ids[i] = UNK_ID
    return ids


def _detect_mixed_script(host: str) -> bool:
    """Return True if host mixes Latin with non-Latin scripts (e.g., Cyrillic homographs)."""
    scripts: set[str] = set()
    for ch in host:
        if not ch.isalpha():
            continue
        name = unicodedata.name(ch, "")
        if "CYRILLIC" in name:
            scripts.add("CYRILLIC")
        elif "GREEK" in name:
            scripts.add("GREEK")
        elif "LATIN" in name:
            scripts.add("LATIN")
        elif ord(ch) > 127:
            scripts.add("OTHER")
    return len(scripts) > 1 or ("CYRILLIC" in scripts) or ("GREEK" in scripts)


def _is_ip_literal(host: str) -> bool:
    if not host:
        return False
    clean = host.strip("[]")
    try:
        ipaddress.ip_address(clean)
        return True
    except ValueError:
        return False


def extract_etld_plus_one(raw_url: str) -> str:
    """Extract eTLD+1 for domain-disjoint dataset splitting."""
    norm = _normalize_raw_url(raw_url)
    try:
        parts = urlsplit(norm)
        host = (parts.hostname or "").lower().rstrip(".")
    except ValueError:
        return ""
    if not host:
        return ""
    if _is_ip_literal(host):
        return host
    ext = _TLD_EXTRACTOR(host)
    if ext.domain and ext.suffix:
        return f"{ext.domain}.{ext.suffix}"
    return host


def extract_url_features(raw_url: str) -> EncodedUrl:
    """Extract char IDs, 32-dim structural float vector, and human-readable signals."""
    norm_url = _normalize_raw_url(raw_url)
    try:
        parts = urlsplit(norm_url)
        scheme = (parts.scheme or "http").lower()
        host = (parts.hostname or "").lower().rstrip(".")
        port = parts.port
        has_userinfo = bool(parts.username or parts.password)
        path = parts.path or "/"
        query = parts.query or ""
    except ValueError:
        scheme = "http"
        host = ""
        port = None
        has_userinfo = False
        path = "/"
        query = ""

    ext = _TLD_EXTRACTOR(host) if host and not _is_ip_literal(host) else None
    etld_plus_one = (
        f"{ext.domain}.{ext.suffix}" if ext and ext.domain and ext.suffix else host
    )
    suffix = ext.suffix.lower() if ext and ext.suffix else ""
    tld = suffix.split(".")[-1] if suffix else ""
    subdomain_count = (
        len([s for s in ext.subdomain.split(".") if s])
        if ext and ext.subdomain
        else 0
    )

    url_len = len(norm_url)
    host_len = len(host)
    path_len = len(path)
    query_len = len(query)

    path_segments = [seg for seg in path.split("/") if seg]
    query_pairs = parse_qsl(query, keep_blank_values=True) if query else []

    digits = sum(1 for c in norm_url if c.isdigit())
    alphas = sum(1 for c in norm_url if c.isalpha())
    specials = sum(1 for c in norm_url if not c.isalnum())
    host_digits = sum(1 for c in host if c.isdigit())
    host_hyphens = host.count("-")

    denom_url = max(url_len, 1)
    denom_host = max(host_len, 1)

    is_https = 1.0 if scheme == "https" else 0.0
    has_ip_host = 1.0 if _is_ip_literal(host) else 0.0
    has_non_std_port = (
        1.0
        if (
            port is not None
            and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443))
        )
        else 0.0
    )
    has_at_symbol = 1.0 if "@" in norm_url else 0.0
    has_userinfo_f = 1.0 if has_userinfo else 0.0
    has_punycode = 1.0 if ("xn--" in host) else 0.0
    has_non_ascii_host = 1.0 if any(ord(c) > 127 for c in host) else 0.0
    has_mixed_script = 1.0 if _detect_mixed_script(host) else 0.0
    is_high_risk_tld = 1.0 if tld in HIGH_RISK_TLDS else 0.0
    is_shortener = 1.0 if etld_plus_one in URL_SHORTENERS else 0.0

    lower_path = path.lower()
    lower_url = norm_url.lower()
    folded_url = fold_confusables(lower_url)
    has_exec_ext = 1.0 if any(lower_path.endswith(e) or f"{e}?" in lower_url for e in EXECUTABLE_EXTS) else 0.0
    has_arch_ext = 1.0 if any(lower_path.endswith(e) or f"{e}?" in lower_url for e in ARCHIVE_EXTS) else 0.0

    q_keys = {k.lower() for k, _ in query_pairs}
    q_vals = [v.lower() for _, v in query_pairs]
    has_redirect_param = 1.0 if (
        bool(q_keys & REDIRECT_PARAM_KEYS)
        or any(v.startswith(("http://", "https://", "//", "intent://")) for v in q_vals)
    ) else 0.0
    has_auth_param = 1.0 if bool(q_keys & AUTH_TOKEN_PARAM_KEYS) else 0.0

    matched_brands = [b for b in BRAND_KEYWORDS if b in folded_url]
    has_brand = 1.0 if matched_brands else 0.0
    # Brand appears in URL (or via homograph) while raw eTLD+1 is not that canonical ASCII brand
    etld_root = ext.domain.lower() if ext and ext.domain else host
    brand_not_etld = (
        1.0
        if (
            matched_brands
            and (has_non_ascii_host or has_punycode or not any(b == etld_root for b in matched_brands))
        )
        else 0.0
    )

    has_lure = 1.0 if any(kw in lower_url for kw in LURE_KEYWORDS) else 0.0
    has_double_slash_path = 1.0 if "//" in path else 0.0

    structural: list[float] = [
        min(url_len / 256.0, 2.0),
        min(host_len / 64.0, 2.0),
        min(path_len / 128.0, 2.0),
        min(query_len / 128.0, 2.0),
        min(subdomain_count / 5.0, 2.0),
        min(len(path_segments) / 8.0, 2.0),
        min(len(query_pairs) / 10.0, 2.0),
        digits / denom_url,
        alphas / denom_url,
        specials / denom_url,
        host_digits / denom_host,
        host_hyphens / denom_host,
        min(shannon_entropy(norm_url) / 6.0, 1.5),
        min(shannon_entropy(host) / 5.0, 1.5),
        is_https,
        has_ip_host,
        has_non_std_port,
        has_at_symbol,
        has_userinfo_f,
        has_punycode,
        has_non_ascii_host,
        has_mixed_script,
        is_high_risk_tld,
        is_shortener,
        has_exec_ext,
        has_arch_ext,
        has_redirect_param,
        has_auth_param,
        has_brand,
        has_lure,
        brand_not_etld,
        has_double_slash_path,
    ]
    assert len(structural) == NUM_STRUCTURAL_FEATURES

    signals: list[str] = []
    if has_mixed_script or has_punycode or has_non_ascii_host:
        signals.append("IDN/homograph or punycode domain encoding")
    if has_ip_host:
        signals.append("Raw IP address used as hostname")
    if has_userinfo_f or has_at_symbol:
        signals.append("Userinfo/@ obfuscation in URL authority")
    if brand_not_etld:
        signals.append(f"Brand keyword ({matched_brands[0]}) outside registered domain ({etld_plus_one})")
    if is_high_risk_tld:
        signals.append(f"High-abuse TLD (.{tld})")
    if is_shortener:
        signals.append(f"URL shortener domain ({etld_plus_one})")
    if has_exec_ext:
        signals.append("Direct executable/APK payload path")
    if has_arch_ext:
        signals.append("Archive payload path")
    if has_redirect_param:
        signals.append("Open-redirect query parameter present")
    if has_auth_param:
        signals.append("Sensitive auth/session token parameter present")
    if subdomain_count >= 3:
        signals.append(f"Deep subdomain nesting ({subdomain_count} levels)")
    if has_lure and not signals:
        signals.append("Credential/action lure keywords in URL")

    char_ids = encode_url_chars(norm_url[:MAX_URL_LEN])
    return EncodedUrl(
        char_ids=char_ids,
        structural=structural,
        signals=signals,
        etld_plus_one=etld_plus_one,
        normalized_url=norm_url,
    )
