"""Constants, class taxonomy, and character vocabulary for the URL Triage Classifier."""

from __future__ import annotations

CLASSES: tuple[str, ...] = (
    "benign",
    "phishing_credential",
    "malware_delivery",
    "suspicious_redirect",
)

CLASS_TO_ID: dict[str, int] = {label: idx for idx, label in enumerate(CLASSES)}
ID_TO_CLASS: dict[int, str] = {idx: label for idx, label in enumerate(CLASSES)}

# Sequence encoding constants (ASCII 32..126 -> 2..96, NON_ASCII -> 97)
MAX_URL_LEN: int = 256
PAD_ID: int = 0
UNK_ID: int = 1
NON_ASCII_ID: int = 97
VOCAB_SIZE: int = 98  # 0=PAD, 1=UNK, 2..96=printable ASCII, 97=non-ASCII

FEATURE_NAMES: tuple[str, ...] = (
    "url_len_norm",
    "host_len_norm",
    "path_len_norm",
    "query_len_norm",
    "subdomain_count_norm",
    "path_depth_norm",
    "query_param_count_norm",
    "digit_ratio",
    "alpha_ratio",
    "special_char_ratio",
    "host_digit_ratio",
    "host_hyphen_ratio",
    "url_entropy_norm",
    "host_entropy_norm",
    "is_https",
    "has_ip_host",
    "has_non_standard_port",
    "has_at_symbol",
    "has_userinfo",
    "has_punycode",
    "has_non_ascii_host",
    "has_mixed_script_host",
    "is_high_risk_tld",
    "is_shortener_domain",
    "has_executable_ext",
    "has_archive_ext",
    "has_redirect_param",
    "has_auth_token_param",
    "has_brand_keyword",
    "has_lure_keyword",
    "brand_not_etld",
    "has_double_slash_path",
)

NUM_STRUCTURAL_FEATURES: int = len(FEATURE_NAMES)

HIGH_RISK_TLDS: frozenset[str] = frozenset(
    {
        "tk",
        "ml",
        "ga",
        "cf",
        "gq",
        "xyz",
        "top",
        "buzz",
        "click",
        "link",
        "work",
        "club",
        "icu",
        "vip",
        "shop",
        "cfd",
        "sbs",
        "cyou",
        "rest",
        "monster",
        "loan",
        "win",
        "bid",
        "xin",
    }
)

URL_SHORTENERS: frozenset[str] = frozenset(
    {
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "goo.gl",
        "ow.ly",
        "is.gd",
        "buff.ly",
        "cutt.ly",
        "rb.gy",
        "shorturl.at",
        "rebrand.ly",
        "tiny.cc",
        "lnkd.in",
        "s.id",
        "v.gd",
    }
)

EXECUTABLE_EXTS: tuple[str, ...] = (
    ".apk",
    ".apks",
    ".xapk",
    ".exe",
    ".msi",
    ".bat",
    ".cmd",
    ".ps1",
    ".sh",
    ".elf",
    ".dmg",
    ".pkg",
    ".scr",
    ".jar",
    ".vbs",
    ".hta",
)

ARCHIVE_EXTS: tuple[str, ...] = (
    ".zip",
    ".rar",
    ".7z",
    ".tar",
    ".gz",
    ".tgz",
    ".iso",
    ".img",
)

REDIRECT_PARAM_KEYS: frozenset[str] = frozenset(
    {
        "redirect",
        "redirect_uri",
        "redirect_url",
        "next",
        "url",
        "target",
        "dest",
        "destination",
        "redir",
        "return",
        "return_to",
        "returnto",
        "continue",
        "goto",
        "out",
        "link",
        "forward",
        "u",
    }
)

AUTH_TOKEN_PARAM_KEYS: frozenset[str] = frozenset(
    {
        "token",
        "access_token",
        "id_token",
        "auth",
        "code",
        "otp",
        "uid",
        "session",
        "session_id",
        "sig",
        "signature",
        "state",
        "nonce",
        "verify_token",
    }
)

BRAND_KEYWORDS: tuple[str, ...] = (
    "paypal",
    "google",
    "apple",
    "microsoft",
    "amazon",
    "netflix",
    "whatsapp",
    "instagram",
    "facebook",
    "telegram",
    "binance",
    "coinbase",
    "metamask",
    "sbi",
    "hdfc",
    "icici",
    "axisbank",
    "paytm",
    "phonepe",
    "gpay",
    "chase",
    "wellsfargo",
    "bankofamerica",
    "citibank",
    "fedex",
    "dhl",
    "usps",
    "ups",
)

LURE_KEYWORDS: tuple[str, ...] = (
    "login",
    "signin",
    "verify",
    "verification",
    "kyc",
    "update",
    "secure",
    "security",
    "account",
    "suspend",
    "suspended",
    "urgent",
    "confirm",
    "wallet",
    "reward",
    "cashback",
    "bonus",
    "claim",
    "prize",
    "password",
    "otp",
    "invoice",
    "billing",
    "unlock",
)
