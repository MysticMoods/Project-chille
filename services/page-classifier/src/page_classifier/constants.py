"""Constants, intent taxonomy, and DOM structural feature schema for Stage 2."""

from __future__ import annotations

BASE_MODEL_NAME: str = "sentence-transformers/all-MiniLM-L6-v2"
MAX_SEQ_LEN: int = 192

PAGE_CLASSES: tuple[str, ...] = (
    "benign_content",
    "credential_phishing",
    "malware_apk_lure",
    "financial_or_support_scam",
)

PAGE_CLASS_TO_ID: dict[str, int] = {c: i for i, c in enumerate(PAGE_CLASSES)}
ID_TO_PAGE_CLASS: dict[int, str] = {i: c for i, c in enumerate(PAGE_CLASSES)}

DOM_FEATURE_NAMES: tuple[str, ...] = (
    "has_password_input",
    "has_otp_or_pin_input",
    "has_payment_or_upi_input",
    "external_form_action",
    "form_count_norm",
    "input_count_norm",
    "hidden_iframe_norm",
    "redirect_depth_norm",
    "has_apk_or_exe_lure",
    "has_urgency_lure",
    "has_financial_scam_lure",
    "has_credential_lure",
    "brand_domain_mismatch",
    "is_https",
    "has_ip_host",
    "is_high_risk_tld",
    "text_len_norm",
    "has_copyright_notice",
)

NUM_DOM_FEATURES: int = len(DOM_FEATURE_NAMES)

HIGH_RISK_TLDS: frozenset[str] = frozenset(
    {
        "tk", "ml", "ga", "cf", "gq", "xyz", "top", "buzz", "click", "link",
        "work", "club", "icu", "vip", "shop", "cfd", "sbs", "cyou", "rest",
        "monster", "loan", "win", "bid", "xin",
    }
)

BRAND_KEYWORDS: tuple[str, ...] = (
    "paypal", "google", "apple", "microsoft", "amazon", "netflix", "whatsapp",
    "instagram", "facebook", "telegram", "binance", "coinbase", "metamask",
    "sbi", "hdfc", "icici", "axisbank", "paytm", "phonepe", "gpay", "chase",
    "wellsfargo", "bankofamerica", "citibank", "fedex", "dhl", "usps", "ups",
)

OTP_HINTS: tuple[str, ...] = ("otp", "pin", "passcode", "mfa", "2fa", "cvv", "mpin")
PAYMENT_HINTS: tuple[str, ...] = (
    "upi", "card", "cardnumber", "iban", "routing", "account_number",
    "seed phrase", "recovery phrase", "mnemonic", "private key", "wallet",
)
APK_LURE_HINTS: tuple[str, ...] = (
    ".apk", ".xapk", ".exe", "install app", "install update", "download apk",
    "security patch", "critical update", "system update", "enable unknown sources",
)
URGENCY_HINTS: tuple[str, ...] = (
    "urgent", "immediately", "suspended", "blocked", "deactivated", "locked",
    "expires today", "within 24 hours", "final warning", "action required",
    "kyc expired", "verify now",
)
FINANCIAL_SCAM_HINTS: tuple[str, ...] = (
    "claim reward", "cashback", "won a prize", "lottery", "refund",
    "bonus", "gift card", "double your", "airdrop", "support helpline",
    "toll free", "customer care", "pay rs", "upi://", "intent://pay",
)
CREDENTIAL_HINTS: tuple[str, ...] = (
    "sign in", "log in", "password", "verify account", "confirm identity",
    "update kyc", "pan card", "aadhaar", "ssn", "social security",
)
