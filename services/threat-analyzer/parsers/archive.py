"""Encrypted archive password scraper and in-memory safe unpacker.

Extracts candidate passwords from DOM text/HTML strings using multi-lingual
heuristics, attempts in-memory decryption, enforces strict anti-zip-bomb
safeguards, and extracts APK binaries for static inspection.
"""

from __future__ import annotations
import re
import io
import zipfile
from dataclasses import dataclass, field
from typing import List, Dict, Any, Optional, Set, Tuple

# Anti-Zip-Bomb Resource Limits (RESEARCH-02-THREAT-INTEL Section 3.3.2)
MAX_INFLATED_SIZE_BYTES = 50 * 1024 * 1024  # 50 MB
MAX_COMPRESSION_RATIO = 100.0                # 100:1 max ratio
MAX_ENTRY_COUNT = 128                        # Max 128 files in archive
MAX_RECURSION_DEPTH = 2                      # Max nested archive depth

# Multi-Lingual DOM Password Scraping Regex Patterns
DOM_PASSWORD_PATTERNS = [
    # Pattern 1: Explicit multi-lingual delimiter with optional copula (is, es, ist, est, etc.)
    re.compile(
        r"(?i)(?:password|pass|pwd|code|key|extract(?:\s+code)?|"
        r"пароль(?:\s+к\s+архиву|\s+для\s+распаковки)?|код|"
        r"contraseña(?:\s+del\s+archivo)?|clave|código(?:\s+de\s+extracción)?|"
        r"senha(?:\s+do\s+arquivo)?|código(?:\s+para\s+descompactar)?|"
        r"passwort|archiv-passwort|kennwort|entsperrcode|"
        r"mot\s+de\s+passe(?:\s+de\s+l['’\s]?archive)?|code\s+d['’\s]?accès|"
        r"解压密码|提取码|解密密码|密码|"
        r"mật\s*khẩu|pass\s+giải\s+nén|mã\s+mở\s+khóa)"
        r"(?:\s+(?:is|es|ist|est))?\s*[:=：-]\s*[\"'`]?"
        r"([A-Za-z0-9@#$%^&*!_\-+]{2,32})[\"'`]?(?:\s|$|<|\.|\,)",
        re.UNICODE,
    ),
    # Pattern 1b: Copula without colon ("password is secret123", "contraseña es clave999", "passwort ist depass555")
    re.compile(
        r"(?i)(?:password|pass|pwd|code|key|extract(?:\s+code)?|"
        r"пароль|код|contraseña|clave|senha|passwort|kennwort|mot\s+de\s+passe)"
        r"\s+(?:is|es|ist|est)\s+[\"'`]?"
        r"([A-Za-z0-9@#$%^&*!_\-+]{2,32})[\"'`]?(?:\s|$|<|\.|\,)",
        re.UNICODE,
    ),
    # Pattern 2: Action indicator with password ("unzip with 1234", "extract with 'key'")
    re.compile(
        r"(?i)(?:unzip|extract|archive|open|file)\s+with\s+[\"'`]?([A-Za-z0-9@#$%^&*!_\-+]{2,32})[\"'`]?",
        re.UNICODE,
    ),
    # Pattern 3: Clipboard button target
    re.compile(
        r"data-clipboard-text=[\"']([^\"']{2,32})[\"']",
        re.IGNORECASE,
    ),
    # Pattern 4: Highlighted text in HTML tags (code, kbd, mark, strong, b)
    re.compile(
        r"<(?:code|pre|kbd|mark|strong|b)[^>]*>([A-Za-z0-9@#$%^&*!_\-+]{2,32})</(?:code|pre|kbd|mark|strong|b)>",
        re.IGNORECASE,
    ),
]

# Stop words to discard false positives
STOP_WORDS = {
    "here", "below", "required", "download", "archive", "file", "click",
    "access", "this", "free", "open", "view", "please", "link", "true",
    "false", "null", "none", "copy", "share", "button", "help", "info",
    "submit", "cancel", "close", "text", "span", "div", "class", "style",
}

# High-frequency fallback passwords used by malware distributors
FALLBACK_PASSWORDS = [
    "",  # Test unencrypted first
    "1234",
    "12345",
    "123456",
    "2024",
    "2025",
    "2026",
    "password",
    "test",
    "archive",
    "admin",
    "1111",
    "0000",
]


class ZipBombError(Exception):
    """Raised when an archive violates decompression guardrails."""
    pass


class ArchiveDecryptionError(Exception):
    """Raised when an encrypted archive cannot be decrypted with available keys."""
    pass


@dataclass
class ArchiveInspectionResult:
    is_encrypted: bool = False
    decrypted_successfully: bool = False
    password_used: Optional[str] = None
    candidate_passwords_tested: List[str] = field(default_factory=list)
    entry_names: List[str] = field(default_factory=list)
    extracted_apk_bytes: Optional[bytes] = None
    extracted_apk_name: Optional[str] = None
    total_uncompressed_bytes: int = 0
    compression_ratio: float = 1.0
    is_zip_bomb: bool = False
    error_message: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "is_encrypted": self.is_encrypted,
            "decrypted_successfully": self.decrypted_successfully,
            "password_used": self.password_used,
            "candidate_passwords_tested": self.candidate_passwords_tested,
            "entry_names": self.entry_names,
            "has_apk": self.extracted_apk_bytes is not None,
            "extracted_apk_name": self.extracted_apk_name,
            "total_uncompressed_bytes": self.total_uncompressed_bytes,
            "compression_ratio": round(self.compression_ratio, 2),
            "is_zip_bomb": self.is_zip_bomb,
            "error_message": self.error_message,
        }


def scrape_passwords_from_dom(dom_content: str | List[str] | None) -> List[str]:
    """Scrape and sanitize candidate archive passwords from DOM text or HTML."""
    if not dom_content:
        return [p for p in FALLBACK_PASSWORDS if p]

    if isinstance(dom_content, list):
        combined_text = "\n".join(dom_content)
    else:
        combined_text = str(dom_content)

    candidates: List[str] = []
    seen: Set[str] = set()

    for pattern in DOM_PASSWORD_PATTERNS:
        for match in pattern.finditer(combined_text):
            token = match.group(1).strip().strip("'\"`:;,.")
            lower_token = token.lower()
            if len(token) >= 2 and lower_token not in STOP_WORDS and lower_token not in seen:
                seen.add(lower_token)
                candidates.append(token)

    # Append fallbacks not already found
    for fb in FALLBACK_PASSWORDS:
        if fb and fb.lower() not in seen:
            seen.add(fb.lower())
            candidates.append(fb)

    return candidates


def inspect_archive(
    data: bytes | io.BytesIO,
    dom_content: Optional[str | List[str]] = None,
    candidate_passwords: Optional[List[str]] = None,
    current_depth: int = 0,
) -> ArchiveInspectionResult:
    """Safely unpack archive in memory with zip-bomb protection and password recovery."""
    if current_depth > MAX_RECURSION_DEPTH:
        raise ZipBombError(f"Maximum nested archive recursion depth ({MAX_RECURSION_DEPTH}) exceeded")

    if isinstance(data, io.BytesIO):
        raw_bytes = data.getvalue()
    elif isinstance(data, bytes):
        raw_bytes = data
    else:
        raw_bytes = bytes(data)

    compressed_size = len(raw_bytes)
    if compressed_size == 0:
        return ArchiveInspectionResult(error_message="Empty archive buffer")

    # Check zip signature (PK\x03\x04)
    if not raw_bytes.startswith(b"PK\x03\x04"):
        return ArchiveInspectionResult(error_message="Not a valid ZIP archive format")

    # Gather password candidates
    passwords_to_try: List[str] = [""]  # Always try without password first
    if candidate_passwords:
        for p in candidate_passwords:
            if p not in passwords_to_try:
                passwords_to_try.append(p)
    if dom_content:
        scraped = scrape_passwords_from_dom(dom_content)
        for p in scraped:
            if p not in passwords_to_try:
                passwords_to_try.append(p)

    # Add fallback passwords
    for fb in FALLBACK_PASSWORDS:
        if fb not in passwords_to_try:
            passwords_to_try.append(fb)

    tested_candidates: List[str] = []
    bio = io.BytesIO(raw_bytes)

    try:
        zf = zipfile.ZipFile(bio, "r")
    except zipfile.BadZipFile as e:
        return ArchiveInspectionResult(error_message=f"Bad zip file: {e}")

    infolist = zf.infolist()

    # Pre-check Entry Count
    if len(infolist) > MAX_ENTRY_COUNT:
        return ArchiveInspectionResult(
            is_zip_bomb=True,
            error_message=f"Archive entry count ({len(infolist)}) exceeds threshold ({MAX_ENTRY_COUNT})",
        )

    # Determine if any file is encrypted
    is_encrypted = any(info.flag_bits & 0x1 for info in infolist)

    # Pre-check declared uncompressed size and compression ratio
    declared_uncompressed = sum(info.file_size for info in infolist)
    if declared_uncompressed > MAX_INFLATED_SIZE_BYTES:
        return ArchiveInspectionResult(
            is_encrypted=is_encrypted,
            is_zip_bomb=True,
            total_uncompressed_bytes=declared_uncompressed,
            error_message=f"Declared uncompressed size ({declared_uncompressed} bytes) exceeds limit ({MAX_INFLATED_SIZE_BYTES} bytes)",
        )

    if compressed_size > 0:
        declared_ratio = declared_uncompressed / compressed_size
        if declared_ratio > MAX_COMPRESSION_RATIO:
            return ArchiveInspectionResult(
                is_encrypted=is_encrypted,
                is_zip_bomb=True,
                compression_ratio=declared_ratio,
                error_message=f"Declared compression ratio ({declared_ratio:.1f}:1) exceeds limit ({MAX_COMPRESSION_RATIO}:1)",
            )

    decrypted_files: Dict[str, bytes] = {}
    success_password: Optional[str] = None

    for pwd in passwords_to_try:
        tested_candidates.append(pwd)
        pwd_bytes = pwd.encode("utf-8") if pwd else None
        zf.setpassword(pwd_bytes)

        temp_files: Dict[str, bytes] = {}
        total_unpacked = 0
        success = True

        for info in infolist:
            if info.is_dir():
                continue
            try:
                file_data = zf.read(info)
                total_unpacked += len(file_data)

                # Real-time zip-bomb guardrail checks
                if total_unpacked > MAX_INFLATED_SIZE_BYTES:
                    return ArchiveInspectionResult(
                        is_encrypted=is_encrypted,
                        is_zip_bomb=True,
                        total_uncompressed_bytes=total_unpacked,
                        error_message="Exceeded max uncompressed size during streaming decompression",
                    )
                if compressed_size > 0 and (total_unpacked / compressed_size) > MAX_COMPRESSION_RATIO:
                    return ArchiveInspectionResult(
                        is_encrypted=is_encrypted,
                        is_zip_bomb=True,
                        compression_ratio=total_unpacked / compressed_size,
                        error_message="Exceeded max compression ratio during streaming decompression",
                    )

                temp_files[info.filename] = file_data
            except (RuntimeError, zipfile.BadZipFile):
                # Password incorrect or corrupted
                success = False
                break
            except Exception:
                success = False
                break

        if success and temp_files:
            decrypted_files = temp_files
            success_password = pwd
            break

    if not decrypted_files and is_encrypted:
        return ArchiveInspectionResult(
            is_encrypted=True,
            decrypted_successfully=False,
            candidate_passwords_tested=tested_candidates,
            entry_names=[info.filename for info in infolist],
            error_message="Archive is password-protected; none of the scraped candidate passwords matched",
        )

    total_uncompressed = sum(len(d) for d in decrypted_files.values())
    ratio = (total_uncompressed / compressed_size) if compressed_size > 0 else 1.0

    # Look for APK file or AndroidManifest.xml
    apk_bytes: Optional[bytes] = None
    apk_name: Optional[str] = None

    # Check for .apk file inside archive
    for fname, fbytes in decrypted_files.items():
        if fname.lower().endswith(".apk"):
            apk_bytes = fbytes
            apk_name = fname
            break

    # If no .apk found, check if this archive is itself an unpacked APK (has AndroidManifest.xml)
    if not apk_bytes and "AndroidManifest.xml" in decrypted_files:
        # Re-pack into an APK buffer for the APK inspector
        apk_bytes = raw_bytes
        apk_name = "embedded_payload.apk"

    # Check for nested zip if depth permits
    if not apk_bytes and current_depth < MAX_RECURSION_DEPTH:
        for fname, fbytes in decrypted_files.items():
            if fname.lower().endswith(".zip") and fbytes.startswith(b"PK\x03\x04"):
                nested_res = inspect_archive(
                    fbytes,
                    dom_content=dom_content,
                    candidate_passwords=candidate_passwords,
                    current_depth=current_depth + 1,
                )
                if nested_res.extracted_apk_bytes:
                    apk_bytes = nested_res.extracted_apk_bytes
                    apk_name = f"{fname}/{nested_res.extracted_apk_name}"
                    break

    return ArchiveInspectionResult(
        is_encrypted=is_encrypted,
        decrypted_successfully=True,
        password_used=success_password,
        candidate_passwords_tested=tested_candidates,
        entry_names=list(decrypted_files.keys()),
        extracted_apk_bytes=apk_bytes,
        extracted_apk_name=apk_name,
        total_uncompressed_bytes=total_uncompressed,
        compression_ratio=ratio,
        is_zip_bomb=False,
    )
