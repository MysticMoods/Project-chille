"""In-memory APK binary inspector for Project Chille.

Extracts AndroidManifest.xml, parses binary AXML, and extracts X.509
signing certificates (Scheme v1 JAR and Scheme v2/v3 Signing Block)
strictly in-memory with zero disk footprint and zero JVM dependencies.
"""

from __future__ import annotations
import io
import re
import zipfile
import hashlib
import struct
from typing import Dict, Any, Optional, List, Tuple
from datetime import datetime, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import pkcs7, Encoding
from cryptography.hazmat.primitives.asymmetric import rsa

from models import AXMLParseResult, CertInfo, SignatureStatus
from parsers.axml import parse_axml, build_synthetic_axml

# Magic constants for APK Signing Block
APK_SIG_BLOCK_MAGIC = b"APK Sig Block 42"
APK_SIG_SCHEME_V2_ID = 0x7109871A
APK_SIG_SCHEME_V3_ID = 0xF05368C0
APK_SIG_SCHEME_V4_ID = 0x1B93F612

# Well-known brands frequently targeted by mobile droppers/phishing
WELL_KNOWN_BRAND_PREFIXES = (
    "com.whatsapp",
    "com.google.android",
    "com.paypal",
    "com.facebook.katana",
    "com.facebook.orca",
    "com.instagram.android",
    "com.twitter.android",
    "org.telegram.messenger",
    "com.snapchat.android",
    "com.chase.sig.android",
    "com.infonow.bofa",
    "com.wf.wellsfargomobile",
    "com.binance.dev",
    "com.coinbase.android",
    "com.microsoft.office",
    "com.netflix.mediaclient",
    "com.amazon.mShop",
)


def compute_hashes(data: bytes) -> Dict[str, str]:
    """Compute sha256, sha1, and md5 digests for binary buffer."""
    return {
        "sha256": hashlib.sha256(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "md5": hashlib.md5(data).hexdigest(),
    }


def parse_v1_cert(sig_bytes: bytes) -> Optional[CertInfo]:
    """Parse PKCS#7 signed data block from META-INF/*.RSA or *.DSA or *.EC."""
    try:
        certificates = pkcs7.load_der_pkcs7_certificates(sig_bytes)
        if not certificates:
            return None
        leaf = certificates[0]
        return _extract_cert_info(leaf, scheme="v1")
    except Exception:
        return None


def parse_v2_v3_cert(apk_bytes: bytes) -> Optional[CertInfo]:
    """Parse APK Signing Block directly preceding Central Directory (Scheme v2/v3)."""
    try:
        # 1. Locate End of Central Directory (EOCD)
        eocd_pos = apk_bytes.rfind(b"PK\x05\x06")
        if eocd_pos == -1 or eocd_pos + 22 > len(apk_bytes):
            return None

        # Extract central directory offset from EOCD (bytes 16-20)
        cd_offset = struct.unpack("<I", apk_bytes[eocd_pos + 16:eocd_pos + 20])[0]
        if cd_offset < 32 or cd_offset > len(apk_bytes):
            return None

        # Check for APK Sig Block 42 magic 16 bytes before CD
        magic_start = cd_offset - 16
        if apk_bytes[magic_start:cd_offset] != APK_SIG_BLOCK_MAGIC:
            return None

        # Block size is uint64 directly preceding magic
        block_size_bytes = apk_bytes[cd_offset - 24:cd_offset - 16]
        block_size = struct.unpack("<Q", block_size_bytes)[0]
        block_start = cd_offset - block_size - 8
        if block_start < 0 or block_start + 8 > len(apk_bytes):
            return None

        # Leading block size must match
        leading_size = struct.unpack("<Q", apk_bytes[block_start:block_start + 8])[0]
        if leading_size != block_size:
            return None

        # Parse ID-value pairs between block_start + 8 and cd_offset - 24
        cur = block_start + 8
        end_pairs = cd_offset - 24

        while cur + 12 <= end_pairs:
            pair_len = struct.unpack("<Q", apk_bytes[cur:cur + 8])[0]
            if cur + 8 + pair_len > end_pairs or pair_len < 4:
                break
            pair_id = struct.unpack("<I", apk_bytes[cur + 8:cur + 12])[0]
            pair_data = apk_bytes[cur + 12:cur + 8 + pair_len]
            cur += 8 + pair_len

            if pair_id in (APK_SIG_SCHEME_V2_ID, APK_SIG_SCHEME_V3_ID):
                scheme_name = "v2" if pair_id == APK_SIG_SCHEME_V2_ID else "v3"
                # Signer sequence
                if len(pair_data) < 4:
                    continue
                signers_len = struct.unpack("<I", pair_data[:4])[0]
                signer_cur = 4
                if signer_cur + 4 <= len(pair_data):
                    signer_item_len = struct.unpack("<I", pair_data[signer_cur:signer_cur + 4])[0]
                    signer_data = pair_data[signer_cur + 4:signer_cur + 4 + signer_item_len]

                    # Inside signer: signed_data length-prefixed
                    if len(signer_data) >= 4:
                        signed_data_len = struct.unpack("<I", signer_data[:4])[0]
                        signed_data = signer_data[4:4 + signed_data_len]

                        # signed_data contains: digests (len-prefixed), certs (len-prefixed)
                        if len(signed_data) >= 4:
                            digests_len = struct.unpack("<I", signed_data[:4])[0]
                            certs_pos = 4 + digests_len
                            if certs_pos + 4 <= len(signed_data):
                                certs_len = struct.unpack("<I", signed_data[certs_pos:certs_pos + 4])[0]
                                first_cert_pos = certs_pos + 4
                                if first_cert_pos + 4 <= len(signed_data):
                                    cert_len = struct.unpack("<I", signed_data[first_cert_pos:first_cert_pos + 4])[0]
                                    cert_der = signed_data[first_cert_pos + 4:first_cert_pos + 4 + cert_len]

                                    cert = x509.load_der_x509_certificate(cert_der)
                                    return _extract_cert_info(cert, scheme=scheme_name)
    except Exception:
        pass
    return None


def _extract_cert_info(cert: x509.Certificate, scheme: str) -> CertInfo:
    """Extract standard properties from x509.Certificate and classify debug/release."""
    fp_sha256 = cert.fingerprint(hashes.SHA256()).hex().upper()
    subj = cert.subject.rfc4514_string()
    issuer = cert.issuer.rfc4514_string()
    serial = hex(cert.serial_number)[2:].upper()

    try:
        not_before = cert.not_valid_before_utc.isoformat()
        not_after = cert.not_valid_after_utc.isoformat()
    except AttributeError:
        # Older cryptography fallback
        not_before = cert.not_valid_before.replace(tzinfo=timezone.utc).isoformat()
        not_after = cert.not_valid_after.replace(tzinfo=timezone.utc).isoformat()

    # Debug keystore heuristic:
    # CN=Android Debug or O=Android or "Android Debug" in Subject
    is_debug = False
    subj_upper = subj.upper()
    if "ANDROID DEBUG" in subj_upper or ("O=ANDROID" in subj_upper and "CN=ANDROID" in subj_upper):
        is_debug = True

    # Also check if self-signed with 10,000 days or 30 years validity
    try:
        nb = cert.not_valid_before_utc if hasattr(cert, "not_valid_before_utc") else cert.not_valid_before.replace(tzinfo=timezone.utc)
        na = cert.not_valid_after_utc if hasattr(cert, "not_valid_after_utc") else cert.not_valid_after.replace(tzinfo=timezone.utc)
        days = (na - nb).days
        if days >= 9990 and subj == issuer:
            is_debug = True
    except Exception:
        pass

    status = SignatureStatus.DEBUG_KEYSTORE if is_debug else SignatureStatus.SELF_SIGNED_UNKNOWN

    return CertInfo(
        fingerprint_sha256=fp_sha256,
        subject_dn=subj,
        issuer_dn=issuer,
        serial_number=serial,
        not_before=not_before,
        not_after=not_after,
        status=status,
        is_debug=is_debug,
        scheme=scheme,
    )


def inspect_apk(data: bytes | io.BytesIO | str) -> Dict[str, Any]:
    """Inspect APK archive in memory: extracts manifest, permissions, and certs.

    Returns itemized metadata dictionary.
    """
    if isinstance(data, str):
        with open(data, "rb") as f:
            raw_bytes = f.read()
    elif isinstance(data, io.BytesIO):
        raw_bytes = data.getvalue()
    elif isinstance(data, bytes):
        raw_bytes = data
    else:
        raw_bytes = bytes(data)

    hashes_dict = compute_hashes(raw_bytes)
    file_size = len(raw_bytes)

    # Open zip in memory
    bio = io.BytesIO(raw_bytes)
    try:
        zf = zipfile.ZipFile(bio, "r")
    except zipfile.BadZipFile as e:
        raise ValueError(f"Target is not a valid ZIP/APK archive: {e}")

    file_names = zf.namelist()
    classes_dex_count = sum(1 for n in file_names if re.match(r"^classes\d*\.dex$", n))
    has_native_libraries = any(n.startswith("lib/") and n.endswith(".so") for n in file_names)

    # 1. Parse AndroidManifest.xml
    if "AndroidManifest.xml" not in file_names:
        raise ValueError("Archive does not contain AndroidManifest.xml (not an Android APK)")

    manifest_bytes = zf.read("AndroidManifest.xml")
    manifest_result = parse_axml(manifest_bytes)

    # 2. Extract Signatures
    cert_info: Optional[CertInfo] = None

    # Check v1 signature files in META-INF/
    v1_sig_names = [n for n in file_names if re.match(r"^META-INF/.*\.(RSA|DSA|EC)$", n, re.IGNORECASE)]
    if v1_sig_names:
        for sname in v1_sig_names:
            sig_bytes = zf.read(sname)
            v1_cert = parse_v1_cert(sig_bytes)
            if v1_cert:
                cert_info = v1_cert
                break

    # If no v1 cert or to verify v2/v3 signing block
    v2_v3_cert = parse_v2_v3_cert(raw_bytes)
    if v2_v3_cert:
        # Prefer v2/v3 if available or supplement
        if cert_info is None:
            cert_info = v2_v3_cert
        else:
            # If v2/v3 exists, record the highest scheme
            cert_info.scheme = f"{cert_info.scheme}+{v2_v3_cert.scheme}"

    if cert_info is None:
        cert_info = CertInfo(status=SignatureStatus.UNSIGNED, scheme="none")

    # 3. Check Brand Spoofing Evasion
    pkg_name = manifest_result.package_name or ""
    if any(pkg_name.startswith(brand) for brand in WELL_KNOWN_BRAND_PREFIXES):
        # A well-known brand signed by debug keystore or self-signed unknown
        if cert_info.status in (SignatureStatus.DEBUG_KEYSTORE, SignatureStatus.SELF_SIGNED_UNKNOWN):
            cert_info.status = SignatureStatus.SPOOFED_MISMATCH

    return {
        "hashes": hashes_dict,
        "file_size_bytes": file_size,
        "manifest": manifest_result,
        "cert_info": cert_info,
        "classes_dex_count": classes_dex_count,
        "has_native_libraries": has_native_libraries,
    }


def build_synthetic_apk(
    package_name: str = "com.test.app",
    version_code: int = 1,
    version_name: str = "1.0",
    min_sdk: int = 21,
    target_sdk: int = 30,
    permissions: Optional[List[str]] = None,
    application_flags: Optional[Dict[str, Any]] = None,
    sign_debug: bool = True,
    sign_scheme: str = "v1",
) -> bytes:
    """Build a complete, synthetically signed APK in-memory for testing."""
    manifest_bytes = build_synthetic_axml(
        package_name=package_name,
        version_code=version_code,
        version_name=version_name,
        min_sdk=min_sdk,
        target_sdk=target_sdk,
        permissions=permissions or [],
        application_flags=application_flags or {},
    )

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", manifest_bytes)
        zf.writestr("classes.dex", b"dex\n035\x00synthetic_bytecode_stream")
        zf.writestr("resources.arsc", b"\x02\x00\x0c\x00synthetic_resource_table")

        if sign_debug and sign_scheme == "v1":
            # Generate debug certificate & PKCS#7 envelope
            key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            subject = issuer = x509.Name([
                x509.NameAttribute(x509.oid.NameOID.COUNTRY_NAME, "US"),
                x509.NameAttribute(x509.oid.NameOID.ORGANIZATION_NAME, "Android"),
                x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, "Android Debug"),
            ])
            cert = x509.CertificateBuilder().subject_name(
                subject
            ).issuer_name(
                issuer
            ).public_key(
                key.public_key()
            ).serial_number(
                x509.random_serial_number()
            ).not_valid_before(
                datetime.now(timezone.utc)
            ).not_valid_after(
                datetime.now(timezone.utc).replace(year=datetime.now(timezone.utc).year + 30)
            ).sign(key, hashes.SHA256())

            builder = pkcs7.PKCS7SignatureBuilder().set_data(b"MANIFEST").add_signer(cert, key, hashes.SHA256())
            p7_der = builder.sign(Encoding.DER, [pkcs7.PKCS7Options.DetachedSignature])

            zf.writestr("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\r\nCreated-By: 1.0 (Android)\r\n\r\n")
            zf.writestr("META-INF/CERT.SF", b"Signature-Version: 1.0\r\nSHA-256-Digest-Manifest: test\r\n\r\n")
            zf.writestr("META-INF/CERT.RSA", p7_der)

    apk_raw = buf.getvalue()

    if sign_debug and sign_scheme == "v2":
        # Inject APK Signing Block v2 before Central Directory
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = issuer = x509.Name([
            x509.NameAttribute(x509.oid.NameOID.COUNTRY_NAME, "US"),
            x509.NameAttribute(x509.oid.NameOID.ORGANIZATION_NAME, "Android"),
            x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, "Android Debug"),
        ])
        cert = x509.CertificateBuilder().subject_name(
            subject
        ).issuer_name(
            issuer
        ).public_key(
            key.public_key()
        ).serial_number(
            123456789
        ).not_valid_before(
            datetime.now(timezone.utc)
        ).not_valid_after(
            datetime.now(timezone.utc).replace(year=datetime.now(timezone.utc).year + 30)
        ).sign(key, hashes.SHA256())
        cert_der = cert.public_bytes(Encoding.DER)

        cert_item = struct.pack("<I", len(cert_der)) + cert_der
        certs_seq = struct.pack("<I", len(cert_item)) + cert_item
        digests_seq = struct.pack("<I", 0)
        signed_data = digests_seq + certs_seq
        signed_data_prefixed = struct.pack("<I", len(signed_data)) + signed_data

        signer_item = struct.pack("<I", len(signed_data_prefixed)) + signed_data_prefixed
        signers_seq = struct.pack("<I", len(signer_item)) + signer_item

        pair_val = signers_seq
        pair_len = 4 + len(pair_val)
        id_value_pair = struct.pack("<QI", pair_len, APK_SIG_SCHEME_V2_ID) + pair_val

        block_size = len(id_value_pair) + 8 + len(APK_SIG_BLOCK_MAGIC)
        sig_block = (
            struct.pack("<Q", block_size)
            + id_value_pair
            + struct.pack("<Q", block_size)
            + APK_SIG_BLOCK_MAGIC
        )

        eocd_pos = apk_raw.rfind(b"PK\x05\x06")
        cd_offset = struct.unpack("<I", apk_raw[eocd_pos + 16:eocd_pos + 20])[0]

        # Insert sig_block right before Central Directory
        new_data = apk_raw[:cd_offset] + sig_block + apk_raw[cd_offset:]
        # Update cd_offset in EOCD
        new_eocd_pos = len(new_data) - (len(apk_raw) - eocd_pos)
        new_cd_offset = cd_offset + len(sig_block)
        new_data = (
            new_data[:new_eocd_pos + 16]
            + struct.pack("<I", new_cd_offset)
            + new_data[new_eocd_pos + 20:]
        )
        return new_data

    return apk_raw
