"""Pure-Python Android Binary XML (AXML) Decoder.

Zero-JVM, zero external dependencies, streaming in-memory parsing.
Complies with Project Chille research specifications for resilient AXML extraction.
"""

from __future__ import annotations
import struct
import io
from typing import List, Dict, Any, Optional, Tuple

from models import AXMLParseResult

# AXML Chunk Constants
RES_NULL_TYPE = 0x0000
RES_STRING_POOL_TYPE = 0x0001
RES_TABLE_TYPE = 0x0002
RES_XML_TYPE = 0x0003
RES_XML_START_NAMESPACE_TYPE = 0x0100
RES_XML_END_NAMESPACE_TYPE = 0x0101
RES_XML_START_ELEMENT_TYPE = 0x0102
RES_XML_END_ELEMENT_TYPE = 0x0103
RES_XML_CDATA_TYPE = 0x0104
RES_XML_RESOURCE_MAP_TYPE = 0x0180

# Typed Value Types
TYPE_NULL = 0x00
TYPE_REFERENCE = 0x01
TYPE_ATTRIBUTE = 0x02
TYPE_STRING = 0x03
TYPE_FLOAT = 0x04
TYPE_DIMENSION = 0x05
TYPE_FRACTION = 0x06
TYPE_INT_DEC = 0x10
TYPE_INT_HEX = 0x11
TYPE_INT_BOOLEAN = 0x12

# Common Android Attribute Resource IDs
RES_ID_NAME = 0x01010003
RES_ID_VERSION_CODE = 0x0101021B
RES_ID_VERSION_NAME = 0x0101021C
RES_ID_MIN_SDK_VERSION = 0x0101020C
RES_ID_TARGET_SDK_VERSION = 0x01010270
RES_ID_DEBUGGABLE = 0x0101000F
RES_ID_ALLOW_BACKUP = 0x01010277
RES_ID_USES_CLEARTEXT_TRAFFIC = 0x0101027B

KNOWN_RESOURCE_NAMES = {
    RES_ID_NAME: "name",
    RES_ID_VERSION_CODE: "versionCode",
    RES_ID_VERSION_NAME: "versionName",
    RES_ID_MIN_SDK_VERSION: "minSdkVersion",
    RES_ID_TARGET_SDK_VERSION: "targetSdkVersion",
    RES_ID_DEBUGGABLE: "debuggable",
    RES_ID_ALLOW_BACKUP: "allowBackup",
    RES_ID_USES_CLEARTEXT_TRAFFIC: "usesCleartextTraffic",
}


class AXMLDecodeError(Exception):
    """Raised when AXML binary decoding encounters unrecoverable corruption."""
    pass


def parse_string_pool(data: bytes, offset: int) -> Tuple[List[str], int]:
    """Parse RES_STRING_POOL_TYPE chunk and return (strings, chunk_size)."""
    if len(data) < offset + 28:
        raise AXMLDecodeError("Truncated string pool header")

    chunk_type, header_size, chunk_size = struct.unpack("<HHI", data[offset:offset + 8])
    if chunk_type != RES_STRING_POOL_TYPE:
        raise AXMLDecodeError(f"Expected RES_STRING_POOL_TYPE (0x0001), got {chunk_type:#06x}")

    string_count, style_count, flags, strings_offset, styles_offset = struct.unpack(
        "<IIIII", data[offset + 8:offset + 28]
    )

    is_utf8 = bool(flags & 0x00000100)
    strings: List[str] = []

    offsets_start = offset + header_size
    offsets_end = offsets_start + string_count * 4
    if len(data) < offsets_end:
        raise AXMLDecodeError("String pool offset table truncated")

    string_offsets = struct.unpack(f"<{string_count}I", data[offsets_start:offsets_end])
    strings_base = offset + strings_offset

    for rel_off in string_offsets:
        cur = strings_base + rel_off
        if cur >= len(data):
            strings.append("")
            continue

        try:
            if is_utf8:
                # UTF-8: char count length prefix (1 or 2 bytes), then byte count length prefix (1 or 2 bytes)
                b = data[cur]
                cur += 2 if (b & 0x80) else 1
                if cur >= len(data):
                    strings.append("")
                    continue
                b2 = data[cur]
                if b2 & 0x80:
                    byte_len = ((b2 & 0x7F) << 8) | data[cur + 1]
                    cur += 2
                else:
                    byte_len = b2
                    cur += 1
                s = data[cur:cur + byte_len].decode("utf-8", errors="replace")
            else:
                # UTF-16LE: length prefix is in 16-bit units
                if cur + 2 > len(data):
                    strings.append("")
                    continue
                u = struct.unpack("<H", data[cur:cur + 2])[0]
                cur += 2
                if u & 0x8000:
                    if cur + 2 > len(data):
                        strings.append("")
                        continue
                    u2 = struct.unpack("<H", data[cur:cur + 2])[0]
                    cur += 2
                    char_len = ((u & 0x7FFF) << 16) | u2
                else:
                    char_len = u
                byte_len = char_len * 2
                s = data[cur:cur + byte_len].decode("utf-16le", errors="replace")
            strings.append(s)
        except Exception:
            strings.append("")

    return strings, chunk_size


def parse_resource_map(data: bytes, offset: int) -> Tuple[List[int], int]:
    """Parse RES_XML_RESOURCE_MAP_TYPE chunk and return (resource_ids, chunk_size)."""
    if len(data) < offset + 8:
        raise AXMLDecodeError("Truncated resource map header")
    chunk_type, header_size, chunk_size = struct.unpack("<HHI", data[offset:offset + 8])
    if chunk_type != RES_XML_RESOURCE_MAP_TYPE:
        raise AXMLDecodeError(f"Expected RES_XML_RESOURCE_MAP_TYPE (0x0180), got {chunk_type:#06x}")

    count = (chunk_size - header_size) // 4
    ids_start = offset + header_size
    ids_end = ids_start + count * 4
    if len(data) < ids_end:
        return [], chunk_size

    res_ids = list(struct.unpack(f"<{count}I", data[ids_start:ids_end]))
    return res_ids, chunk_size


def parse_axml(data: bytes | io.BytesIO) -> AXMLParseResult:
    """Decode AndroidManifest.xml binary format into structured AXMLParseResult.

    Resilient to junk chunks and obfuscation. Extracts package name, version,
    SDK constraints, permissions, and application flags in sub-5ms.
    """
    if isinstance(data, io.BytesIO):
        raw = data.getvalue()
    elif isinstance(data, bytes):
        raw = data
    else:
        raw = bytes(data)

    if len(raw) < 8:
        raise AXMLDecodeError("AXML buffer too small for root header")

    chunk_type, header_size, chunk_size = struct.unpack("<HHI", raw[:8])
    if chunk_type != RES_XML_TYPE:
        raise AXMLDecodeError(f"Not a valid AXML document: root chunk type is {chunk_type:#06x} (expected 0x0003)")

    offset = header_size
    string_pool: List[str] = []
    resource_map: List[int] = []

    package_name: Optional[str] = None
    version_code: Optional[int] = None
    version_name: Optional[str] = None
    min_sdk_version: Optional[int] = None
    target_sdk_version: Optional[int] = None
    permissions: List[str] = []
    application_flags: Dict[str, Any] = {}
    components: Dict[str, List[str]] = {
        "activities": [],
        "services": [],
        "receivers": [],
        "providers": [],
    }

    # Iterate top-level and inner chunks
    while offset < len(raw):
        if offset + 8 > len(raw):
            break
        c_type, h_size, c_size = struct.unpack("<HHI", raw[offset:offset + 8])
        if c_size <= 0:
            # Prevent infinite loop on corrupt chunk size
            break

        if c_type == RES_STRING_POOL_TYPE:
            try:
                string_pool, _ = parse_string_pool(raw, offset)
            except Exception:
                string_pool = []
        elif c_type == RES_XML_RESOURCE_MAP_TYPE:
            try:
                resource_map, _ = parse_resource_map(raw, offset)
            except Exception:
                resource_map = []
        elif c_type == RES_XML_START_ELEMENT_TYPE:
            if offset + 36 <= len(raw):
                line, comment, ns_idx, name_idx = struct.unpack("<IIII", raw[offset + 8:offset + 24])
                attr_start, attr_size, attr_count, id_idx, cl_idx, st_idx = struct.unpack(
                    "<HHHHHH", raw[offset + 24:offset + 36]
                )

                tag_name = string_pool[name_idx] if name_idx < len(string_pool) else ""

                # Compute attribute array starting position
                if attr_start >= 36:
                    attrs_offset = offset + attr_start
                else:
                    attrs_offset = offset + 16 + attr_start

                attrs: Dict[str, Any] = {}
                for i in range(attr_count):
                    a_pos = attrs_offset + i * attr_size
                    if a_pos + 20 > len(raw):
                        break
                    a_ns, a_name, a_raw, a_val_size, a_res0, a_val_type, a_val_data = struct.unpack(
                        "<IIIHBB I", raw[a_pos:a_pos + 20]
                    )

                    # Resolve attribute name
                    attr_name = ""
                    if a_name < len(string_pool) and string_pool[a_name]:
                        attr_name = string_pool[a_name]
                    elif a_name < len(resource_map):
                        res_id = resource_map[a_name]
                        attr_name = KNOWN_RESOURCE_NAMES.get(res_id, f"res_0x{res_id:08x}")
                    else:
                        attr_name = f"attr_{a_name}"

                    # Resolve attribute value
                    if a_val_type == TYPE_STRING and a_val_data < len(string_pool):
                        attr_val = string_pool[a_val_data]
                    elif a_raw != 0xFFFFFFFF and a_raw < len(string_pool):
                        attr_val = string_pool[a_raw]
                    elif a_val_type in (TYPE_INT_DEC, TYPE_INT_HEX):
                        attr_val = a_val_data
                    elif a_val_type == TYPE_INT_BOOLEAN:
                        attr_val = bool(a_val_data != 0)
                    else:
                        attr_val = a_val_data

                    attrs[attr_name] = attr_val

                # Process Tag Semantics
                if tag_name == "manifest":
                    if "package" in attrs:
                        package_name = str(attrs["package"])
                    if "versionCode" in attrs:
                        try:
                            version_code = int(attrs["versionCode"])
                        except (ValueError, TypeError):
                            pass
                    if "versionName" in attrs:
                        version_name = str(attrs["versionName"])

                elif tag_name == "uses-sdk":
                    if "targetSdkVersion" in attrs:
                        try:
                            target_sdk_version = int(attrs["targetSdkVersion"])
                        except (ValueError, TypeError):
                            pass
                    if "minSdkVersion" in attrs:
                        try:
                            min_sdk_version = int(attrs["minSdkVersion"])
                        except (ValueError, TypeError):
                            pass

                elif tag_name in ("uses-permission", "uses-permission-sdk-23"):
                    perm_name = attrs.get("name")
                    if perm_name and isinstance(perm_name, str):
                        perm_clean = perm_name.strip()
                        if perm_clean and perm_clean not in permissions:
                            permissions.append(perm_clean)

                elif tag_name == "application":
                    for flag_key in ("debuggable", "allowBackup", "usesCleartextTraffic"):
                        if flag_key in attrs:
                            application_flags[flag_key] = attrs[flag_key]

                elif tag_name == "activity":
                    act_name = attrs.get("name")
                    if act_name:
                        components["activities"].append(str(act_name))
                elif tag_name == "service":
                    svc_name = attrs.get("name")
                    if svc_name:
                        components["services"].append(str(svc_name))
                elif tag_name == "receiver":
                    rcv_name = attrs.get("name")
                    if rcv_name:
                        components["receivers"].append(str(rcv_name))
                elif tag_name == "provider":
                    prv_name = attrs.get("name")
                    if prv_name:
                        components["providers"].append(str(prv_name))

        # Advance to next chunk (resilient to unknown/junk chunks)
        offset += c_size

    return AXMLParseResult(
        package_name=package_name,
        version_code=version_code,
        version_name=version_name,
        min_sdk_version=min_sdk_version,
        target_sdk_version=target_sdk_version,
        permissions=permissions,
        application_flags=application_flags,
        components=components,
    )


def build_synthetic_axml(
    package_name: str = "com.example.app",
    version_code: int = 1,
    version_name: str = "1.0",
    min_sdk: int = 21,
    target_sdk: int = 30,
    permissions: Optional[List[str]] = None,
    application_flags: Optional[Dict[str, Any]] = None,
    utf8: bool = True,
) -> bytes:
    """Build a valid binary AndroidManifest.xml for unit testing and validation."""
    if permissions is None:
        permissions = []
    if application_flags is None:
        application_flags = {}

    # Collect all unique strings
    raw_strings = [
        "manifest", "package", "versionCode", "versionName",
        "uses-sdk", "minSdkVersion", "targetSdkVersion",
        "uses-permission", "name",
        "application", "debuggable", "allowBackup", "usesCleartextTraffic",
        "android", "http://schemas.android.com/apk/res/android",
        package_name, version_name, str(version_code)
    ]
    for p in permissions:
        raw_strings.append(p)

    # De-duplicate while preserving order
    strings: List[str] = []
    seen = set()
    for s in raw_strings:
        if s not in seen:
            seen.add(s)
            strings.append(s)

    str_map = {s: i for i, s in enumerate(strings)}

    # Encode string pool
    str_bytes = bytearray()
    offsets = []
    if utf8:
        for s in strings:
            offsets.append(len(str_bytes))
            s_enc = s.encode("utf-8")
            # Length prefix: char count, byte count
            str_bytes.append(len(s) & 0x7F)
            str_bytes.append(len(s_enc) & 0x7F)
            str_bytes.extend(s_enc)
            str_bytes.append(0)
    else:
        for s in strings:
            offsets.append(len(str_bytes))
            s_enc = s.encode("utf-16le")
            char_count = len(s)
            str_bytes.extend(struct.pack("<H", char_count))
            str_bytes.extend(s_enc)
            str_bytes.extend(b"\x00\x00")

    while len(str_bytes) % 4 != 0:
        str_bytes.append(0)

    pool_header_size = 28
    offsets_bytes = struct.pack(f"<{len(strings)}I", *offsets)
    strings_offset = pool_header_size + len(offsets_bytes)
    pool_chunk_size = strings_offset + len(str_bytes)
    flags = 0x00000100 if utf8 else 0x00000000
    pool_chunk = struct.pack(
        "<HHIIIIII",
        RES_STRING_POOL_TYPE, pool_header_size, pool_chunk_size,
        len(strings), 0, flags, strings_offset, 0
    ) + offsets_bytes + str_bytes

    def make_ns(chunk_type: int, prefix_idx: int, uri_idx: int) -> bytes:
        return struct.pack("<HHIIIII", chunk_type, 16, 24, 1, 0xFFFFFFFF, prefix_idx, uri_idx)

    def make_start_element(name_idx: int, attrs: List[Tuple[int, int, int, int, int]]) -> bytes:
        # attrs: list of (ns_idx, name_idx, raw_value_idx, data_type, data)
        attr_bytes = bytearray()
        for ns_i, nm_i, raw_i, dt, val in attrs:
            attr_bytes.extend(struct.pack("<IIIHBB I", ns_i, nm_i, raw_i, 8, 0, dt, val))

        attr_start = 20  # relative to 16-byte base header (offset 36 from chunk)
        attr_size = 20
        attr_count = len(attrs)
        chunk_size = 16 + 20 + len(attr_bytes)
        elem_hdr = struct.pack(
            "<HHIIIII HHHHHH",
            RES_XML_START_ELEMENT_TYPE, 16, chunk_size, 1, 0xFFFFFFFF, 0xFFFFFFFF, name_idx,
            attr_start, attr_size, attr_count, 0, 0, 0
        )
        return elem_hdr + attr_bytes

    def make_end_element(name_idx: int) -> bytes:
        return struct.pack("<HHIIIII", RES_XML_END_ELEMENT_TYPE, 16, 24, 1, 0xFFFFFFFF, 0xFFFFFFFF, name_idx)

    ns_prefix_idx = str_map["android"]
    ns_uri_idx = str_map["http://schemas.android.com/apk/res/android"]

    body = bytearray()
    body.extend(pool_chunk)
    body.extend(make_ns(RES_XML_START_NAMESPACE_TYPE, ns_prefix_idx, ns_uri_idx))

    # <manifest package="..." versionCode="..." versionName="...">
    manifest_attrs = [
        (0xFFFFFFFF, str_map["package"], str_map[package_name], TYPE_STRING, str_map[package_name]),
        (ns_uri_idx, str_map["versionCode"], 0xFFFFFFFF, TYPE_INT_DEC, version_code),
        (ns_uri_idx, str_map["versionName"], str_map[version_name], TYPE_STRING, str_map[version_name]),
    ]
    body.extend(make_start_element(str_map["manifest"], manifest_attrs))

    # <uses-sdk minSdkVersion="..." targetSdkVersion="...">
    sdk_attrs = [
        (ns_uri_idx, str_map["minSdkVersion"], 0xFFFFFFFF, TYPE_INT_DEC, min_sdk),
        (ns_uri_idx, str_map["targetSdkVersion"], 0xFFFFFFFF, TYPE_INT_DEC, target_sdk),
    ]
    body.extend(make_start_element(str_map["uses-sdk"], sdk_attrs))
    body.extend(make_end_element(str_map["uses-sdk"]))

    # <uses-permission name="...">
    for p in permissions:
        perm_attrs = [
            (ns_uri_idx, str_map["name"], str_map[p], TYPE_STRING, str_map[p])
        ]
        body.extend(make_start_element(str_map["uses-permission"], perm_attrs))
        body.extend(make_end_element(str_map["uses-permission"]))

    # <application ...>
    if application_flags:
        app_attrs = []
        for k, v in application_flags.items():
            if k in str_map:
                if isinstance(v, bool):
                    app_attrs.append((ns_uri_idx, str_map[k], 0xFFFFFFFF, TYPE_INT_BOOLEAN, 1 if v else 0))
                elif isinstance(v, int):
                    app_attrs.append((ns_uri_idx, str_map[k], 0xFFFFFFFF, TYPE_INT_DEC, v))
                elif isinstance(v, str) and v in str_map:
                    app_attrs.append((ns_uri_idx, str_map[k], str_map[v], TYPE_STRING, str_map[v]))
        if app_attrs:
            body.extend(make_start_element(str_map["application"], app_attrs))
            body.extend(make_end_element(str_map["application"]))

    body.extend(make_end_element(str_map["manifest"]))
    body.extend(make_ns(RES_XML_END_NAMESPACE_TYPE, ns_prefix_idx, ns_uri_idx))

    root_header = struct.pack("<HHI", RES_XML_TYPE, 8, 8 + len(body))
    return root_header + body
