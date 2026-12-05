"""
Smoke tests for the zip-based APK parser (AXML fallback tier).

Builds a tiny, structurally-valid-for-our-parser fake AndroidManifest.xml
in binary AXML format inside a real zip file, with NO external tools or
real APKs required.
"""
import struct
import sys
import zipfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from adapters.apk_adapter import ApkStaticAdapter, InvalidApkError, parse_binary_axml


def _encode_utf8_string_entry(s: str) -> bytes:
    char_len = len(s)
    byte_len = len(s.encode("utf-8"))
    return bytes([char_len, byte_len]) + s.encode("utf-8") + b"\x00"


def _build_string_pool(strings):
    entries = [_encode_utf8_string_entry(s) for s in strings]
    offsets = []
    running = 0
    for e in entries:
        offsets.append(running)
        running += len(e)
    string_data = b"".join(entries)

    header_len = 28
    strings_start = header_len + 4 * len(strings)
    chunk_size = strings_start + len(string_data)

    header = struct.pack(
        "<HHIIIIII",
        0x0001,          # type
        header_len,      # headerSize
        chunk_size,      # chunkSize
        len(strings),    # stringCount
        0,                # styleCount
        0x100,            # flags (UTF8)
        strings_start,    # stringsStart
        0,                # stylesStart
    )
    offsets_bytes = b"".join(struct.pack("<I", off) for off in offsets)
    chunk = header + offsets_bytes + string_data
    assert len(chunk) == chunk_size
    return chunk


def _build_start_element(name_idx, attrs):
    """attrs: list of (attr_name_idx, raw_val_idx_or_None, val_type, val_data)"""
    attr_size = 20
    # attrStart is relative to the attrExt struct (which begins at local offset 20):
    # the attrExt header itself is name(4)+attrStart(2)+attrSize(2)+attrCount(2)+idIdx(2)+classIdx(2)+styleIdx(2) = 16 bytes,
    # so attributes begin 16 bytes after offset 20 -- NOT at offset 20 itself (that would overwrite the header fields).
    attr_start = 16
    header_fixed_len = 20 + 16  # offset20 fields(namespaceURI..styleIndex)=20 bytes beyond the 20-byte base
    # total chunk = 8(chunk hdr) + 4(line) + 4(comment) + 4(namespaceURI) + 4(name) +
    #               2(attrStart)+2(attrSize)+2(attrCount)+2(idIdx)+2(classIdx)+2(styleIdx)
    #             + attr_count * attr_size
    base_len = 8 + 4 + 4 + 4 + 4 + 2 + 2 + 2 + 2 + 2 + 2
    chunk_size = base_len + len(attrs) * attr_size

    buf = bytearray(chunk_size)
    struct.pack_into("<HH", buf, 0, 0x0102, 16)   # type, headerSize
    struct.pack_into("<I", buf, 4, chunk_size)     # chunkSize
    struct.pack_into("<I", buf, 8, 1)               # lineNumber
    struct.pack_into("<I", buf, 12, 0xFFFFFFFF)     # comment (-1)
    struct.pack_into("<I", buf, 16, 0xFFFFFFFF)     # namespaceURI (-1)
    struct.pack_into("<I", buf, 20, name_idx)       # name
    struct.pack_into("<H", buf, 24, attr_start)     # attributeStart (relative to offset 20)
    struct.pack_into("<H", buf, 26, attr_size)      # attributeSize
    struct.pack_into("<H", buf, 28, len(attrs))     # attributeCount
    struct.pack_into("<H", buf, 30, 0)              # idIndex
    struct.pack_into("<H", buf, 32, 0)              # classIndex
    struct.pack_into("<H", buf, 34, 0)              # styleIndex

    attrs_base = 20 + attr_start
    for i, (attr_name_idx, raw_val_idx, val_type, val_data) in enumerate(attrs):
        a_off = attrs_base + i * attr_size
        struct.pack_into("<I", buf, a_off + 0, 0xFFFFFFFF)         # ns
        struct.pack_into("<I", buf, a_off + 4, attr_name_idx)       # name
        struct.pack_into("<I", buf, a_off + 8, raw_val_idx if raw_val_idx is not None else 0xFFFFFFFF)
        struct.pack_into("<H", buf, a_off + 12, 8)                   # Res_value.size
        struct.pack_into("<B", buf, a_off + 14, 0)                   # res0
        struct.pack_into("<B", buf, a_off + 15, val_type)            # dataType
        struct.pack_into("<I", buf, a_off + 16, val_data)            # data
    return bytes(buf)


def _build_fake_manifest():
    strings = [
        "uses-permission",          # 0
        "name",                     # 1
        "android.permission.CAMERA",  # 2
        "application",               # 3
        "debuggable",                 # 4
    ]
    pool = _build_string_pool(strings)

    # <uses-permission android:name="android.permission.CAMERA" />
    perm_elem = _build_start_element(
        name_idx=0,
        attrs=[(1, 2, 3, 0)],   # attr "name", raw string value idx=2, TYPE_STRING=3, data unused
    )
    # <application android:debuggable="true">
    TYPE_INT_BOOLEAN = 0x12
    app_elem = _build_start_element(
        name_idx=3,
        attrs=[(4, None, TYPE_INT_BOOLEAN, 1)],   # debuggable=true
    )

    res_xml_header = struct.pack("<HHI", 0x0003, 8, 0)  # size field unused by our parser
    return res_xml_header + pool + perm_elem + app_elem


def _write_fake_apk(path: Path, manifest_bytes: bytes):
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("AndroidManifest.xml", manifest_bytes)
        z.writestr("classes.dex", b"fake-dex-bytes")


def test_parse_binary_axml_extracts_permission_and_debuggable():
    manifest_bytes = _build_fake_manifest()
    perms, debuggable = parse_binary_axml(manifest_bytes)
    assert "android.permission.CAMERA" in perms
    assert debuggable is True


def test_apk_adapter_builtin_fallback_end_to_end(tmp_path):
    apk_path = tmp_path / "fake.apk"
    _write_fake_apk(apk_path, _build_fake_manifest())

    perms, debuggable = ApkStaticAdapter._parse_with_builtin_axml(apk_path)
    assert "android.permission.CAMERA" in perms
    assert debuggable is True


def test_apk_adapter_rejects_non_zip_file(tmp_path):
    bad_apk = tmp_path / "not_an_apk.apk"
    bad_apk.write_bytes(b"this is not a zip file at all")
    with pytest.raises(InvalidApkError):
        ApkStaticAdapter._parse_with_builtin_axml(bad_apk)


def test_apk_adapter_rejects_zip_without_manifest(tmp_path):
    empty_zip = tmp_path / "empty.apk"
    with zipfile.ZipFile(empty_zip, "w") as z:
        z.writestr("readme.txt", "no manifest here")
    with pytest.raises(InvalidApkError):
        ApkStaticAdapter._parse_with_builtin_axml(empty_zip)
