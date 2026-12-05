"""
adapters/apk_adapter.py

REAL Android static-analysis adapter.

Tiers of reality, strongest first:
  1. If `androguard` is importable, use it (fully parses manifest, perms,
     exported activities/services/receivers/providers, intent filters,
     allowBackup/cleartext/min-sdk, plus a bounded secret/URL grep pass
     over the APK's embedded strings) -- most accurate, never executes
     any APK code (static analysis only).
  2. Else if `apktool` is on PATH, decompile to smali (`apktool d`) and
     run the same misconfiguration checks against the decompiled
     manifest text plus a regex grep over the decompiled smali tree for
     secrets/URLs/insecure WebView patterns.
  3. Else if `aapt`/`aapt2` is on PATH, shell out to `aapt dump badging`
     (permissions/debuggable) and `aapt dump xmltree` (best-effort text
     parse of manifest attributes for exported components/allowBackup/
     cleartext) and parse its real text output.
  4. Else, fall back to our own minimal zip + binary-AXML parser below,
     which performs REAL parsing of the APK's AndroidManifest.xml bytes
     (APKs are just zip files; AndroidManifest.xml inside them is
     Android's binary XML format). This fallback requires no
     third-party packages but can only recover permissions + the
     application's debuggable flag.

Everything here is STATIC analysis of the APK file supplied locally.
No real device/emulator interaction is performed or claimed; dynamic
analysis (actually running the app on a device/emulator) would require
hardware/emulator access this environment does not have, and is
documented in README.md as a documented-but-not-automated extension
point rather than fabricated.

If none of the above can even open the file as a valid zip/manifest, the
adapter reports TOOL_UNAVAILABLE / ERROR -- it NEVER fabricates permissions,
exported components, or a debuggable flag.
"""
from __future__ import annotations

import re
import shutil
import struct
import tempfile
import zipfile
from pathlib import Path

import platform_utils
from adapters.apk_misconfig import build_misconfig_findings
from adapters.base import BaseAdapter
from models import AdapterResult, Finding, Severity, ToolStatus
from scope import ScopeManifest

DANGEROUS_PERMISSIONS = {
    "android.permission.READ_SMS", "android.permission.SEND_SMS",
    "android.permission.READ_CONTACTS", "android.permission.WRITE_CONTACTS",
    "android.permission.ACCESS_FINE_LOCATION", "android.permission.ACCESS_BACKGROUND_LOCATION",
    "android.permission.CAMERA", "android.permission.RECORD_AUDIO",
    "android.permission.READ_CALL_LOG", "android.permission.PROCESS_OUTGOING_CALLS",
    "android.permission.SYSTEM_ALERT_WINDOW", "android.permission.WRITE_EXTERNAL_STORAGE",
    "android.permission.READ_EXTERNAL_STORAGE",
}

_SECRET_RE = re.compile(
    r"(?i)(?:api[_-]?key|secret|access[_-]?token|auth[_-]?token|private[_-]?key)[\"']?\s*[:=]\s*[\"']([A-Za-z0-9_\-/+=]{10,})[\"']"
)
_URL_RE = re.compile(r"https?://[A-Za-z0-9_\-./%?=&#]+")
_WEBVIEW_JS_RE = re.compile(r"setJavaScriptEnabled\s*\(\s*true\s*\)")
_WEBVIEW_BRIDGE_RE = re.compile(r"addJavascriptInterface\s*\(")
_MAX_GREP_FILES = 400
_MAX_FILE_BYTES = 2_000_000


class ApkStaticAdapter(BaseAdapter):
    name = "apk_static_analysis"
    asset_type = "android_apk"

    def __init__(self):
        # Testability hook: if set (e.g. by a test), this APK class is used
        # instead of importing the real `androguard.core.apk.APK`. Normal
        # production runs never set this -- androguard is imported for
        # real, or the tier is skipped honestly if it is not installed.
        self._androguard_apk_cls_override = None

    def is_available(self) -> bool:
        # The zip-based fallback always works on any Python install, as
        # long as the file itself exists and is a valid APK/zip. We report
        # "available" at the adapter level; manifest-parsing availability
        # (androguard/apktool/aapt tiers) is decided per-run and reflected
        # honestly in the result message/status.
        return True

    def install_hint(self) -> str:
        return (
            platform_utils.install_hint("androguard")
            + "  |  OR install apktool: " + platform_utils.install_hint("apktool")
            + "  |  OR install aapt: " + platform_utils.install_hint("aapt")
        )

    def _run(self, target: str, manifest: ScopeManifest, **kwargs) -> AdapterResult:
        apk_path = Path(target)
        if not apk_path.exists():
            return AdapterResult(
                adapter_name=self.name, target=target, status=ToolStatus.ERROR,
                message_en=f"APK file not found: {target}",
                message_fa=f"فایل APK یافت نشد: {target}",
            )

        # Tier 1: androguard -- most complete, static-only.
        try:
            result = self._run_androguard(apk_path, target)
            if result is not None:
                return result
        except _AndroguardImportError:
            pass
        except Exception as e:  # noqa: BLE001
            return AdapterResult(
                adapter_name=self.name, target=target, status=ToolStatus.ERROR,
                message_en=f"androguard failed to parse APK: {e}",
                message_fa=f"androguard در تحلیل APK ناموفق بود: {e}",
            )

        # Tier 2: apktool decompile + static grep over smali tree.
        apktool_bin = platform_utils.resolve_tool("apktool")
        if apktool_bin:
            try:
                result = self._run_apktool(apktool_bin, apk_path, target)
                if result is not None:
                    return result
            except Exception:  # noqa: BLE001
                pass  # fall through to tier 3

        # Tier 3: aapt dump badging / xmltree.
        aapt_bin = platform_utils.resolve_tool("aapt")
        if aapt_bin:
            try:
                result = self._run_aapt(aapt_bin, apk_path, target)
                if result is not None:
                    return result
            except Exception:  # noqa: BLE001
                pass  # fall through to tier 4

        # Tier 4: our own zip + minimal binary-AXML parser (no deps)
        try:
            perms, debuggable = self._parse_with_builtin_axml(apk_path)
        except InvalidApkError as e:
            return AdapterResult(
                adapter_name=self.name, target=target, status=ToolStatus.ERROR,
                message_en=f"Could not parse APK as a valid zip/manifest: {e}",
                message_fa=f"فایل APK به‌صورت zip/مانیفست معتبر قابل‌تجزیه نبود: {e}",
            )

        info = {"debuggable": debuggable, "note": "parsed via built-in zip+AXML fallback parser"}
        findings = self._build_dangerous_perm_findings(target, perms, info["note"])
        findings += build_misconfig_findings(target, info)
        status = ToolStatus.SUCCESS if perms or debuggable is not None else ToolStatus.PARTIAL
        return AdapterResult(
            adapter_name=self.name, target=target, status=status,
            findings=findings,
            message_en=f"Parsed real AndroidManifest.xml with the built-in fallback parser "
                       f"(install androguard or apktool/aapt for a more complete analysis); "
                       f"{len(perms)} permissions found.",
            message_fa=f"مانیفست واقعی با تحلیل‌گر داخلی (fallback) بررسی شد "
                       f"(برای تحلیل کامل‌تر androguard یا apktool/aapt نصب کنید)؛ {len(perms)} مجوز یافت شد.",
            install_hint=self.install_hint() if status == ToolStatus.PARTIAL else None,
        )

    # ------------------------------------------------------------------
    # Tier 1: androguard
    # ------------------------------------------------------------------
    def _run_androguard(self, apk_path: Path, target: str):
        APK = self._androguard_apk_cls_override
        if APK is None:
            try:
                from androguard.core.apk import APK  # type: ignore  # noqa: N806
            except ImportError:
                raise _AndroguardImportError()

        apk = APK(str(apk_path))
        perms = list(apk.get_permissions())
        debuggable = bool(apk.is_debuggable())

        info = {"debuggable": debuggable, "note": "parsed via androguard"}
        try:
            info["allow_backup"] = bool(apk.get_attribute_value("application", "allowBackup"))
        except Exception:  # noqa: BLE001
            info["allow_backup"] = None
        try:
            uct = apk.get_attribute_value("application", "usesCleartextTraffic")
            info["uses_cleartext_traffic"] = (str(uct).lower() == "true") if uct is not None else None
        except Exception:  # noqa: BLE001
            info["uses_cleartext_traffic"] = None
        try:
            nsc = apk.get_attribute_value("application", "networkSecurityConfig")
            info["has_network_security_config"] = nsc is not None
        except Exception:  # noqa: BLE001
            info["has_network_security_config"] = None
        try:
            info["min_sdk"] = int(apk.get_min_sdk_version())
        except Exception:  # noqa: BLE001
            info["min_sdk"] = None

        exported_components = []
        for comp_type, getter_name in (
            ("activity", "get_activities"), ("service", "get_services"),
            ("receiver", "get_receivers"), ("provider", "get_providers"),
        ):
            getter = getattr(apk, getter_name, None)
            if not getter:
                continue
            for comp_name in getter() or []:
                try:
                    exported_val = apk.get_element(comp_type, "exported", name=comp_name)
                    permission_val = apk.get_element(comp_type, "permission", name=comp_name)
                except Exception:  # noqa: BLE001
                    exported_val, permission_val = None, None
                exported_components.append({
                    "type": comp_type, "name": comp_name,
                    "exported": str(exported_val).lower() == "true" if exported_val is not None else None,
                    "permission": permission_val,
                })
        info["exported_components"] = exported_components

        # Bounded secret/URL/WebView-bridge grep over APK's own string pool
        # (androguard exposes raw strings via get_files()/get_file()); static only.
        secrets, urls, webview_matches = [], [], []
        try:
            file_names = [f for f in apk.get_files() if f.endswith((".xml", ".js", ".json", ".dex"))][:_MAX_GREP_FILES]
            for fname in file_names:
                try:
                    raw = apk.get_file(fname)
                except Exception:  # noqa: BLE001
                    continue
                text = raw[:_MAX_FILE_BYTES].decode("utf-8", errors="ignore")
                secrets.extend(m.group(0) for m in _SECRET_RE.finditer(text))
                urls.extend(set(_URL_RE.findall(text)))
                if _WEBVIEW_JS_RE.search(text) and _WEBVIEW_BRIDGE_RE.search(text):
                    webview_matches.append(fname)
        except Exception:  # noqa: BLE001
            pass
        info["secrets_matches"] = secrets[:15]
        info["urls_found"] = sorted(set(urls))[:30]
        info["webview_js_bridge_matches"] = webview_matches[:10]

        findings = self._build_dangerous_perm_findings(target, perms, info["note"])
        findings += build_misconfig_findings(target, info)
        return AdapterResult(
            adapter_name=self.name, target=target, status=ToolStatus.SUCCESS,
            findings=findings,
            message_en=f"Parsed real AndroidManifest.xml via androguard; {len(perms)} permissions, "
                       f"{len(exported_components)} components inspected, {len(findings)} total findings.",
            message_fa=f"فایل AndroidManifest.xml واقعی با androguard تحلیل شد؛ {len(perms)} مجوز، "
                       f"{len(exported_components)} کامپوننت بررسی شد، {len(findings)} یافته کل.",
        )

    # ------------------------------------------------------------------
    # Tier 2: apktool decompile + static grep
    # ------------------------------------------------------------------
    def _run_apktool(self, apktool_bin: str, apk_path: Path, target: str):
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "decompiled"
            proc = self.run_subprocess([apktool_bin, "d", str(apk_path), "-o", str(out_dir), "-f"], timeout=180)
            manifest_path = out_dir / "AndroidManifest.xml"
            if not manifest_path.exists():
                return None  # let caller fall through to the next tier

            manifest_text = manifest_path.read_text(encoding="utf-8", errors="replace")
            perms = re.findall(r'uses-permission[^>]*android:name="([\w.]+)"', manifest_text)
            info = {
                "debuggable": "android:debuggable=\"true\"" in manifest_text,
                "note": "parsed via apktool-decompiled AndroidManifest.xml",
                "allow_backup": "android:allowBackup=\"true\"" in manifest_text or
                                 "android:allowBackup" not in manifest_text,
                "uses_cleartext_traffic": "android:usesCleartextTraffic=\"true\"" in manifest_text,
                "has_network_security_config": "networkSecurityConfig" in manifest_text,
                "exported_components": self._regex_exported_components(manifest_text),
            }
            min_sdk_match = re.search(r'minSdkVersion="(\d+)"', manifest_text)
            info["min_sdk"] = int(min_sdk_match.group(1)) if min_sdk_match else None

            grep = self._grep_decompiled_tree(out_dir)
            info.update(grep)

            findings = self._build_dangerous_perm_findings(target, perms, info["note"])
            findings += build_misconfig_findings(target, info)
            return AdapterResult(
                adapter_name=self.name, target=target, status=ToolStatus.SUCCESS,
                findings=findings, raw_output=proc.stdout[:5000],
                message_en=f"Decompiled via apktool and statically analyzed; {len(perms)} permissions, "
                           f"{len(findings)} total findings.",
                message_fa=f"با apktool دیکامپایل و به‌صورت استاتیک تحلیل شد؛ {len(perms)} مجوز، "
                           f"{len(findings)} یافته کل.",
            )

    # ------------------------------------------------------------------
    # Tier 3: aapt
    # ------------------------------------------------------------------
    def _run_aapt(self, aapt_bin: str, apk_path: Path, target: str):
        proc = self.run_subprocess([aapt_bin, "dump", "badging", str(apk_path)], timeout=120)
        perms = re.findall(r"uses-permission:.*name='([\w.]+)'", proc.stdout)
        debuggable = "application-debuggable" in proc.stdout
        min_sdk_match = re.search(r"sdkVersion:'(\d+)'", proc.stdout)

        xmltree_text = ""
        try:
            xmltree_proc = self.run_subprocess([aapt_bin, "dump", "xmltree", str(apk_path), "AndroidManifest.xml"], timeout=120)
            xmltree_text = xmltree_proc.stdout
        except Exception:  # noqa: BLE001
            pass

        info = {
            "debuggable": debuggable,
            "note": "parsed via aapt dump badging/xmltree",
            "allow_backup": "allowBackup" not in xmltree_text or "allowBackup(0x...)=true" in xmltree_text
                            or "allowBackup=true" in xmltree_text,
            "uses_cleartext_traffic": "usesCleartextTraffic" in xmltree_text and "false" not in xmltree_text,
            "has_network_security_config": "networkSecurityConfig" in xmltree_text,
            "exported_components": self._regex_exported_components(xmltree_text),
            "min_sdk": int(min_sdk_match.group(1)) if min_sdk_match else None,
        }
        findings = self._build_dangerous_perm_findings(target, perms, info["note"])
        findings += build_misconfig_findings(target, info)
        if not perms and not debuggable and not findings:
            return None
        return AdapterResult(
            adapter_name=self.name, target=target, status=ToolStatus.SUCCESS,
            findings=findings, raw_output=proc.stdout[:10000],
            message_en=f"Parsed real aapt output; {len(perms)} permissions, {len(findings)} total findings.",
            message_fa=f"خروجی واقعی aapt تحلیل شد؛ {len(perms)} مجوز، {len(findings)} یافته کل.",
        )

    # ------------------------------------------------------------------
    # Shared helpers
    # ------------------------------------------------------------------
    @staticmethod
    def _regex_exported_components(text: str) -> list:
        """Best-effort text-based detection of exported components with
        no permission attribute, over apktool/aapt textual manifest
        dumps. Conservative: only flags a component block that contains
        exported="true" or has an <intent-filter> (implicitly exported on
        older targetSdk) and does NOT contain a permission attribute in
        the same block."""
        components = []
        block_re = re.compile(
            r"<(activity|service|receiver|provider)\b([^>]*)>(.*?)</\1>|<(activity|service|receiver|provider)\b([^/>]*)/>",
            re.DOTALL,
        )
        for m in block_re.finditer(text):
            tag = m.group(1) or m.group(4)
            attrs = (m.group(2) or m.group(5) or "")
            body = m.group(3) or ""
            name_match = re.search(r'android:name="([\w.$]+)"', attrs)
            name = name_match.group(1) if name_match else "?"
            exported_match = re.search(r'android:exported="(true|false)"', attrs)
            has_intent_filter = "<intent-filter" in body
            if exported_match:
                exported = exported_match.group(1) == "true"
            else:
                exported = has_intent_filter  # implicit export pre-API31 when an intent-filter exists
            permission_match = re.search(r'android:permission="([\w.]+)"', attrs)
            components.append({
                "type": tag, "name": name, "exported": exported,
                "permission": permission_match.group(1) if permission_match else None,
            })
        return components

    @staticmethod
    def _grep_decompiled_tree(root_dir: Path) -> dict:
        secrets, urls, webview_matches = [], [], []
        count = 0
        for path in root_dir.rglob("*"):
            if count >= _MAX_GREP_FILES:
                break
            if not path.is_file() or path.suffix not in (".smali", ".xml", ".js", ".json"):
                continue
            count += 1
            try:
                text = path.read_text(encoding="utf-8", errors="ignore")[:_MAX_FILE_BYTES]
            except OSError:
                continue
            secrets.extend(m.group(0) for m in _SECRET_RE.finditer(text))
            urls.extend(_URL_RE.findall(text))
            if _WEBVIEW_JS_RE.search(text) and _WEBVIEW_BRIDGE_RE.search(text):
                webview_matches.append(str(path.relative_to(root_dir)))
        return {
            "secrets_matches": secrets[:15],
            "urls_found": sorted(set(urls))[:30],
            "webview_js_bridge_matches": webview_matches[:10],
        }

    @staticmethod
    def _build_dangerous_perm_findings(target: str, perms: list, note: str) -> list:
        """Original dangerous-permission + full-permission-list findings,
        preserved from the first build for backward compatibility."""
        findings = []
        dangerous_found = sorted(set(perms) & DANGEROUS_PERMISSIONS)
        if dangerous_found:
            findings.append(
                Finding(
                    title_en=f"{len(dangerous_found)} dangerous permission(s) declared",
                    title_fa=f"{len(dangerous_found)} مجوز حساس در مانیفست اعلام شده است",
                    description_en=f"APK declares dangerous permissions: {', '.join(dangerous_found)} ({note}).",
                    description_fa=f"این APK مجوزهای زیر را اعلام کرده است: {', '.join(dangerous_found)} ({note}).",
                    severity=Severity.MEDIUM,
                    source_tool="apk_static_analysis",
                    target=target,
                    evidence=", ".join(dangerous_found),
                    recommendation_en="Confirm each dangerous permission is strictly necessary for app functionality.",
                    recommendation_fa="بررسی کنید هر مجوز حساس واقعاً برای عملکرد اپ لازم است.",
                )
            )
        findings.append(
            Finding(
                title_en=f"Total declared permissions: {len(perms)}",
                title_fa=f"تعداد کل مجوزهای اعلام‌شده: {len(perms)}",
                description_en=f"Full permission list ({note}): {', '.join(perms) if perms else '(none found)'}",
                description_fa=f"فهرست کامل مجوزها ({note}): {', '.join(perms) if perms else '(موردی یافت نشد)'}",
                severity=Severity.INFO,
                source_tool="apk_static_analysis",
                target=target,
                evidence=", ".join(perms),
                recommendation_en="Review the full permission list against the principle of least privilege.",
                recommendation_fa="فهرست کامل مجوزها را بر اساس اصل حداقل دسترسی بررسی کنید.",
            )
        )
        return findings

    @staticmethod
    def _parse_with_builtin_axml(apk_path: Path):
        """Zip-open the APK and run a minimal binary-AXML parser against
        AndroidManifest.xml to extract uses-permission names and the
        application's debuggable attribute. Real parsing of real bytes --
        no fabricated data. Raises InvalidApkError if the file is not a
        valid zip or lacks a manifest."""
        try:
            with zipfile.ZipFile(apk_path) as z:
                try:
                    manifest_bytes = z.read("AndroidManifest.xml")
                except KeyError:
                    raise InvalidApkError("AndroidManifest.xml not found inside archive")
        except zipfile.BadZipFile as e:
            raise InvalidApkError(f"not a valid zip/APK file ({e})")

        return parse_binary_axml(manifest_bytes)


class InvalidApkError(Exception):
    pass


class _AndroguardImportError(Exception):
    """Internal sentinel used to fall through from the androguard tier
    without being confused with a real parsing failure."""


# ---------------------------------------------------------------------------
# Minimal binary AXML (Android Binary XML) parser.
#
# This implements just enough of the documented AXML chunk format to pull
# out the global string pool and then scan START_TAG / ATTRIBUTE records
# for "uses-permission"/"name" and "application"/"debuggable". It is
# intentionally conservative: if the structure does not match expectations
# it raises/returns empty rather than guessing.
#
# Format reference (public, widely documented): a RES_XML header, followed
# by a RES_STRING_POOL_TYPE chunk, then a stream of RES_XML_START_ELEMENT_TYPE
# / RES_XML_ATTRIBUTE chunks.
# ---------------------------------------------------------------------------
RES_STRING_POOL_TYPE = 0x0001
RES_XML_START_ELEMENT_TYPE = 0x0102
RES_XML_END_ELEMENT_TYPE = 0x0103


def _read_u16(buf, off):
    return struct.unpack_from("<H", buf, off)[0]


def _read_u32(buf, off):
    return struct.unpack_from("<I", buf, off)[0]


def _decode_string_pool(buf, pool_start):
    chunk_size = _read_u32(buf, pool_start + 4)
    string_count = _read_u32(buf, pool_start + 8)
    flags = _read_u32(buf, pool_start + 16)
    strings_start = _read_u32(buf, pool_start + 20)
    is_utf8 = bool(flags & 0x100)

    offsets = [
        _read_u32(buf, pool_start + 28 + 4 * i) for i in range(string_count)
    ]
    strings = []
    base = pool_start + strings_start
    for off in offsets:
        pos = base + off
        try:
            if is_utf8:
                # length is encoded in 1-2 bytes (utf8 length), then 1-2 bytes char length
                _len8, pos2 = _read_len8(buf, pos)
                str_len, pos3 = _read_len8(buf, pos2)
                raw = buf[pos3:pos3 + str_len]
                strings.append(raw.decode("utf-8", errors="replace"))
            else:
                str_len = _read_u16(buf, pos)
                pos2 = pos + 2
                raw = buf[pos2:pos2 + str_len * 2]
                strings.append(raw.decode("utf-16-le", errors="replace"))
        except Exception:
            strings.append("")
    return strings, pool_start + chunk_size


def _read_len8(buf, pos):
    first = buf[pos]
    if first & 0x80:
        second = buf[pos + 1]
        length = ((first & 0x7F) << 8) | second
        return length, pos + 2
    return first, pos + 1


def parse_binary_axml(buf: bytes):
    """Return (permissions: list[str], debuggable: bool|None)."""
    if len(buf) < 8:
        raise InvalidApkError("manifest too short to be valid AXML")

    strings = []
    pos = 8  # skip RES_XML header (type/headerSize/size, 2+2+4=8 bytes)
    found_pool = False
    while pos + 8 <= len(buf):
        chunk_type = _read_u16(buf, pos)
        if chunk_type == RES_STRING_POOL_TYPE:
            strings, pos = _decode_string_pool(buf, pos)
            found_pool = True
            break
        chunk_size = _read_u32(buf, pos + 4)
        if chunk_size <= 0:
            break
        pos += chunk_size

    if not found_pool:
        raise InvalidApkError("no string pool chunk found -- not a recognizable AXML structure")

    permissions = set()
    debuggable = None

    # Scan remaining buffer for START_ELEMENT chunks (type 0x0102) and pull
    # attribute name/value string-pool indices heuristically.
    scan_pos = pos
    while scan_pos + 8 <= len(buf):
        try:
            chunk_type = _read_u16(buf, scan_pos)
        except struct.error:
            break
        if chunk_type == RES_XML_START_ELEMENT_TYPE:
            try:
                chunk_size = _read_u32(buf, scan_pos + 4)
                # ResXMLTree_attrExt (per AOSP spec), starting at offset 16
                # from the chunk start: namespaceURI(u32)@16, name(u32)@20,
                # attributeStart(u16)@24, attributeSize(u16)@26, attributeCount(u16)@28
                name_idx = _read_u32(buf, scan_pos + 20)
                attr_start = _read_u16(buf, scan_pos + 24)
                attr_size = _read_u16(buf, scan_pos + 26)
                attr_count = _read_u16(buf, scan_pos + 28)
                tag_name = strings[name_idx] if 0 <= name_idx < len(strings) else ""

                attrs_base = scan_pos + 20 + attr_start
                for i in range(attr_count):
                    a_off = attrs_base + i * attr_size
                    attr_name_idx = _read_u32(buf, a_off + 4)
                    # ResXMLTree_attribute: ns@0, name@4, rawValue@8,
                    # typedValue (Res_value: size u16@12, res0 u8@14, dataType u8@15, data u32@16)
                    raw_val_idx = _read_u32(buf, a_off + 8)
                    val_type = buf[a_off + 15] if a_off + 15 < len(buf) else 0
                    val_data = _read_u32(buf, a_off + 16)

                    attr_name = strings[attr_name_idx] if 0 <= attr_name_idx < len(strings) else ""

                    if tag_name == "uses-permission" and attr_name == "name":
                        if 0 <= raw_val_idx < len(strings) and strings[raw_val_idx]:
                            permissions.add(strings[raw_val_idx])
                    if tag_name == "application" and attr_name == "debuggable":
                        # boolean attrs are typically typed (TYPE_INT_BOOLEAN=0x12), value in val_data
                        debuggable = bool(val_data)

                if chunk_size <= 0:
                    break
                scan_pos += chunk_size
                continue
            except (struct.error, IndexError):
                scan_pos += 4
                continue
        else:
            chunk_size = _read_u32(buf, scan_pos + 4) if scan_pos + 8 <= len(buf) else 0
            if chunk_size <= 0:
                scan_pos += 4
            else:
                scan_pos += chunk_size

    return sorted(permissions), debuggable
