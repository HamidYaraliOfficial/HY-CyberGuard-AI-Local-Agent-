"""
Tests for the deepened Android static-analysis checks:
  - adapters/apk_misconfig.py shared finding builder
  - ApkStaticAdapter._regex_exported_components (apktool/aapt text tier)
  - ApkStaticAdapter._grep_decompiled_tree (secret/URL/WebView-bridge grep)
  - Tier-1 androguard path via the adapter's `_androguard_apk_cls_override`
    testability hook (androguard itself is NOT installed in this sandbox /
    CI; the override lets us exercise the real Tier-1 code path -- manifest
    parsing, exported-component inspection, finding construction -- without
    needing the real package installed or monkeypatching sys.modules).
"""
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from adapters.apk_adapter import ApkStaticAdapter
from adapters.apk_misconfig import build_misconfig_findings
from models import ToolStatus, VerificationStatus
from scope import ScopeManifest, ScopeTarget


def _approved_manifest(targets):
    m = ScopeManifest(owner_name="tester", authorization_statement="I own these", targets=targets)
    m.approved = True
    return m


# ---------------------------------------------------------------------
# apk_misconfig.py
# ---------------------------------------------------------------------
def test_misconfig_flags_debuggable_and_allowbackup_and_cleartext():
    info = {
        "debuggable": True, "allow_backup": True, "uses_cleartext_traffic": True,
        "has_network_security_config": False, "min_sdk": 15,
        "exported_components": [{"type": "activity", "name": "com.x.Main", "exported": True, "permission": None}],
        "note": "test",
    }
    findings = build_misconfig_findings("target.apk", info)
    titles = " ".join(f.title_en for f in findings)
    assert "debuggable" in titles.lower()
    assert "allowBackup" in titles
    assert "Cleartext" in titles
    assert "Network Security Config" in titles
    assert "Exported activity" in titles
    assert "minSdkVersion" in titles


def test_misconfig_webview_bridge_is_suspected_not_confirmed():
    info = {"webview_js_bridge_matches": ["com/x/MainActivity.smali"]}
    findings = build_misconfig_findings("target.apk", info)
    assert len(findings) == 1
    assert findings[0].verification_status == VerificationStatus.SUSPECTED


def test_misconfig_secrets_grep_is_suspected_not_confirmed():
    info = {"secrets_matches": ["api_key=\"AKIA1234567890ABCD\""]}
    findings = build_misconfig_findings("target.apk", info)
    assert len(findings) == 1
    assert findings[0].verification_status == VerificationStatus.SUSPECTED


def test_misconfig_no_false_positives_on_clean_info():
    info = {"debuggable": False, "allow_backup": False, "uses_cleartext_traffic": False,
            "has_network_security_config": True, "min_sdk": 30, "exported_components": []}
    findings = build_misconfig_findings("target.apk", info)
    assert findings == []


# ---------------------------------------------------------------------
# _regex_exported_components (apktool/aapt textual manifest tier)
# ---------------------------------------------------------------------
def test_regex_exported_components_flags_intent_filter_without_permission():
    manifest_text = """
    <activity android:name="com.example.MainActivity">
      <intent-filter>
        <action android:name="android.intent.action.MAIN"/>
      </intent-filter>
    </activity>
    <service android:name="com.example.SafeService" android:exported="false"></service>
    """
    components = ApkStaticAdapter._regex_exported_components(manifest_text)
    main_activity = next(c for c in components if c["name"] == "com.example.MainActivity")
    assert main_activity["exported"] is True
    assert main_activity["permission"] is None
    safe_service = next(c for c in components if c["name"] == "com.example.SafeService")
    assert safe_service["exported"] is False


def test_regex_exported_components_respects_permission_guard():
    manifest_text = (
        '<receiver android:name="com.example.GuardedReceiver" android:exported="true" '
        'android:permission="com.example.MY_PERM"></receiver>'
    )
    components = ApkStaticAdapter._regex_exported_components(manifest_text)
    assert components[0]["exported"] is True
    assert components[0]["permission"] == "com.example.MY_PERM"


# ---------------------------------------------------------------------
# _grep_decompiled_tree
# ---------------------------------------------------------------------
def test_grep_decompiled_tree_finds_secret_url_and_webview_bridge(tmp_path):
    (tmp_path / "MainActivity.smali").write_text(
        'webview.setJavaScriptEnabled(true);\n'
        'webview.addJavascriptInterface(jsBridge, "Android");\n'
        'String url = "https://api.example.com/v1/data";\n'
        'api_key = "sk_live_1234567890abcdef";\n'
    )
    result = ApkStaticAdapter._grep_decompiled_tree(tmp_path)
    assert result["webview_js_bridge_matches"]
    assert any("api.example.com" in u for u in result["urls_found"])
    assert result["secrets_matches"]


def test_grep_decompiled_tree_empty_on_clean_source(tmp_path):
    (tmp_path / "Clean.smali").write_text("invoke-static {}, Lcom/example/Clean;->doNothing()V\n")
    result = ApkStaticAdapter._grep_decompiled_tree(tmp_path)
    assert result["webview_js_bridge_matches"] == []
    assert result["secrets_matches"] == []


# ---------------------------------------------------------------------
# Tier 1: androguard, exercised via the adapter's injection hook (real
# androguard is not installed in this sandbox / typical CI runner).
# ---------------------------------------------------------------------
class _FakeAndroguardAPK:
    """Stand-in for androguard.core.apk.APK, injected via
    adapter._androguard_apk_cls_override -- a real constructor call
    (APK(str(apk_path))) still happens, matching production code shape."""

    perms = []
    debuggable = False
    exported_map = {}

    def __init__(self, path):
        self.path = path

    def get_permissions(self):
        return type(self).perms

    def is_debuggable(self):
        return type(self).debuggable

    def get_attribute_value(self, *_a, **_kw):
        return None

    def get_min_sdk_version(self):
        return 21

    def get_activities(self):
        return list(type(self).exported_map.keys())

    def get_services(self):
        return []

    def get_receivers(self):
        return []

    def get_providers(self):
        return []

    def get_element(self, comp_type, attr, name=None):
        info = type(self).exported_map.get(name, {})
        return info.get(attr)

    def get_files(self):
        return []

    def get_file(self, name):
        return b""


def test_androguard_tier_used_when_importable(tmp_path):
    apk_path = tmp_path / "fake.apk"
    apk_path.write_bytes(b"PK\x03\x04fake-not-a-real-zip-but-androguard-is-mocked-so-irrelevant")

    manifest = _approved_manifest([ScopeTarget(identifier=str(apk_path), asset_type="android_apk")])
    adapter = ApkStaticAdapter()

    _FakeAndroguardAPK.perms = ["android.permission.CAMERA", "android.permission.INTERNET"]
    _FakeAndroguardAPK.debuggable = True
    _FakeAndroguardAPK.exported_map = {"com.example.MainActivity": {"exported": "true", "permission": None}}
    adapter._androguard_apk_cls_override = _FakeAndroguardAPK

    result = adapter.run(str(apk_path), manifest)

    assert result.status == ToolStatus.SUCCESS
    titles = " ".join(f.title_en for f in result.findings)
    assert "debuggable" in titles.lower()
    assert "dangerous permission" in titles.lower()
