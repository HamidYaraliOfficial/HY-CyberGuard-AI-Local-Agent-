"""
adapters/apk_misconfig.py

Shared, tier-agnostic Android misconfiguration checks. Every tier of
adapters/apk_adapter.py (androguard / apktool+aapt / built-in AXML
fallback) can supply however much of the `info` dict it was able to
really parse -- a tier that cannot determine a field simply leaves it
as None, and this module never fabricates a value for a missing field.

Checks performed, from REAL manifest/resource/decompiled-source data
only:
  - android:debuggable=true
  - android:allowBackup=true (default true if unspecified -- flagged
    as informational since we cannot always be certain the manifest
    omitted it on purpose)
  - cleartext traffic permitted (android:usesCleartextTraffic=true, or
    its absence on targetSdk < 28 where cleartext is allowed by default)
  - missing network-security-config (no android:networkSecurityConfig
    attribute found)
  - exported activity/service/receiver/provider with no permission guard
  - minSdkVersion informational notice if unusually low (< 21)
  - WebView setJavaScriptEnabled(true) + addJavascriptInterface(...) in
    the SAME decompiled source neighborhood -- reported as SUSPECTED
    (regex-based pattern match on decompiled text, not a confirmed
    live-code-execution proof)
"""
from __future__ import annotations

from models import Finding, Severity, VerificationStatus

_LOW_MIN_SDK_THRESHOLD = 21


def build_misconfig_findings(target: str, info: dict) -> list:
    findings = []

    if info.get("debuggable"):
        findings.append(Finding(
            title_en="Application is debuggable (android:debuggable=true)",
            title_fa="اپلیکیشن قابل‌دیباگ است (android:debuggable=true)",
            description_en=f"The manifest marks the application as debuggable ({info.get('note', '')}).",
            description_fa=f"مانیفست اپلیکیشن را قابل‌دیباگ علامت زده است ({info.get('note', '')}).",
            severity=Severity.HIGH, source_tool="apk_static_analysis", target=target,
            evidence="android:debuggable=true",
            recommendation_en="Rebuild the release APK with debuggable=false.",
            recommendation_fa="نسخه انتشار APK را با debuggable=false دوباره بسازید.",
        ))

    if info.get("allow_backup"):
        findings.append(Finding(
            title_en="android:allowBackup=true (or unspecified/default)",
            title_fa="android:allowBackup=true (یا نامشخص/پیش‌فرض)",
            description_en="The application permits full backup via adb backup, which can expose app data on "
                           "a rooted/physically-accessed device. Confirm this is intentional.",
            description_fa="اپلیکیشن اجازه پشتیبان‌گیری کامل از طریق adb backup را می‌دهد که می‌تواند داده‌های "
                           "اپلیکیشن را روی دستگاه روت‌شده/در دسترس فیزیکی افشا کند. از عمدی بودن این مورد مطمئن شوید.",
            severity=Severity.LOW, source_tool="apk_static_analysis", target=target,
            evidence="android:allowBackup",
            recommendation_en="Set android:allowBackup=\"false\" unless backup is explicitly required.",
            recommendation_fa="مگر اینکه پشتیبان‌گیری صراحتاً لازم باشد، android:allowBackup=\"false\" را تنظیم کنید.",
        ))

    if info.get("uses_cleartext_traffic"):
        findings.append(Finding(
            title_en="Cleartext (unencrypted HTTP) traffic permitted",
            title_fa="ترافیک غیررمزنگاری‌شده (HTTP) مجاز است",
            description_en="android:usesCleartextTraffic=true (or no Network Security Config restricting it), "
                           "allowing plaintext HTTP traffic that can be intercepted/tampered with on the network.",
            description_fa="android:usesCleartextTraffic=true (یا عدم وجود Network Security Config محدودکننده) "
                           "است که اجازه ترافیک HTTP ساده را می‌دهد که می‌تواند در شبکه شنود/دستکاری شود.",
            severity=Severity.MEDIUM, source_tool="apk_static_analysis", target=target,
            evidence="android:usesCleartextTraffic / missing networkSecurityConfig",
            recommendation_en="Disable cleartext traffic and enforce TLS via a Network Security Config.",
            recommendation_fa="ترافیک غیررمزنگاری‌شده را غیرفعال کنید و TLS را از طریق Network Security Config الزامی کنید.",
        ))

    if info.get("has_network_security_config") is False:
        findings.append(Finding(
            title_en="No Network Security Config declared",
            title_fa="هیچ Network Security Config اعلام نشده است",
            description_en="The manifest does not reference android:networkSecurityConfig; the app relies on "
                           "Android's platform defaults for TLS/cleartext policy instead of an explicit policy.",
            description_fa="مانیفست به android:networkSecurityConfig ارجاع نمی‌دهد؛ اپلیکیشن به‌جای یک سیاست "
                           "صریح، به پیش‌فرض‌های پلتفرم اندروید برای سیاست TLS/متن‌ساده وابسته است.",
            severity=Severity.LOW, source_tool="apk_static_analysis", target=target,
            evidence="networkSecurityConfig attribute not found",
            recommendation_en="Add an explicit Network Security Config pinning/restricting allowed connections.",
            recommendation_fa="یک Network Security Config صریح برای محدودکردن/پین‌کردن اتصالات مجاز اضافه کنید.",
        ))

    for comp in info.get("exported_components", []) or []:
        if comp.get("exported") and not comp.get("permission"):
            findings.append(Finding(
                title_en=f"Exported {comp.get('type', 'component')} without a permission guard: {comp.get('name', '?')}",
                title_fa=f"{comp.get('type', 'کامپوننت')} صادرشده بدون محافظ مجوز: {comp.get('name', '؟')}",
                description_en=f"{comp.get('name')} is exported (directly or implicitly via an intent-filter) "
                               f"and declares no android:permission, so any other app on the device can invoke it.",
                description_fa=f"{comp.get('name')} صادر شده است (مستقیم یا به‌طور ضمنی از طریق intent-filter) و "
                               f"هیچ android:permission اعلام نکرده، بنابراین هر اپلیکیشن دیگری روی دستگاه می‌تواند آن را فراخوانی کند.",
                severity=Severity.MEDIUM, source_tool="apk_static_analysis", target=target,
                evidence=f"exported=true, permission=None, type={comp.get('type')}",
                recommendation_en="Add an android:permission guard, or set exported=\"false\" if it is not meant "
                                   "to be invoked by other apps.",
                recommendation_fa="یک محافظ android:permission اضافه کنید یا در صورتی که قرار نیست توسط سایر "
                                   "اپلیکیشن‌ها فراخوانی شود، exported=\"false\" را تنظیم کنید.",
            ))

    min_sdk = info.get("min_sdk")
    if isinstance(min_sdk, int) and min_sdk < _LOW_MIN_SDK_THRESHOLD:
        findings.append(Finding(
            title_en=f"Low minSdkVersion={min_sdk} (informational)",
            title_fa=f"minSdkVersion پایین={min_sdk} (اطلاع‌رسانی)",
            description_en=f"minSdkVersion is {min_sdk}, below Android {_LOW_MIN_SDK_THRESHOLD} (Lollipop). "
                           f"Older platform versions miss many modern security hardening defaults.",
            description_fa=f"minSdkVersion برابر {min_sdk} است، پایین‌تر از اندروید {_LOW_MIN_SDK_THRESHOLD} "
                           f"(Lollipop). نسخه‌های قدیمی‌تر پلتفرم فاقد بسیاری از سخت‌سازی‌های امنیتی مدرن هستند.",
            severity=Severity.INFO, source_tool="apk_static_analysis", target=target,
            evidence=f"minSdkVersion={min_sdk}",
            recommendation_en="Consider raising minSdkVersion if your user base allows it.",
            recommendation_fa="در صورت امکان با توجه به کاربران خود، minSdkVersion را افزایش دهید.",
        ))

    if info.get("webview_js_bridge_matches"):
        for match in info["webview_js_bridge_matches"][:10]:
            findings.append(Finding(
                title_en="[SUSPECTED] WebView setJavaScriptEnabled + addJavascriptInterface pattern detected",
                title_fa="[مشکوک] الگوی setJavaScriptEnabled + addJavascriptInterface در WebView شناسایی شد",
                description_en=f"Decompiled source contains both JavaScript-enabling and native-bridge-exposing "
                               f"WebView calls near: {match}. This pattern has historically enabled remote code "
                               f"execution via untrusted web content on older Android versions.",
                description_fa=f"کد دیکامپایل‌شده هم فعال‌سازی جاوااسکریپت و هم افشای پل بومی WebView را نزدیک به "
                               f"{match} دارد. این الگو در گذشته امکان اجرای کد از راه دور از طریق محتوای وب "
                               f"نامعتبر را در نسخه‌های قدیمی‌تر اندروید فراهم کرده است.",
                severity=Severity.MEDIUM, source_tool="apk_static_analysis(decompiled_grep)", target=target,
                evidence=match, verification_status=VerificationStatus.SUSPECTED,
                confidence_note_en="Regex pattern match over decompiled source -- verify manually; not a "
                                   "confirmed live code-execution proof.",
                confidence_note_fa="تطابق الگوی regex روی کد دیکامپایل‌شده -- به صورت دستی تأیید کنید؛ اثبات "
                                   "قطعی اجرای کد زنده نیست.",
                recommendation_en="Avoid exposing addJavascriptInterface to WebViews that can load untrusted/"
                                   "remote content; restrict to API 17+ with @JavascriptInterface annotations.",
                recommendation_fa="از افشای addJavascriptInterface به WebViewهایی که می‌توانند محتوای نامعتبر/"
                                   "ریموت بارگذاری کنند پرهیز کنید؛ به API 17+ با حاشیه‌نویسی @JavascriptInterface محدود کنید.",
            ))

    if info.get("secrets_matches"):
        for match in info["secrets_matches"][:15]:
            findings.append(Finding(
                title_en="[SUSPECTED] Possible hardcoded secret/API key/URL in decompiled strings",
                title_fa="[مشکوک] احتمال وجود رمز/کلید API/آدرس هاردکدشده در رشته‌های دیکامپایل‌شده",
                description_en=f"Static string-grep over decompiled/extracted strings matched a secret-like "
                               f"pattern: {match}",
                description_fa=f"بررسی استاتیک رشته‌های دیکامپایل‌شده/استخراج‌شده الگویی شبیه رمز را مطابقت داد: {match}",
                severity=Severity.MEDIUM, source_tool="apk_static_analysis(decompiled_grep)", target=target,
                evidence=match, verification_status=VerificationStatus.SUSPECTED,
                confidence_note_en="Heuristic regex match -- confirm manually, may be a false positive.",
                confidence_note_fa="تطابق regex ابتکاری -- به صورت دستی تأیید کنید، ممکن است مثبت کاذب باشد.",
                recommendation_en="Move secrets out of the client binary into server-side config / secure storage.",
                recommendation_fa="رمزها را از باینری کلاینت خارج کرده و به پیکربندی سمت سرور/ذخیره‌سازی امن منتقل کنید.",
            ))

    return findings
