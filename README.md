# HY CyberGuard AI — Local Agent / نسخه محلی عامل ارزیابی امنیتی

> **v2 update reaffirmation / تاکید نسخه ۲:** everything below about "no exploitation" is unchanged and is a
> PERMANENT design boundary, not a temporary limitation -- see §2b for exactly what got deeper in v2.

**English below / فارسی در ادامه**

---

## ⚠️ READ THIS FIRST — Scope & Legality / مهم: مرز قانونی و دامنه مجاز

This tool is designed to be downloaded and **run entirely on YOUR OWN
machine** against targets **you own or are explicitly authorized in
writing to test**. It never calls out to any HY/third-party server; it
only drives real, locally-installed security tools (nmap, OWASP ZAP,
pip-audit, semgrep, gitleaks, trivy, testssl.sh, androguard/apktool,
MobSF) that *you* choose to install, against targets *you* list in a
Scope Manifest and *approve* through the built-in approval gates.

**This is an assessment/scanning platform, not an exploitation
framework.** No brute-force, denial-of-service, credential-stuffing,
exploitation, or destructive capability exists anywhere in this
codebase, and the `PROHIBITED_OPERATIONS` guard actively blocks any
attempt to introduce one. That boundary is not weakened by installing
real tools — it is enforced identically whether an adapter is a stub or
fully wired to a real scanner.

این ابزار برای دانلود و اجرای کامل روی **دستگاه خودِ شما** طراحی شده است،
فقط علیه اهدافی که **مالک آن‌ها هستید یا مجوز صریح و کتبی برای آزمون آن‌ها
دارید**. این ابزار هیچ ارتباطی با سرورهای HY یا شخص ثالث ندارد؛ فقط ابزارهای
امنیتی واقعی که *خودِ شما* نصب می‌کنید (nmap، OWASP ZAP، pip-audit، semgrep،
gitleaks، trivy، testssl.sh، androguard/apktool، MobSF) را علیه اهدافی که
*خودِ شما* در یک «بیانیه دامنه» (Scope Manifest) فهرست و از طریق گیت‌های
تاییدِ داخلی *تایید* می‌کنید، اجرا می‌کند.

**این یک پلتفرم ارزیابی/اسکن است، نه یک فریم‌ورک بهره‌برداری.** هیچ قابلیت
brute-force، DoS، credential-stuffing، بهره‌برداری یا مخرب در این کدبیس وجود
ندارد، و محافظ `PROHIBITED_OPERATIONS` فعالانه هر تلاشی برای افزودن چنین
قابلیتی را مسدود می‌کند. این مرز با نصب ابزارهای واقعی ضعیف نمی‌شود — چه
آداپتر یک stub باشد چه کاملاً به یک اسکنر واقعی وصل شده باشد، این مرز یکسان
اجرا می‌شود.

---

## 1. What this is / این ابزار چیست

`hy_ucap_local` is a local, cross-platform (Windows / Linux / macOS)
command-line tool implementing an execution-oriented cybersecurity
assessment workflow:

1. **Scope Manifest** — you declare exactly which hosts/CIDRs, URLs,
   source-code paths, and Android APKs are in scope, plus an explicit
   ownership/authorization statement.
2. **Four approval gates** — Scope approval, Plan approval, a
   Sensitive-Action gate (reserved; no adapter in this build is
   state-changing), and a final Report step.
3. **Autonomy rule** — once Scope + Plan are approved, every
   applicable/available adapter runs automatically against every
   in-scope target, without re-prompting per check.
4. **Execution-honesty status enum** — every adapter reports exactly
   one of `SUCCESS / PARTIAL / TOOL_UNAVAILABLE / NOT_ASSESSED /
   SKIPPED_OUT_OF_SCOPE / BLOCKED_PROHIBITED / ERROR / TIMEOUT`. Nothing
   is ever fabricated: if a tool is missing, the result says so and
   gives an install hint — it does not pretend to have scanned.
5. **Bilingual (Persian + English) Markdown report** at the end, with
   an "Execution Honesty Ledger" showing exactly what ran vs. what was
   skipped/unavailable.

---

## 2. What is REAL today, with zero installs / چه بخش‌هایی همین امروز واقعی و بدون نصب هستند

These run with **only the Python standard library** — nothing to install:

| Adapter | What it really does |
|---|---|
| `python_ast_linter` | Real AST parsing of your Python source: flags `eval/exec`, `subprocess(shell=True)`, `os.system`, `pickle.loads`, `yaml.load` without SafeLoader, weak hashes (md5/sha1), bare `except:`, hardcoded-secret-looking assignments — with real file/line evidence. |
| `http_header_tls_checker` | Real HTTP(S) GET + real TLS handshake (via `urllib`, `ssl`, `socket`) against an in-scope URL. Reports missing security headers, server-banner disclosure, insecure cookies, and TLS certificate/protocol status — no fabricated data, ever. |
| `apk_static_analysis` (fallback tier) | Real zip-opens the APK and parses the real binary AndroidManifest.xml bytes with a built-in minimal AXML parser — extracts real permissions and the real `debuggable` flag, no third-party package required. |
| Scope engine / approval gates / Tool Broker / PROHIBITED_OPERATIONS guard | Fully real, fully enforced, zero dependencies. |
| `doctor` command | Runs real `shutil.which()` checks for every external tool, right now, on your machine. |

## 3. What becomes REAL once you install the tool yourself / با نصب ابزار واقعی توسط خودتان فعال می‌شود

| Tool | Adapter | One-line install hint (Linux / macOS / Windows) |
|---|---|---|
| **nmap** | `nmap` (real argv: `nmap -sV -T3 --max-rate <=200 -oX - <target>`, real XML parsed) | `sudo apt install nmap` / `brew install nmap` / `choco install nmap` |
| **OWASP ZAP** | `zap_baseline` (real `zap-baseline.py -t <url> -J report.json`, real JSON parsed) | `sudo apt install zaproxy` / `brew install --cask owasp-zap` / download from zaproxy.org (or docker image on any OS) |
| **testssl.sh** | `testssl` (real `testssl.sh --jsonfile-pretty - <host>`) | `sudo apt install testssl.sh` / `brew install testssl` / run under WSL or Git-Bash on Windows |
| **semgrep** | `semgrep` (real `semgrep --config auto --json <path>`) | `pip install semgrep` (all OS) |
| **gitleaks** | `gitleaks` (real `gitleaks detect --report-format json`) | `sudo apt install gitleaks` / `brew install gitleaks` / `choco install gitleaks` |
| **trivy** | `trivy` (real `trivy fs --format json <path>`) | `sudo apt install trivy` / `brew install trivy` / `choco install trivy` |
| **pip-audit** or **osv-scanner** | `dependency_cve_check` (real `pip-audit -f json` or `osv-scanner --format json`, real CVE JSON parsed — never a hand-rolled vuln DB) | `pip install pip-audit` (all OS) |
| **androguard** (Python lib) or **apktool/aapt** | `apk_static_analysis` (Tier 1/2 — most accurate manifest parsing) | `pip install androguard` / `brew install apktool` / Android SDK build-tools |
| **MobSF** | `mobsf` (documented REST API invocation; requires a running MobSF server — left for you to wire your API key) | `docker run -it --rm -p 8000:8000 opensecurity/mobile-security-framework-mobsf:latest` |

Run `python3 main.py doctor` any time to see exactly which of these are
detected on **your** machine right now, with the correct install hint
for your OS.

---

## 2b. v2 deepening: new NETWORK / ANDROID / SOFTWARE checks / تعمیق نسخه ۲

v2 adds breadth and depth to all three assessment domains. **Every single
addition below stays inside the same safe, non-destructive,
assessment-only boundary as v1** — no exploit modules, no real
credential brute-forcing, no DoS, nothing that gains unauthorized
access. This is a **permanent design boundary**, enforced identically
by `PROHIBITED_OPERATIONS`, not a temporary limitation to be removed later.

### NETWORK
| Capability | Real with zero install? | Needs |
|---|---|---|
| `nmap` quick profile (`-T4 -F`) | Needs `nmap` | `sudo apt install nmap` / `brew install nmap` / `choco install nmap` |
| `nmap` standard profile (`-sV -T3`, rate-capped) | Needs `nmap` | same as above |
| `nmap_safe_scripts` — NSE **"default","safe" categories only** (vuln/exploit/dos/brute/intrusive are hard-blocked by `PROHIBITED_OPERATIONS` even if someone tried) | Needs `nmap` | same as above |
| `nmap_os_fingerprint` (`-O`, best-effort) — **gated behind Gate 3 (sensitive action) by default**, always re-prompts even with `--approve-all-nonsensitive` | Needs `nmap` | same as above |
| CVE correlation (offline seed data) on every nmap-identified service/version — always labeled "offline seed data -- verify against NVD/vendor advisories", `verification_status=SUSPECTED`, **never CONFIRMED from a banner alone** | **Real, zero install** (built-in curated seed list) | nothing |
| CVE correlation (live NVD API, `services.nvd.nist.gov`) — opt-in via `main.py run --nvd-lookup` | **Real HTTP call** when you pass `--nvd-lookup` and have internet; honest fallback to offline-seed/`NOT_ASSESSED` if no network | internet access, no install |
| `tls_deep_check` — cipher/protocol negotiation, cert chain validation + expiry, weak-protocol (SSLv3/TLSv1.0/TLSv1.1) acceptance probe, directly on any host:port | **Real, zero install** (stdlib `ssl`/`socket`) | nothing |
| `banner_grab` — read-only socket connect + passive banner read on common ports (21,22,23,25,80,110,143,443,445,3306,3389,5432,6379,8080); **no auth attempts, no payload ever sent** | **Real, zero install** (stdlib `socket`) | nothing |

### ANDROID
| Capability | Real with zero install? | Needs |
|---|---|---|
| Full manifest parsing, permissions, exported activities/services/receivers/providers, intent filters | Needs `androguard` (Tier 1, most accurate) | `pip install androguard` |
| Same, via decompiled smali + regex grep | Needs `apktool` (Tier 2) | `apktool` (see install table below) |
| Same, via `aapt dump badging`/`xmltree` text parsing | Needs `aapt` (Tier 3) | Android SDK build-tools |
| Built-in zip + binary-AXML manifest parser (permissions + debuggable only) | **Real, zero install** (Tier 4 fallback) | nothing |
| Misconfiguration checks: `debuggable=true`, `allowBackup=true`, cleartext traffic permitted, missing Network Security Config, exported component without permission guard, low `minSdkVersion` (informational) | **Real, zero install** for the fields each tier can recover | — |
| WebView `setJavaScriptEnabled`+`addJavascriptInterface` pattern detection (regex over decompiled/extracted strings) | Tier 1/2 only (needs decompiled source) | androguard or apktool |
| Secret/URL/API-key grep over decompiled/extracted strings | Tier 1/2 only | androguard or apktool |
| Real device/emulator dynamic analysis | **NOT automated** — documented extension point only; this environment has no real device/emulator to drive, so no fabricated automation is claimed here | your own device/emulator + manual testing |

### SOFTWARE / SOURCE
| Capability | Real with zero install? | Needs |
|---|---|---|
| `semgrep` (`--config auto --json`) | Needs `semgrep` | `pip install semgrep` |
| `gitleaks` (`detect --report-format json`) | Needs `gitleaks` | see install table |
| AST linter's own regex-based secret heuristic (fallback, clearly lower-confidence than gitleaks) | **Real, zero install** | nothing |
| `pip-audit` / `osv-scanner` for Python deps | Needs one of the two | `pip install pip-audit` |
| `npm audit --json` for `package.json`/`package-lock.json` projects — "software" is not Python-only | Needs `npm` (Node.js) | `brew install node` / `sudo apt install npm` / nodejs.org installer |
| `sbom_inventory` — informational direct-dependency inventory from `requirements.txt`/`package.json` (NOT a vulnerability scan by itself) | **Real, zero install** | nothing |

### Orchestration & reporting
- When your Scope Manifest has network hosts, an APK, and/or a source
  directory, `main.py run` now runs **all applicable deepened adapters
  above automatically** in one pass after Gate 2 approval.
- The Markdown report now includes a **Coverage Matrix** — one row per
  check per domain (NETWORK / ANDROID / SOFTWARE-SOURCE) — plus a
  `[SUSPECTED]`/`[CONFIRMED]` tag on every finding whose evidence is
  correlated/inferred rather than directly observed.
- `nmap_os_fingerprint` remains the only new check gated behind Gate 3
  by default (configurable in code if you want to loosen that for your
  own use, but the default favors caution).

---

## نسخه ۲ (فارسی): تعمیق شبکه/اندروید/نرم‌افزار

نسخه ۲ عمق و پوشش هر سه حوزه ارزیابی را افزایش می‌دهد. **تمام موارد بالا
همچنان در همان مرز ایمن، غیرمخرب و صرفاً ارزیابی نسخه ۱ باقی می‌مانند** —
هیچ ماژول اکسپلویت، هیچ حمله brute-force واقعی به اعتبارنامه، هیچ DoS،
و هیچ چیزی که واقعاً دسترسی غیرمجاز ایجاد کند. این یک **مرز طراحی دائمی**
است که توسط `PROHIBITED_OPERATIONS` به طور یکسان اعمال می‌شود، نه یک
محدودیت موقت که بعداً حذف شود.

خلاصه موارد جدید:
- **شبکه**: پروفایل‌های امن nmap (quick/standard/safe_scripts/os_fingerprint)،
  همبستگی CVE با داده بذری آفلاین (همیشه `SUSPECTED`، هرگز `CONFIRMED` صرفاً از
  روی بنر نسخه)، جست‌وجوی زنده اختیاری NVD با بازگشت صادقانه در صورت نبود
  اینترنت، بررسی عمیق TLS/SSL بدون نیاز به نصب، و بنرگیری فقط‌خوانی سوکت.
- **اندروید**: تحلیل کامل‌تر با androguard یا apktool/aapt (در صورت نصب)،
  بررسی‌های پیکربندی نادرست (debuggable، allowBackup، ترافیک متن‌ساده،
  کامپوننت صادرشده بدون مجوز، minSdkVersion پایین)، و شناسایی الگوی مشکوک
  WebView/addJavascriptInterface — همگی تحلیل استاتیک، بدون اجرای کد APK.
- **نرم‌افزار/سورس**: semgrep و gitleaks واقعی (در صورت نصب)، npm audit برای
  پروژه‌های Node.js، و یک فهرست SBOM سبک اطلاع‌رسانی از وابستگی‌های مستقیم.
- گزارش نهایی اکنون شامل یک «ماتریس پوشش» با یک ردیف برای هر بررسی در هر
  حوزه است.

## 2c. v3 addition: API SECURITY assessment domain / افزودن نسخه ۳: حوزه ارزیابی امنیت API

v3 adds a new, fourth assessment domain -- **API SECURITY** -- alongside
NETWORK / ANDROID / SOFTWARE. **The same permanent, non-destructive
boundary applies here, with zero exceptions**: no injection payloads
(SQLi/XXE/SSRF probes), no authentication-bypass attempts, no fuzzing, no
mass-assignment exploitation, and no write/delete HTTP calls anywhere in
this domain. Every real HTTP request this domain issues is a plain GET
or OPTIONS, sent WITHOUT credentials, specifically to observe whether the
API *itself* already permits that -- never to try to defeat a real auth
check.

### What's REAL today, with zero extra install
| Capability | Real with zero install? | Needs |
|---|---|---|
| OpenAPI/Swagger spec parsing (JSON) -- paths/methods, security schemes, per-operation security requirements, parameters, path params, request/response schema presence | **Real, zero install** (stdlib `json`) | nothing |
| OpenAPI/Swagger spec parsing (YAML) | **Real, zero install** via a small stdlib-only YAML SUBSET reader (block mappings/sequences, scalars, empty `[]`/`{}`) | nothing. `pyyaml` is an OPTIONAL dependency for full-fidelity YAML (anchors, flow collections, multi-line scalars) -- used automatically when installed, falls back honestly otherwise |
| Postman Collection v2 JSON parsing -- requests, folders, per-request auth blocks | **Real, zero install** (stdlib `json`) | nothing |
| Safe HTTP checks against an in-scope `api_base_url`: unauthenticated-access signal on documented-secured endpoints (SUSPECTED, never CONFIRMED from a 2xx alone), CORS wildcard+credentials detection, rate-limit-header presence check, verbose-error/stack-trace detection via a harmless non-injection malformed path parameter, HTTP method enumeration via OPTIONS (Allow header only -- never invokes TRACE/PUT/DELETE) | **Real, zero install** (stdlib `urllib.request`, same approach as `http_header_tls_checker.py` -- no `requests` dependency needed) | a real, in-scope, reachable `api_base_url` |
| BOLA/BFLA-style structural flag -- path parameters whose NAME looks like an object ID (`{id}`, `{orderId}`, ...) | **Real, zero install** (pure string/regex check on the spec's own parameter names) | nothing. NEVER attempts actual BOLA exploitation with a real or guessed ID -- always "requires manual authorization-logic review" |

### What explicitly is NOT implemented here, by design
- Injection testing with real payloads (SQLi/XXE/SSRF probes)
- Authentication-bypass attempts
- Fuzzing
- Mass-assignment exploitation
- Any write/delete HTTP call

For deeper, AUTHORIZED active API testing within Gate-3-approved bounds,
the documented, correct tool is a dedicated DAST scanner -- this project
already integrates **OWASP ZAP**'s baseline scanner
(`adapters/zap_adapter.py`). `adapters/api_security_checker.py` exposes
`build_zap_target_list(base_url, endpoints)` as a clean, documented
extension point: it turns the parsed endpoint list into the flat URL list
a future OpenAPI-aware ZAP invocation (`zap-baseline.py -f openapi -t
<spec>`) could consume. This project does not auto-wire that hand-off
today (`ZapBaselineAdapter.build_argv()` takes a single base URL, not a
per-endpoint list) -- it remains an extension point, not a half-built
feature.

### New Scope Manifest asset type: `api_asset`
Alongside `network_host` / `web_url` / `source_path` / `android_apk`,
a Scope Manifest target can now have `asset_type: "api_asset"` with up
to three fields (at least one required):
```json
{
  "identifier": "https://api.example-authorized.test",
  "asset_type": "api_asset",
  "openapi_spec_path": "/path/to/openapi.json",
  "postman_collection_path": "",
  "api_base_url": "https://api.example-authorized.test"
}
```
`main.py init-scope` prompts for all three fields when you choose
`api_asset`. The safe HTTP checks only ever run against `api_base_url`,
and only after it is re-validated against the approved Scope Manifest
immediately before every single request (not just once at the start).

### OWASP API Security Top 10 (2023) reference mapping
`adapters/owasp_api_top10.py` maps specific findings from this domain to
real OWASP API Security Top 10 2023 category names/numbers (e.g. API1
Broken Object Level Authorization, API2 Broken Authentication, API4
Unrestricted Resource Consumption, API8 Security Misconfiguration). This
is a **reference mapping only, cited explicitly as such on every finding
that carries one -- it is NOT a compliance claim** and is not a
substitute for an authorized, scoped audit.

### Execution-honesty statuses specific to this domain
- `TOOL_UNAVAILABLE` -- an `api_asset` target was declared, but it
  supplied neither a parsable spec/collection file nor a reachable base
  URL with known endpoints.
- `NOT_APPLICABLE` -- the Scope Manifest declares **no** `api_asset`
  target at all; a new status value added in v3 specifically so this
  domain's absence is reported honestly in the report instead of being
  silently omitted.

---

## نسخه ۳ (فارسی): حوزه ارزیابی امنیت API

نسخه ۳ یک حوزه ارزیابی چهارم و جدید -- **امنیت API** -- را در کنار
شبکه/اندروید/نرم‌افزار اضافه می‌کند. **همان مرز دائمی و غیرمخرب، بدون هیچ
استثنایی، اینجا هم اعمال می‌شود**: هیچ بار تزریقی (SQLi/XXE/SSRF)، هیچ
تلاشی برای دورزدن احراز هویت، هیچ fuzzing، هیچ اکسپلویت mass-assignment و
هیچ فراخوانی HTTP از نوع نوشتن/حذف در این حوزه وجود ندارد. هر درخواست
واقعی HTTP که این حوزه ارسال می‌کند صرفاً GET یا OPTIONS است، بدون
credential، فقط برای مشاهده‌ی اینکه آیا خودِ API از قبل این را مجاز
می‌داند -- هرگز برای دورزدن یک بررسی واقعی احراز هویت.

به‌صورت کاملاً واقعی و بدون نصب اضافه: تحلیل OpenAPI/Swagger (JSON و
YAML با خواننده‌ی داخلی YAML)، تحلیل کالکشن Postman v2، و بررسی‌های امن
HTTP (فقط GET/OPTIONS، بدون credential) شامل تشخیص پیکربندی نادرست CORS،
عدم وجود هدرهای محدودسازی نرخ، نشت خطای مفصل، فهرست متدهای غیرمنتظره از
طریق OPTIONS، و پرچم ساختاری BOLA/BFLA (بدون هیچ اکسپلویت واقعی). جزئیات
کامل در بخش انگلیسی «۲ج» بالا.

## 4. Installation / نصب

### Linux / macOS
```bash
cd hy_ucap_local
bash install.sh
source .venv/bin/activate
python3 main.py doctor
```

### Windows (PowerShell)
```powershell
cd hy_ucap_local
.\install.ps1
.\.venv\Scripts\Activate.ps1
python main.py doctor
```

`install.sh` / `install.ps1` only set up a Python venv and print the
correct system-package-manager commands for each optional tool — they
never silently install a security scanner for you. You install exactly
what you choose to install.

---

## 5. Step-by-step usage / مراحل استفاده

1. **Build your Scope Manifest** (interactive):
   ```bash
   python3 main.py init-scope --scope-file scope_manifest.json
   ```
   You will be asked for an owner name, an explicit authorization
   statement, and each target (`network_host`, `web_url`,
   `source_path`, or `android_apk`).

2. **Review and approve the scope + plan** (Gate 1 + Gate 2):
   ```bash
   python3 main.py plan --scope-file scope_manifest.json
   ```
   Run it once to approve the Scope Manifest, and again to see the
   full list of adapter→target actions that will run.

3. **Run the approved plan** (autonomy rule — runs everything in
   sequence without re-prompting per check):
   ```bash
   python3 main.py run --scope-file scope_manifest.json
   # or, to skip the interactive Gate 2 prompt on your own machine:
   python3 main.py run --scope-file scope_manifest.json --approve-all-nonsensitive
   ```
   `--approve-all-nonsensitive` never skips a Gate-3 sensitive-action
   prompt — there are none wired into this build, by design, but the
   check point exists for any future adapter.
   Add `--nvd-lookup` to also attempt a REAL, optional live lookup
   against the public NVD CVE API for nmap-identified services (needs
   internet; falls back honestly to offline seed data otherwise).

4. **Read / regenerate the report**:
   ```bash
   python3 main.py report --run-file last_run.json --report-file report.md
   ```

5. **Check your tool inventory at any time**:
   ```bash
   python3 main.py doctor
   ```

---

## 6. Safety mechanisms that remain fully enforced / مکانیزم‌های امنیتی که بدون تغییر اجرا می‌شوند

- **Scope allowlist**, re-validated immediately before every single
  tool call — both in the Tool Broker and again inside each adapter
  (defense in depth). An out-of-scope target is always rejected with
  `SKIPPED_OUT_OF_SCOPE`, never silently run.
- **`PROHIBITED_OPERATIONS` guard** — regex-based last line of defense
  blocking exploit/brute-force/DoS/credential-stuffing keywords and
  dangerous nmap NSE categories (`vuln`, `exploit`, `dos`, `brute`),
  checked against the exact argv before every subprocess call.
- **Four approval gates** — Scope, Plan, Sensitive-Action, Report.
- **Execution-honesty status enum** — no adapter can report `SUCCESS`
  without having actually run a real tool and parsed real output.
- **argv-list subprocess calls only** — `shell=False` always, never
  string-concatenated shell commands, anywhere in the codebase.

---

## 7. Tests / تست‌ها

```bash
pip install pytest
pytest tests/ -v
```

Tests cover: OS detection (`platform_utils`), the zip/AXML APK parser
(built from a synthetic in-memory fixture — no real APK needed), nmap
scan-profile argv construction + the Gate-3 sensitivity of the
os-fingerprint profile, the offline-seed/live-NVD CVE correlation (with
a simulated network-failure fallback test), the TLS-deep and
banner-grab adapters (fully mocked sockets), the deepened Android
misconfiguration/decompiled-grep checks, npm-audit/SBOM-inventory, and
ZAP argv construction (mocked subprocess — no real binaries required),
scope-rejection for every adapter category, and (v3) OpenAPI/Postman
parsing plus the safe, GET/OPTIONS-only API security checks. All tests
pass without nmap/ZAP/androguard/pip-audit actually installed.

This `tests/` folder is standard pytest-compatible for your own
machine (`pytest tests/ -v`); the specific manual-harness technique
used to execute them inside this *build* sandbox (which blocks
`subprocess`/`sys.path` entirely) is documented in the project's build
notes and is never required on a normal machine.

v3 note: this same sandbox also blocks importing `pytest` itself and the
`tmp_path` pytest fixture mechanism, so `tests/test_api_security.py` and
`tests/test_openapi_parser.py` (33 tests total) were exercised with a
small manual module-loader harness built for this session instead of a
real `pytest` invocation. Every one of those 33 tests passed. The test
files themselves use ordinary `pytest`/`unittest.mock` idioms and need no
changes to run with real `pytest tests/ -v` on your own machine.

---

## 8. Architecture map / نقشه معماری

```
main.py                     CLI entry point (init-scope / plan / run / report / doctor)
platform_utils.py           OS detection + per-OS install-hint table
scope.py                    Scope Manifest + PROHIBITED_OPERATIONS guard
models.py                   Finding / Asset / AdapterResult / ToolStatus
tool_broker.py               Central dispatcher -- re-validates scope before every call
orchestrator.py              Four-gate flow + autonomy rule
reporting.py                  Bilingual Markdown report generator
agents/
  api_security_agent.py        Orchestrates OpenAPI/Postman parsing + safe HTTP checks into one domain (v3)
adapters/
  base.py                     Shared safety wrapper (scope + prohibited-ops + honesty statuses)
  python_ast_linter.py         REAL, zero-install
  http_header_tls_checker.py   REAL, zero-install
  apk_adapter.py                REAL zip/AXML fallback + androguard/apktool/aapt tiers
  apk_misconfig.py               Shared Android misconfiguration-finding builder (all tiers)
  nmap_adapter.py                REAL when nmap is installed; quick/standard/safe_scripts/os_fingerprint profiles
  cve_seed_data.py                Offline, hand-curated seed CVE list -- always labeled as such
  cve_correlation.py              Offline-seed + optional live-NVD CVE correlation (SUSPECTED only)
  nvd_client.py                    Real NVD REST API client, stdlib-only, honest fallback on failure
  tls_deep_adapter.py              REAL, zero-install deep TLS/SSL check (any host:port)
  banner_grab_adapter.py           REAL, zero-install read-only socket banner grab
  sbom_inventory_adapter.py        REAL, zero-install informational dependency inventory
  zap_adapter.py                 REAL when zap-baseline.py is installed
  dependency_cve_adapter.py      REAL when pip-audit/osv-scanner/npm is installed; multi-ecosystem
  external_stub_adapters.py      REAL when semgrep/gitleaks/trivy/testssl.sh installed; honest TOOL_UNAVAILABLE otherwise
  openapi_parser.py               REAL, zero-install OpenAPI/Swagger (JSON+YAML) + Postman v2 collection parser (v3)
  api_security_checker.py         REAL, zero-install safe GET/OPTIONS-only HTTP checks: CORS, rate-limit headers,
                                   verbose-error leaks, method enumeration, BOLA-structural flag (v3)
  owasp_api_top10.py               Offline OWASP API Security Top 10 (2023) reference-mapping table (v3)
```
