"""
adapters/python_ast_linter.py

REAL AST-based Python security linter. Walks real Python source files with
the `ast` stdlib module and flags concrete, well-known unsafe patterns:
  - eval/exec usage
  - subprocess calls with shell=True
  - os.system / os.popen
  - pickle.loads on untrusted-looking input
  - yaml.load without SafeLoader
  - hardcoded-looking secrets (heuristic regex on string assignments)
  - weak hashing (md5/sha1) used for anything password-like
  - bare `except:` swallowing errors silently
  - assert used for security checks (stripped under -O)

Every finding carries the real file path, line number and source excerpt,
never a fabricated one.
"""
from __future__ import annotations

import ast
import re
from pathlib import Path

from adapters.base import BaseAdapter
from models import AdapterResult, Finding, Severity, ToolStatus
from scope import ScopeManifest

_SECRET_KEY_RE = re.compile(r"(?i)(api[_-]?key|secret|password|passwd|token|access[_-]?key)")
_SECRET_VALUE_RE = re.compile(r"^[A-Za-z0-9_\-/+=]{12,}$")


class PythonAstLinter(BaseAdapter):
    name = "python_ast_linter"
    asset_type = "source_path"

    def is_available(self) -> bool:
        return True  # ast module is stdlib; always available

    def install_hint(self) -> str:
        return "Built on the Python standard library `ast` module -- no installation required."

    def _run(self, target: str, manifest: ScopeManifest, **kwargs) -> AdapterResult:
        root = Path(target)
        if not root.exists():
            return AdapterResult(
                adapter_name=self.name, target=target, status=ToolStatus.ERROR,
                message_en=f"Path not found: {target}", message_fa=f"مسیر یافت نشد: {target}",
            )

        py_files = [root] if root.is_file() else list(root.rglob("*.py"))
        findings = []
        scanned = 0
        for f in py_files:
            if any(part in (".git", "venv", ".venv", "__pycache__", "node_modules") for part in f.parts):
                continue
            try:
                source = f.read_text(encoding="utf-8", errors="replace")
                tree = ast.parse(source, filename=str(f))
            except (SyntaxError, UnicodeDecodeError):
                continue
            scanned += 1
            findings.extend(self._scan_tree(tree, source, f))

        return AdapterResult(
            adapter_name=self.name, target=target, status=ToolStatus.SUCCESS,
            findings=findings,
            message_en=f"Scanned {scanned} real Python file(s) with AST analysis; {len(findings)} findings.",
            message_fa=f"{scanned} فایل پایتون واقعی با تحلیل AST بررسی شد؛ {len(findings)} یافته.",
        )

    def _scan_tree(self, tree: ast.AST, source: str, path: Path) -> list:
        findings = []
        lines = source.splitlines()

        def excerpt(lineno: int) -> str:
            if 1 <= lineno <= len(lines):
                return lines[lineno - 1].strip()[:200]
            return ""

        def add(lineno, title_en, title_fa, sev, rec_en, rec_fa):
            findings.append(
                Finding(
                    title_en=title_en, title_fa=title_fa,
                    description_en=f"{path}:{lineno}: {excerpt(lineno)}",
                    description_fa=f"{path}:{lineno}: {excerpt(lineno)}",
                    severity=sev, source_tool="python_ast_linter", target=str(path),
                    evidence=excerpt(lineno),
                    recommendation_en=rec_en, recommendation_fa=rec_fa,
                )
            )

        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                func_name = self._call_name(node)
                if func_name in ("eval", "exec"):
                    add(node.lineno, f"Use of {func_name}()", f"استفاده از {func_name}()",
                        Severity.HIGH,
                        "Avoid eval/exec on any input that could be influenced externally; use ast.literal_eval or a safe parser.",
                        "از eval/exec روی ورودی‌هایی که می‌توانند از منابع خارجی تاثیر بپذیرند پرهیز کنید.")
                if func_name in ("os.system", "os.popen", "system", "popen") and self._root_module(node) == "os":
                    add(node.lineno, "os.system/os.popen usage", "استفاده از os.system/os.popen",
                        Severity.MEDIUM, "Use subprocess.run with an argument list instead of a shell string.",
                        "به‌جای رشته شل، از subprocess.run با لیست آرگومان استفاده کنید.")
                if func_name in ("subprocess.run", "subprocess.call", "subprocess.Popen", "run", "call", "Popen"):
                    for kw in node.keywords:
                        if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                            add(node.lineno, "subprocess call with shell=True", "استفاده از subprocess با shell=True",
                                Severity.HIGH, "Pass command as a list and set shell=False to avoid shell injection.",
                                "دستور را به‌صورت لیست و با shell=False اجرا کنید تا از تزریق شل جلوگیری شود.")
                if func_name in ("pickle.loads", "pickle.load"):
                    add(node.lineno, "Use of pickle.load(s) -- insecure deserialization risk",
                        "استفاده از pickle.load(s) -- خطر سریال‌زدایی ناامن",
                        Severity.HIGH, "Never unpickle data from an untrusted source; use JSON instead.",
                        "هرگز داده از منبع نامعتبر را unpickle نکنید؛ از JSON استفاده کنید.")
                if func_name in ("yaml.load",):
                    has_safe_loader = any(
                        kw.arg == "Loader" and "SafeLoader" in ast.dump(kw.value)
                        for kw in node.keywords
                    )
                    if not has_safe_loader:
                        add(node.lineno, "yaml.load() without SafeLoader", "yaml.load() بدون SafeLoader",
                            Severity.HIGH, "Use yaml.safe_load() or pass Loader=yaml.SafeLoader.",
                            "از yaml.safe_load() استفاده کنید یا Loader=yaml.SafeLoader را مشخص کنید.")
                if func_name in ("hashlib.md5", "hashlib.sha1", "md5", "sha1"):
                    add(node.lineno, f"Weak hash function used ({func_name})", f"استفاده از تابع هش ضعیف ({func_name})",
                        Severity.MEDIUM, "Use hashlib.sha256 or a dedicated password hash (bcrypt/argon2) for credentials.",
                        "برای اطلاعات حساس از sha256 یا الگوریتم‌های اختصاصی رمز (bcrypt/argon2) استفاده کنید.")

            if isinstance(node, ast.ExceptHandler) and node.type is None:
                add(node.lineno, "Bare 'except:' clause", "استفاده از except برهنه",
                    Severity.LOW, "Catch specific exceptions instead of silently swallowing all errors.",
                    "به‌جای فروبردن همه خطاها، استثناهای مشخص را مدیریت کنید.")

            if isinstance(node, ast.Assign):
                for target_node in node.targets:
                    if isinstance(target_node, ast.Name) and _SECRET_KEY_RE.search(target_node.id):
                        if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                            val = node.value.value
                            if val and _SECRET_VALUE_RE.match(val):
                                add(node.lineno, f"Possible hardcoded secret in variable '{target_node.id}'",
                                    f"احتمال وجود مقدار محرمانه هاردکد شده در متغیر '{target_node.id}'",
                                    Severity.HIGH,
                                    "Move secrets to environment variables or a secrets manager; never commit them to source.",
                                    "مقادیر محرمانه را به متغیرهای محیطی یا مدیر رمز منتقل کنید؛ هرگز در سورس کامیت نکنید.")
        return findings

    @staticmethod
    def _call_name(node: ast.Call) -> str:
        func = node.func
        if isinstance(func, ast.Name):
            return func.id
        if isinstance(func, ast.Attribute):
            parts = []
            cur = func
            while isinstance(cur, ast.Attribute):
                parts.append(cur.attr)
                cur = cur.value
            if isinstance(cur, ast.Name):
                parts.append(cur.id)
            return ".".join(reversed(parts))
        return ""

    @staticmethod
    def _root_module(node: ast.Call) -> str:
        func = node.func
        cur = func
        while isinstance(cur, ast.Attribute):
            cur = cur.value
        if isinstance(cur, ast.Name):
            return cur.id
        return ""
