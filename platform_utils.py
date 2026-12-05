"""
platform_utils.py

Cross-platform OS detection and per-OS tool-install-hint table.

Used by every adapter to:
  1. Know which OS it is running on (Windows / Linux / macOS).
  2. Build the correct binary name / command line for that OS.
  3. Print a correct, OS-specific install hint when a tool is missing.

No network calls, no privileged operations -- pure introspection.
"""
from __future__ import annotations

import platform
import shutil
import sys
from typing import Optional


def detect_os() -> str:
    """Return one of: 'windows', 'linux', 'darwin' (macOS), or 'unknown'."""
    system = platform.system().lower()
    if system.startswith("win"):
        return "windows"
    if system == "darwin":
        return "darwin"
    if system == "linux":
        return "linux"
    return "unknown"


def is_windows() -> bool:
    return detect_os() == "windows"


def is_macos() -> bool:
    return detect_os() == "darwin"


def is_linux() -> bool:
    return detect_os() == "linux"


def which(binary_names) -> Optional[str]:
    """Return the first resolvable path among one or more candidate binary
    names (e.g. ["nmap", "nmap.exe"]). Pure shutil.which wrapper, never
    fabricates a path."""
    if isinstance(binary_names, str):
        binary_names = [binary_names]
    for name in binary_names:
        found = shutil.which(name)
        if found:
            return found
    return None


# ---------------------------------------------------------------------------
# Per-tool, per-OS candidate binary names (used with `which()` above)
# ---------------------------------------------------------------------------
TOOL_BINARY_CANDIDATES = {
    "nmap": {
        "windows": ["nmap.exe", "nmap"],
        "linux": ["nmap"],
        "darwin": ["nmap"],
    },
    "zap_baseline": {
        "windows": ["zap-baseline.py"],
        "linux": ["zap-baseline.py"],
        "darwin": ["zap-baseline.py"],
    },
    "testssl": {
        "windows": ["testssl.sh"],  # typically run under WSL / Git Bash
        "linux": ["testssl.sh"],
        "darwin": ["testssl.sh"],
    },
    "semgrep": {
        "windows": ["semgrep.exe", "semgrep"],
        "linux": ["semgrep"],
        "darwin": ["semgrep"],
    },
    "gitleaks": {
        "windows": ["gitleaks.exe", "gitleaks"],
        "linux": ["gitleaks"],
        "darwin": ["gitleaks"],
    },
    "trivy": {
        "windows": ["trivy.exe", "trivy"],
        "linux": ["trivy"],
        "darwin": ["trivy"],
    },
    "pip-audit": {
        "windows": ["pip-audit.exe", "pip-audit"],
        "linux": ["pip-audit"],
        "darwin": ["pip-audit"],
    },
    "osv-scanner": {
        "windows": ["osv-scanner.exe", "osv-scanner"],
        "linux": ["osv-scanner"],
        "darwin": ["osv-scanner"],
    },
    "apktool": {
        "windows": ["apktool.bat", "apktool"],
        "linux": ["apktool"],
        "darwin": ["apktool"],
    },
    "aapt": {
        "windows": ["aapt.exe", "aapt"],
        "linux": ["aapt"],
        "darwin": ["aapt"],
    },
    "mobsf": {
        "windows": ["mobsf"],
        "linux": ["mobsf"],
        "darwin": ["mobsf"],
    },
    "npm": {
        "windows": ["npm.cmd", "npm.exe", "npm"],
        "linux": ["npm"],
        "darwin": ["npm"],
    },
}


def resolve_tool(tool_key: str) -> Optional[str]:
    """Resolve the real path of `tool_key` on this OS, or None."""
    os_name = detect_os()
    candidates = TOOL_BINARY_CANDIDATES.get(tool_key, {}).get(os_name, [tool_key])
    return which(candidates)


# ---------------------------------------------------------------------------
# Install hints, per OS. Used by `doctor` and by TOOL_UNAVAILABLE messages.
# ---------------------------------------------------------------------------
INSTALL_HINTS = {
    "nmap": {
        "windows": "choco install nmap   (or download from https://nmap.org/download.html)",
        "linux": "sudo apt install nmap   (Debian/Ubuntu)  |  sudo dnf install nmap (Fedora)",
        "darwin": "brew install nmap",
    },
    "zap_baseline": {
        "windows": "Install OWASP ZAP (https://www.zaproxy.org/download/) then use the "
                   "'zap-baseline.py' script bundled with it, or run the ZAP docker image: "
                   "docker run -t ghcr.io/zaproxy/zaproxy zap-baseline.py -t <url>",
        "linux": "sudo apt install zaproxy   OR   docker run -t ghcr.io/zaproxy/zaproxy zap-baseline.py -t <url>",
        "darwin": "brew install --cask owasp-zap   OR   docker run -t ghcr.io/zaproxy/zaproxy zap-baseline.py -t <url>",
    },
    "testssl": {
        "windows": "Run under WSL or Git-Bash: git clone https://github.com/drwetter/testssl.sh && "
                   "bash testssl.sh <host>",
        "linux": "sudo apt install testssl.sh   OR   git clone https://github.com/drwetter/testssl.sh",
        "darwin": "brew install testssl",
    },
    "semgrep": {
        "windows": "pip install semgrep   (or) scoop install semgrep",
        "linux": "pip install semgrep   (or) sudo apt install semgrep (if available)",
        "darwin": "brew install semgrep",
    },
    "gitleaks": {
        "windows": "choco install gitleaks   (or) scoop install gitleaks",
        "linux": "sudo apt install gitleaks   OR download the release binary from GitHub",
        "darwin": "brew install gitleaks",
    },
    "trivy": {
        "windows": "choco install trivy",
        "linux": "sudo apt install trivy   (see https://aquasecurity.github.io/trivy/)",
        "darwin": "brew install trivy",
    },
    "pip-audit": {
        "windows": "pip install pip-audit",
        "linux": "pip install pip-audit",
        "darwin": "pip install pip-audit",
    },
    "osv-scanner": {
        "windows": "scoop install osv-scanner  (or) go install github.com/google/osv-scanner/cmd/osv-scanner@v1",
        "linux": "sudo apt install osv-scanner   OR download release binary from GitHub",
        "darwin": "brew install osv-scanner",
    },
    "androguard": {
        "windows": "pip install androguard",
        "linux": "pip install androguard",
        "darwin": "pip install androguard",
    },
    "apktool": {
        "windows": "choco install apktool",
        "linux": "sudo apt install apktool",
        "darwin": "brew install apktool",
    },
    "aapt": {
        "windows": "Install Android SDK Build-Tools (via Android Studio SDK Manager); aapt is bundled there",
        "linux": "sudo apt install aapt   (or install via Android SDK build-tools)",
        "darwin": "Install Android SDK Build-Tools via Android Studio SDK Manager (aapt bundled)",
    },
    "mobsf": {
        "windows": "docker run -it --rm -p 8000:8000 opensecurity/mobile-security-framework-mobsf:latest",
        "linux": "docker run -it --rm -p 8000:8000 opensecurity/mobile-security-framework-mobsf:latest",
        "darwin": "docker run -it --rm -p 8000:8000 opensecurity/mobile-security-framework-mobsf:latest",
    },
    "requests": {
        "windows": "pip install requests",
        "linux": "pip install requests",
        "darwin": "pip install requests",
    },
    "npm": {
        "windows": "Install Node.js from https://nodejs.org (npm is bundled) or: choco install nodejs-lts",
        "linux": "sudo apt install npm   (or install Node.js via nvm: https://github.com/nvm-sh/nvm)",
        "darwin": "brew install node   (npm is bundled with Node.js)",
    },
}


def install_hint(tool_key: str) -> str:
    os_name = detect_os()
    table = INSTALL_HINTS.get(tool_key, {})
    hint = table.get(os_name) or table.get("linux") or f"Please install '{tool_key}' manually."
    return f"[{os_name}] {hint}"


def python_executable() -> str:
    return sys.executable or "python3"
