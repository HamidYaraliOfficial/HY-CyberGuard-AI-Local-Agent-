#!/usr/bin/env bash
# install.sh -- convenience setup helper for Linux/macOS.
# This script ONLY sets up the Python venv + optional pip packages. It
# does NOT silently install any system security tool for you -- it just
# PRINTS the correct command for your OS/package manager so you stay in
# control of what gets installed on your machine.
set -euo pipefail

echo "=== HY CyberGuard AI Local Agent -- setup (Linux/macOS) ==="

if ! command -v python3 >/dev/null 2>&1; then
    echo "ERROR: python3 not found. Install Python 3.9+ first:"
    echo "  Debian/Ubuntu: sudo apt install python3 python3-venv python3-pip"
    echo "  macOS:         brew install python3"
    exit 1
fi

echo "Found: $(python3 --version)"

if [ ! -d ".venv" ]; then
    echo "Creating virtual environment in .venv ..."
    python3 -m venv .venv
fi

echo "Activating venv and installing optional Python requirements ..."
# shellcheck disable=SC1091
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt || echo "Some optional packages may have failed to install -- the app still runs without them."

OS_NAME="$(uname -s)"
echo ""
echo "=== Optional real security tools -- install what you need ==="
if [ "$OS_NAME" = "Darwin" ]; then
    echo "  nmap:        brew install nmap"
    echo "  OWASP ZAP:   brew install --cask owasp-zap   (or docker run -t ghcr.io/zaproxy/zaproxy zap-baseline.py -t <url>)"
    echo "  testssl.sh:  brew install testssl"
    echo "  semgrep:     brew install semgrep"
    echo "  gitleaks:    brew install gitleaks"
    echo "  trivy:       brew install trivy"
    echo "  pip-audit:   pip install pip-audit"
    echo "  osv-scanner: brew install osv-scanner"
    echo "  androguard:  pip install androguard"
    echo "  apktool:     brew install apktool"
else
    echo "  nmap:        sudo apt install nmap        (or sudo dnf install nmap)"
    echo "  OWASP ZAP:   sudo apt install zaproxy      (or docker run -t ghcr.io/zaproxy/zaproxy zap-baseline.py -t <url>)"
    echo "  testssl.sh:  sudo apt install testssl.sh   (or git clone https://github.com/drwetter/testssl.sh)"
    echo "  semgrep:     pip install semgrep"
    echo "  gitleaks:    sudo apt install gitleaks     (or download release binary from GitHub)"
    echo "  trivy:       sudo apt install trivy"
    echo "  pip-audit:   pip install pip-audit"
    echo "  osv-scanner: sudo apt install osv-scanner  (or download release binary from GitHub)"
    echo "  androguard:  pip install androguard"
    echo "  apktool:     sudo apt install apktool"
fi

echo ""
echo "Setup complete. Run:  source .venv/bin/activate && python3 main.py doctor"
echo "to see exactly which real tools are detected on THIS machine right now."
