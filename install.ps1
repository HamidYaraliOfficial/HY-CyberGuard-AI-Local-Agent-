# install.ps1 -- convenience setup helper for Windows (PowerShell).
# This script ONLY sets up the Python venv + optional pip packages. It
# does NOT silently install any system security tool for you -- it just
# PRINTS the correct command (choco/scoop/manual) so you stay in control
# of what gets installed on your machine.

Write-Host "=== HY CyberGuard AI Local Agent -- setup (Windows) ==="

$python = Get-Command python -ErrorAction SilentlyContinue
if (-not $python) {
    Write-Host "ERROR: python not found on PATH. Install Python 3.9+ first:"
    Write-Host "  choco install python"
    Write-Host "  or download from https://www.python.org/downloads/windows/"
    exit 1
}

Write-Host "Found: $(python --version)"

if (-not (Test-Path ".venv")) {
    Write-Host "Creating virtual environment in .venv ..."
    python -m venv .venv
}

Write-Host "Activating venv and installing optional Python requirements ..."
& .\.venv\Scripts\Activate.ps1
pip install --upgrade pip
try {
    pip install -r requirements.txt
} catch {
    Write-Host "Some optional packages may have failed to install -- the app still runs without them."
}

Write-Host ""
Write-Host "=== Optional real security tools -- install what you need ==="
Write-Host "  nmap:        choco install nmap          (or scoop install nmap)"
Write-Host "  OWASP ZAP:   download from https://www.zaproxy.org/download/  (or) docker run -t ghcr.io/zaproxy/zaproxy zap-baseline.py -t <url>"
Write-Host "  testssl.sh:  run under WSL or Git-Bash: git clone https://github.com/drwetter/testssl.sh && bash testssl.sh <host>"
Write-Host "  semgrep:     pip install semgrep         (or) scoop install semgrep"
Write-Host "  gitleaks:    choco install gitleaks       (or) scoop install gitleaks"
Write-Host "  trivy:       choco install trivy"
Write-Host "  pip-audit:   pip install pip-audit"
Write-Host "  osv-scanner: scoop install osv-scanner"
Write-Host "  androguard:  pip install androguard"
Write-Host "  apktool:     choco install apktool"
Write-Host ""
Write-Host "Setup complete. Run:  .\.venv\Scripts\Activate.ps1 ; python main.py doctor"
Write-Host "to see exactly which real tools are detected on THIS machine right now."
