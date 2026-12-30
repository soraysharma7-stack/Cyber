# Verified local-source terminal installation for Windows PowerShell.
# Does not use remote script piping or create covert persistence.
$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
Set-Location $Root

if (-not (Test-Path ".venv")) {
  python -m venv .venv
}
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r requirements.txt

if (-not (Test-Path "config.yaml")) {
  Copy-Item "config.example.yaml" "config.yaml"
}

Write-Host "FROGÉ Cyber Connector installed in $Root" -ForegroundColor Green
Write-Host "Next steps:"
Write-Host "  1. Edit config.yaml with your backend_url and organization_id."
Write-Host "  2. Enroll: .\.venv\Scripts\python.exe -m src.main enroll --config config.yaml --token <SINGLE_USE_TOKEN>"
Write-Host "  3. Run:    .\.venv\Scripts\python.exe -m src.main run --config config.yaml"
