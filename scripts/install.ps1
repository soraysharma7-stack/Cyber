# FROGÉ CYBER — Terminal-only installation for Windows PowerShell (no desktop installer).
$ErrorActionPreference = "Stop"

Write-Host "=== FROGÉ CYBER Terminal Installer (Windows PowerShell) ===" -ForegroundColor Cyan

$pyCmd = if (Get-Command python -ErrorAction SilentlyContinue) { "python" } elseif (Get-Command py -ErrorAction SilentlyContinue) { "py" } else { throw "Python 3.11+ is required." }
if (-not (Get-Command npm -ErrorAction SilentlyContinue)) { throw "Node.js/npm is required." }

if (-not (Test-Path ".venv")) {
  & $pyCmd -m venv .venv
}

.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r backend\requirements.txt

npm install
npm run build

if (-not (Test-Path ".env")) {
  Copy-Item ".env.example" ".env"
  $sec = & .\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(48))"
  $enc = & .\.venv\Scripts\python.exe -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
  $envText = Get-Content ".env" -Raw
  $envText = $envText -replace "(?m)^SECRET_KEY=$", "SECRET_KEY=$sec"
  $envText = $envText -replace "(?m)^ENCRYPTION_KEY=$", "ENCRYPTION_KEY=$enc"
  Set-Content ".env" $envText -NoNewline
  Write-Host "Created .env with freshly generated SECRET_KEY and ENCRYPTION_KEY." -ForegroundColor Green
}

New-Item -ItemType Directory -Force -Path "data\evidence", "backups" | Out-Null
Push-Location backend
..\.venv\Scripts\alembic.exe upgrade head
Pop-Location

Write-Host ""
Write-Host "Installation complete! Start the web platform from terminal:" -ForegroundColor Green
Write-Host "  .\scripts\start.ps1"
Write-Host "Then open: http://127.0.0.1:8000"
