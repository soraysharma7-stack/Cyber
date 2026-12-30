#!/usr/bin/env bash
set -euo pipefail

# FROGÉ CYBER — Terminal-only installation for Linux / macOS (no desktop installer).
echo "=== FROGÉ CYBER Terminal Installer (Linux/macOS) ==="

command -v python3 >/dev/null 2>&1 || { echo "Error: python3 is required."; exit 1; }
command -v npm >/dev/null 2>&1 || { echo "Error: Node.js/npm is required."; exit 1; }

if [[ ! -d ".venv" ]]; then
  python3 -m venv .venv
fi

.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -r backend/requirements.txt

npm install
npm run build

if [[ ! -f ".env" ]]; then
  cp .env.example .env
  SEC="$(.venv/bin/python -c 'import secrets; print(secrets.token_urlsafe(48))')"
  ENC="$(.venv/bin/python -c 'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())')"
  python3 -c "
p='.env'
t=open(p).read()
t=t.replace('SECRET_KEY=', 'SECRET_KEY=${SEC}', 1)
t=t.replace('ENCRYPTION_KEY=', 'ENCRYPTION_KEY=${ENC}', 1)
open(p,'w').write(t)
"
  echo "Created .env with freshly generated SECRET_KEY and ENCRYPTION_KEY."
fi

mkdir -p data/evidence backups
cd backend && ../.venv/bin/alembic upgrade head && cd ..

echo ""
echo "Installation complete! Start the web platform from terminal:"
echo "  bash scripts/start.sh"
echo "Then open: http://127.0.0.1:8000"
