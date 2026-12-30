# FROGÉ CYBER — Production Deployment Guide

## 1. Requirements
- Python 3.11+
- Node.js 20+ / npm
- Docker & Docker Compose (for production PostgreSQL + Redis + Nginx TLS)
- A domain name + valid TLS certificate (Let's Encrypt or enterprise PKI)

## 2. Terminal Installation (No Installer)

### Linux / macOS
```bash
git clone https://github.com/soraysharma7-stack/Cyber.git
cd Cyber
bash scripts/install.sh
bash scripts/start.sh
```

### Windows PowerShell
```powershell
git clone https://github.com/soraysharma7-stack/Cyber.git
cd Cyber
.\scripts\install.ps1
.\scripts\start.ps1
```

Open `http://127.0.0.1:8000` in your browser and complete the initial Owner bootstrap form.

## 3. Production Docker Deployment
```bash
cp .env.example .env
# Edit .env: set APP_ENV=production, POSTGRES_PASSWORD, SECRET_KEY, ENCRYPTION_KEY,
# BACKEND_URL, FRONTEND_URL, CORS_ALLOWED_ORIGINS, COOKIE_SECURE=true
python3 deploy/validate.py
docker compose up -d --build
docker compose exec backend alembic upgrade head
```

Place TLS certs in `./certs/` and update `deploy/nginx.conf` to terminate HTTPS on port 443. PostgreSQL and Redis stay strictly private on the `froge_internal` Docker network.

## 4. Connect Customer Servers (Outbound HTTPS Only)
1. Sign in → **Server Manager** → **+ Add Server**.
2. Complete steps 1–3 to generate a short-lived, single-use enrollment token.
3. On the customer server, install `froge-cyber-connector` from terminal (see `froge-cyber-connector/README.md`).
4. Enroll and start the connector — the server transitions to **Connected** only after authenticated heartbeat verification.

## 5. Backups & Upgrades
- Create snapshots in **Backup and Recovery** or run `bash deploy/backup.sh`.
- See [deploy/restore.md](../deploy/restore.md) for verified restore steps.
- Upgrade via `git pull` → rebuild → `alembic upgrade head` → restart services.
