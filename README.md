# FROGÉ CYBER

**Enterprise defensive cybersecurity operations platform with human-controlled AI.**

FROGÉ CYBER is designed to help authorized teams monitor enrolled servers, ingest defensive telemetry, investigate alerts with AI, manage incidents, and govern response actions. AI is advisory: authorized humans retain control of security response actions.

> **Important:** This repository contains application code, a FastAPI backend, a React web UI, a Tauri desktop shell, and a separate Linux/Windows telemetry connector. Installing the dashboard does not automatically enroll or connect a customer server. Server enrollment is a separate, explicit step.

- **Repository:** https://github.com/soraysharma7-stack/Cyber
- **Default branch:** `main`
- **API docs (local):** http://127.0.0.1:8000/api/v1/docs
- **Health endpoint (local):** http://127.0.0.1:8000/api/v1/health

---

## Contents

1. [What FROGÉ CYBER includes](#what-frogé-cyber-includes)
2. [Architecture](#architecture)
3. [Requirements](#requirements)
4. [Quick start — Windows](#quick-start--windows)
5. [Quick start — Linux and macOS](#quick-start--linux-and-macos)
6. [First-time owner setup](#first-time-owner-setup)
7. [Development mode](#development-mode)
8. [Production deployment with Docker](#production-deployment-with-docker)
9. [HTTPS, domain, and network security](#https-domain-and-network-security)
10. [Connect a Linux server](#connect-a-linux-server)
11. [Connect a Windows server](#connect-a-windows-server)
12. [Configure AI providers](#configure-ai-providers)
13. [Run tests](#run-tests)
14. [Backup and recovery](#backup-and-recovery)
15. [Update the platform](#update-the-platform)
16. [Troubleshooting](#troubleshooting)
17. [Security model and limitations](#security-model-and-limitations)

---

## What FROGÉ CYBER includes

The repository currently contains these major areas:

- **Web console:** React 19, TypeScript, and Vite.
- **API:** FastAPI application under `backend/app/`.
- **Persistence:** SQLAlchemy models and Alembic migration; SQLite is used by the local default, PostgreSQL is required by production validation.
- **Background processing:** application worker and event pipeline.
- **Server enrollment:** authenticated, organization-bound, expiring single-use enrollment tokens and device credentials.
- **Customer connector:** Python connector for Linux and Windows under `froge-cyber-connector/`.
- **AI orchestration:** provider adapters for Ollama, OpenRouter, Groq, OpenAI-compatible endpoints, and the FROGÉ Agent adapter.
- **Desktop shell:** Tauri v2 under `src-tauri/`.
- **Deployment assets:** Docker Compose, Nginx configuration, backup script, and restore notes under `deploy/`.

The presence of an integration adapter does not mean an external product is already connected. Credentials, endpoint configuration, network access, and provider-side permissions are required.

## Architecture

| Component | Repository path | Responsibility |
|---|---|---|
| Web frontend | `src/` | Management dashboard and user interface |
| API backend | `backend/app/` | Authentication, organizations, servers, events, alerts, incidents, approvals, AI and system APIs |
| Database migrations | `backend/alembic/` | Schema migration |
| Worker | `backend/app/worker.py` | Background processing and heartbeat monitoring |
| Connector | `froge-cyber-connector/` | Read-only telemetry and heartbeat from an enrolled host |
| Reverse proxy | `deploy/nginx.conf` | Included Nginx HTTP proxy configuration |
| Desktop shell | `src-tauri/` | Tauri v2 desktop application |

**Typical deployment flow**

```text
Administrator browser
        |
        v
FROGÉ CYBER web console
        |
        v
Nginx / HTTPS reverse proxy
        |
        v
FastAPI backend ------ PostgreSQL
        |              Redis
        |
        +------ Background worker
        |
        +<----- Outbound HTTPS ----- Customer connector
        |
        +------ Configured AI provider (optional)
```

The connector initiates outbound communication to the backend. Customer servers do not need an inbound connector port opened for this design.

---

## Requirements

### Local web application

- Git
- Python 3.11 or newer
- Node.js 20 or newer and npm
- Windows PowerShell on Windows, or Bash on Linux/macOS

### Production deployment

- A supported Linux server or VM
- Docker Engine and Docker Compose plugin
- A domain name pointing to the server
- A valid TLS certificate and a correctly configured HTTPS reverse proxy
- Persistent storage for PostgreSQL, backups, and evidence
- Firewall rules that expose only the intended public web ports

The Compose file in this repository is a deployment starting point, not a substitute for production hardening. Review the [production notes](#production-deployment-with-docker) and [HTTPS section](#https-domain-and-network-security) before exposing it to the internet.

---

## Quick start — Windows

Open **PowerShell**. Do not run the commands from inside the `backend` directory.

### 1. Clone the repository

```powershell
git clone https://github.com/soraysharma7-stack/Cyber.git
cd Cyber
```

### 2. Check installed tools

```powershell
python --version
node --version
npm --version
git --version
```

Python must be 3.11+, Node.js must be 20+. If a command is not found, install the relevant official runtime and reopen PowerShell.

### 3. Install dependencies and build the web UI

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\scripts\install.ps1
```

The script creates a Python virtual environment, installs backend dependencies, installs npm packages, builds the frontend, creates a local `.env` if one does not exist, generates development secrets, creates local data folders, and applies the Alembic migration.

### 4. Start FROGÉ CYBER

```powershell
.\scripts\start.ps1
```

Keep this terminal open while using the application.

### 5. Open the application

- Web console: http://127.0.0.1:8000
- API documentation: http://127.0.0.1:8000/api/v1/docs
- Health check: http://127.0.0.1:8000/api/v1/health

The local start script binds to loopback (127.0.0.1). It is intended for local use, not direct public hosting.

---

## Quick start — Linux and macOS

Open a terminal:

### 1. Clone the repository

```bash
git clone https://github.com/soraysharma7-stack/Cyber.git
cd Cyber
```

### 2. Check runtimes

```bash
python3 --version
node --version
npm --version
git --version
```

Use Python 3.11+ and Node.js 20+.

### 3. Install

```bash
bash scripts/install.sh
```

The installer creates `.venv`, installs Python and npm dependencies, builds the frontend, creates a local `.env` with generated development secrets if needed, creates data directories, and applies the database migration.

### 4. Start

```bash
bash scripts/start.sh
```

Open:

- Web console: http://127.0.0.1:8000
- API docs: http://127.0.0.1:8000/api/v1/docs
- Health: http://127.0.0.1:8000/api/v1/health

Keep the terminal open. Stop the server with Ctrl+C.

---

## First-time owner setup

On the first launch, the web UI checks:

`GET /api/v1/auth/bootstrap-status`

If no user exists, the page displays the first-owner setup form.

1. Enter your organization name.
2. Enter the owner’s full name.
3. Enter an email address.
4. Create a strong password of at least 10 characters.
5. Submit the form.

The first-owner bootstrap endpoint is intended to work only while the database has no users. Once an owner exists, use the sign-in form.

**Production note:** Create the first owner only after the production HTTPS endpoint is correctly protected and reachable by the intended administrator. Do not use a shared or default password.

---

## Development mode

For frontend hot reload, run the backend and Vite in separate terminals.

### Terminal 1 — backend

Windows:

```powershell
.\.venv\Scripts\python.exe -m uvicorn app.main:app --app-dir backend --host 127.0.0.1 --port 8000
```

Linux/macOS:

```bash
.venv/bin/python -m uvicorn app.main:app --app-dir backend --host 127.0.0.1 --port 8000
```

### Terminal 2 — frontend

```bash
npm run dev
```

Open http://127.0.0.1:5173. Vite proxies `/api` requests to the local backend at port 8000.

For a production frontend bundle:

```bash
npm run build
```

The generated frontend files are written to `dist/`. The FastAPI application serves that directory when it exists.

---

## Production deployment with Docker

**Use a fresh, authorized server.** Before deployment, check that Docker is installed, the server has enough resources, DNS points to the server, and no existing application is using the required ports or data paths.

### 1. Connect to your server

From your administrator workstation, connect using your approved SSH method. Do not paste SSH private keys, passwords, or API credentials into this README, GitHub, or an AI chat.

### 2. Install Docker

Install Docker Engine and the Docker Compose plugin using the official instructions for your server distribution:

https://docs.docker.com/engine/install/

Verify:

```bash
docker --version
docker compose version
```

### 3. Clone the project

```bash
git clone https://github.com/soraysharma7-stack/Cyber.git
cd Cyber
```

### 4. Create the production environment file

```bash
cp .env.example .env
```

Generate secrets locally on the server:

```bash
python3 -c "import secrets; print(secrets.token_urlsafe(48))"
python3 -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
openssl rand -base64 32
```

Use the first output for `SECRET_KEY`, the second for `ENCRYPTION_KEY`, and a strong random password for `POSTGRES_PASSWORD`. Store the values in a secure password manager. Do not reuse development secrets.

Edit `.env` and set at least:

```dotenv
APP_ENV=production
APP_DEBUG=false

APP_BASE_URL=https://YOUR_REAL_DOMAIN
FRONTEND_URL=https://YOUR_REAL_DOMAIN
BACKEND_URL=https://YOUR_REAL_DOMAIN

DATABASE_URL=postgresql+psycopg://froge:REPLACE_WITH_URL_ENCODED_PASSWORD@postgres:5432/froge_cyber
REDIS_URL=redis://redis:6379/0

POSTGRES_PASSWORD=REPLACE_WITH_STRONG_DATABASE_PASSWORD
SECRET_KEY=REPLACE_WITH_GENERATED_SECRET_KEY
ENCRYPTION_KEY=REPLACE_WITH_GENERATED_FERNET_KEY

COOKIE_SECURE=true
CORS_ALLOWED_ORIGINS=https://YOUR_REAL_DOMAIN
TRUSTED_HOSTS=YOUR_REAL_DOMAIN
ENABLE_EMBEDDED_WORKER=false
```

Replace every placeholder. If the PostgreSQL password contains URL-reserved characters, percent-encode it in `DATABASE_URL`. The `POSTGRES_PASSWORD` value must match the password used in the URL.

The current `.env.example` does not define `POSTGRES_PASSWORD`; add it to `.env` yourself as shown above. Do not commit `.env`.

### 5. Build the frontend before starting the proxy

The Compose frontend service runs a build, but the proxy mounts the host's `./dist` directory. Build the frontend on the host first so the directory exists before Nginx starts.

Install Node.js 20+ and npm on the server, then run:

```bash
npm ci
npm run build
```

### 6. Validate production settings

The validation script imports the backend package. Install backend dependencies in a virtual environment first:

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r backend/requirements.txt
python deploy/validate.py
```

The validator should report valid production configuration. Resolve any validation failure before proceeding.

### 7. Start the services

```bash
docker compose up -d --build postgres redis backend worker proxy
```

The Compose file defines PostgreSQL, Redis, FastAPI, a worker, a frontend build service, and Nginx. The frontend build service is not needed in this command because the frontend was built on the host in the previous step.

### 8. Apply database migrations

```bash
docker compose exec backend alembic upgrade head
```

### 9. Inspect service status and logs

```bash
docker compose ps
docker compose logs --tail=100 backend
docker compose logs --tail=100 worker
docker compose logs --tail=100 proxy
```

Check the backend health endpoint from the server:

```bash
curl -fsS http://127.0.0.1/api/v1/health
```

If Nginx is not bound to loopback on the host, use the server's local address and configured port instead. Verify the public HTTPS URL only after a real TLS reverse proxy is configured.

### Important Docker Compose limitations to resolve before public production use

The checked-in `docker-compose.yml` and `deploy/nginx.conf` are not a complete internet-ready TLS deployment by themselves:

- `deploy/nginx.conf` currently contains an HTTP listener on port 80 only. It does not define a TLS listener or certificate paths.
- Compose publishes port 443, but the included Nginx configuration does not configure HTTPS on that port.
- Compose uses a default placeholder database password if `POSTGRES_PASSWORD` is missing. Always set a strong value.
- The frontend build service is a one-shot build container; it is not a running frontend web server. The host `dist/` directory must exist before Nginx serves it.
- The backend Docker image copies the backend directory, not the host frontend `dist/`; the proxy serves the host-mounted `dist/` directory.
- Review the Compose worker command, health checks, persistent volumes, file ownership, backup paths, and restart behavior against your target host before treating the deployment as production-ready.

For internet-facing production, place a correctly configured TLS reverse proxy in front of the application (or update the Nginx configuration to serve HTTPS with valid certificates), redirect HTTP to HTTPS, and ensure the application is reachable only through that secured entry point. Do not expose the plain HTTP configuration as a secure production service.

---

## HTTPS, domain, and network security

For a public deployment:

1. Create a DNS A/AAAA record for your domain pointing to the server.
2. Obtain a valid certificate from Let's Encrypt or your organization's certificate authority.
3. Configure an HTTPS reverse proxy to terminate TLS and forward requests to the backend.
4. Redirect HTTP to HTTPS.
5. Set `COOKIE_SECURE=true`.
6. Set `APP_BASE_URL`, `FRONTEND_URL`, and `BACKEND_URL` to the real HTTPS origin.
7. Set `CORS_ALLOWED_ORIGINS` to the exact frontend origin; do not use `*`.
8. Set `TRUSTED_HOSTS` to the real hostname.
9. Keep PostgreSQL and Redis private; do not publish their ports to the internet.
10. Expose only the ports required by the secured reverse proxy and administrative access.

The included `deploy/nginx.conf` is an HTTP proxy template, not a finished TLS configuration. Configure and test HTTPS before enrolling any production connector because connector TLS verification is enabled by default.

---

## Connect a Linux server

The connector is a separate program. Install it only on a server you own or are explicitly authorized to monitor.

### 1. Create a server record and enrollment token

1. Sign in to the FROGÉ CYBER web console as an authorized user.
2. Open **Server Manager**.
3. Select **Add Server**.
4. Enter the server name, hostname, operating system, environment, and group as appropriate.
5. Complete the enrollment wizard and generate a single-use token.
6. Copy the token into a secure temporary location. It expires according to the platform enrollment policy and must not be committed to source control or shared in logs.

The connector needs the correct organization ID. Use the organization associated with the server record and enrollment token.

### 2. Clone the repository on the monitored Linux server

```bash
git clone https://github.com/soraysharma7-stack/Cyber.git
cd Cyber/froge-cyber-connector
```

### 3. Install the connector

For the packaged system-service installation:

```bash
sudo bash packaging/linux/install.sh
```

The script creates a dedicated `froge-connector` system account, installs the connector under `/opt/froge-cyber-connector`, creates configuration under `/etc/froge-connector/`, and installs a systemd unit.

### 4. Configure the connector

Edit:

`/etc/froge-connector/config.yaml`

Set the actual HTTPS backend URL and organization ID:

```yaml
backend_url: "https://YOUR_REAL_DOMAIN"
organization_id: "YOUR_ORGANIZATION_ID"
verify_tls: true
ca_bundle_path: ""
state_dir: "/var/lib/froge-connector"
heartbeat_interval_seconds: 30
flush_interval_seconds: 15
max_buffer_events: 10000
telemetry_policy:
  collect_system_health: true
  collect_auth_logs: false
  collect_audit_events: false
  collect_app_security_logs: false
  log_paths: []
```

Keep TLS verification enabled. Do not use a self-signed certificate without configuring a trusted CA bundle. Ensure the connector service account can read its configuration and write only to its state directory.

### 5. Check backend reachability

```bash
sudo -u froge-connector /opt/froge-cyber-connector/.venv/bin/python -m src.main diagnostics --config /etc/froge-connector/config.yaml
```

The backend health endpoint must be reachable before enrollment.

### 6. Enroll with the single-use token

Run the command using the token supplied by the Server Manager wizard:

```bash
sudo -u froge-connector /opt/froge-cyber-connector/.venv/bin/python -m src.main enroll --config /etc/froge-connector/config.yaml --token 'PASTE_SINGLE_USE_TOKEN_HERE'
```

Do not save the token in shell history if your environment records command history. Prefer a protected, temporary method of supplying it. The token is sensitive and should be used once.

### 7. Start the service

```bash
sudo systemctl enable --now froge-connector
sudo systemctl status froge-connector
```

View service logs:

```bash
sudo journalctl -u froge-connector -f
```

### 8. Verify connection

- Check the service is running.
- Confirm the connector logs show acknowledged heartbeats.
- Confirm the server appears in Server Manager.
- Confirm its last heartbeat updates.
- Confirm telemetry events are visible after ingestion.

A successful installation alone is not proof of a successful connection. The server should be considered connected only after the backend has authenticated the connector heartbeat.

---

## Connect a Windows server

Run these steps on a Windows server that you are authorized to monitor.

### 1. Create the server enrollment

In the FROGÉ CYBER web console, open **Server Manager → Add Server**, create the server record, and generate a single-use enrollment token. Record the correct organization ID.

### 2. Clone the repository

Open PowerShell:

```powershell
git clone https://github.com/soraysharma7-stack/Cyber.git
cd Cyber\froge-cyber-connector
```

### 3. Install connector dependencies

```powershell
python --version
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
Copy-Item config.example.yaml config.yaml
```

If `config.yaml` already exists, do not overwrite it.

### 4. Edit `config.yaml`

Set the real backend URL and organization ID. Keep TLS verification enabled:

```yaml
backend_url: "https://YOUR_REAL_DOMAIN"
organization_id: "YOUR_ORGANIZATION_ID"
verify_tls: true
ca_bundle_path: ""
state_dir: "./connector-state"
heartbeat_interval_seconds: 30
flush_interval_seconds: 15
max_buffer_events: 10000
telemetry_policy:
  collect_system_health: true
  collect_auth_logs: false
  collect_audit_events: false
  collect_app_security_logs: false
  log_paths: []
```

### 5. Check reachability and enroll

```powershell
.\.venv\Scripts\python.exe -m src.main diagnostics --config config.yaml
.\.venv\Scripts\python.exe -m src.main enroll --config config.yaml --token 'PASTE_SINGLE_USE_TOKEN_HERE'
```

Use the actual single-use token. Avoid storing it in scripts, source control, or shared logs.

### 6. Run the connector

```powershell
.\.venv\Scripts\python.exe -m src.main run --config config.yaml
```

Keep the terminal open while the connector runs. The repository's Windows installer installs Python dependencies and creates configuration; it does **not** install a Windows Service. For unattended operation, deploy it using your organization's approved service-management method after reviewing the security and account permissions. Do not claim the Windows connector is a Windows Service unless one has actually been configured and verified.

### 7. Check connector status

Open a second PowerShell window in the connector directory:

```powershell
.\.venv\Scripts\python.exe -m src.main status --config config.yaml
```

Also check the server's heartbeat and telemetry in the FROGÉ CYBER dashboard.

---

## Configure AI providers

AI is optional. The platform can run without an external AI provider.

Supported provider identifiers in the backend include:

- `none`
- `ollama`
- `openrouter`
- `groq`
- `openai_compatible`
- `froge_agent`

For a local environment, edit the ignored `.env` file. Example for OpenRouter:

```dotenv
AI_PROVIDER=openrouter
AI_MODEL=YOUR_PROVIDER_MODEL_ID
OPENROUTER_API_KEY=YOUR_OPENROUTER_API_KEY
OPENROUTER_BASE_URL=https://openrouter.ai/api/v1
```

Example for Groq:

```dotenv
AI_PROVIDER=groq
AI_MODEL=YOUR_SUPPORTED_GROQ_MODEL_ID
GROQ_API_KEY=YOUR_GROQ_API_KEY
GROQ_BASE_URL=https://api.groq.com/openai/v1
```

Example for Ollama:

```dotenv
AI_PROVIDER=ollama
AI_MODEL=YOUR_INSTALLED_OLLAMA_MODEL
OLLAMA_BASE_URL=http://127.0.0.1:11434
```

Restart the backend after changing environment variables. For production Docker, update the server-side `.env` and recreate the backend service:

```bash
docker compose up -d --force-recreate backend worker
```

The Ollama URL must be reachable from the backend process/container. In Docker, `127.0.0.1` refers to the backend container itself, not the host. Configure a reachable Ollama host or a private service endpoint.

Never put provider keys in frontend code, commit them to Git, or paste them into public issue reports. Organization-level privacy controls can block external AI data transfer; respect the Local Only policy.

---

## Run tests

From the repository root, install the relevant dependencies first.

### Backend tests

```bash
.venv/bin/python -m pytest backend/tests
```

Windows PowerShell:

```powershell
.\.venv\Scripts\python.exe -m pytest backend\tests
```

### Connector tests

```bash
.venv/bin/python -m pytest froge-cyber-connector/tests
```

Windows PowerShell:

```powershell
.\.venv\Scripts\python.exe -m pytest froge-cyber-connector\tests
```

### Frontend production build

```bash
npm run build
```

### Docker status

```bash
docker compose ps
docker compose logs --tail=100
```

Do not treat a successful frontend build as proof that backend APIs, connector enrollment, external integrations, or production security have been verified.

---

## Backup and recovery

### SQLite local backup

From the repository root:

```bash
bash deploy/backup.sh
```

The script copies `data/froge_cyber.db` to `backups/` and creates a SHA-256 checksum file.

### PostgreSQL production backup

The included `deploy/backup.sh` uses `pg_dump` when `DATABASE_URL` is a PostgreSQL URL. Run it in an environment where the PostgreSQL client tools are installed and the database URL is configured:

```bash
export DATABASE_URL='postgresql://USER:URL_ENCODED_PASSWORD@HOST:5432/DATABASE'
bash deploy/backup.sh
```

Keep backup files encrypted and outside the public web root. Test restoration on a separate environment before relying on a backup for disaster recovery.

See [deploy/restore.md](deploy/restore.md) for the repository's restore notes. Review the commands against your actual PostgreSQL deployment and backup location before running them.

---

## Update the platform

Before updating a production deployment:

1. Take and verify a database backup.
2. Review the release/commit and changes.
3. Confirm compatibility and maintenance window.
4. Update the source.
5. Rebuild the frontend and backend images.
6. Apply database migrations.
7. Restart services.
8. Check health, logs, authentication, and connector heartbeat.

Example update commands for an existing Git checkout:

```bash
git status
git pull --ff-only
npm ci
npm run build
docker compose build backend worker
docker compose up -d
docker compose exec backend alembic upgrade head
docker compose ps
```

Do not run an update on a production database without a verified backup and a rollback plan.

---

## Troubleshooting

### The web page says it cannot reach the API

- Confirm the backend is running.
- Check http://127.0.0.1:8000/api/v1/health.
- Check backend terminal output.
- If using Vite development mode, confirm the backend is listening on port 8000.

### Port 8000 is already in use

Stop or reconfigure the process using that port. Do not terminate an unknown production process. The local start script uses port 8000.

### PowerShell blocks a script

Use a process-scoped execution policy for the current PowerShell session:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
```

Then run the install script again.

### Database migration fails

- Check `DATABASE_URL`.
- Confirm the database service is healthy and reachable.
- Check the backend dependency installation.
- Review the full Alembic error.
- Do not delete the database to bypass a migration failure.

### Connector diagnostics fail

- Check `backend_url` in `config.yaml`.
- Check DNS and outbound HTTPS connectivity.
- Check the backend health endpoint.
- Check TLS certificate validity and CA trust.
- Check that the platform is reachable from the monitored server.

### Enrollment fails

- Confirm the token was copied correctly.
- Confirm it has not expired or already been used.
- Confirm the organization ID matches the server enrollment.
- Generate a new token from Server Manager if the previous token is no longer valid.
- Do not reuse a token from another server or organization.

### Server is not shown as Connected

- Check connector process/service status.
- Check connector logs for heartbeat acknowledgements.
- Check the server's last heartbeat in Server Manager.
- Check backend logs and network access.
- Confirm enrollment completed and credentials were saved.
- Do not manually change database status to make the dashboard appear connected.

---

## Security model and limitations

FROGÉ CYBER is intended for defensive monitoring and authorized administration.

The connector is designed for:

- Outbound HTTPS/TLS communication.
- Single-use, expiring enrollment tokens.
- Device credentials and certificates.
- Read-only declarative telemetry collection.
- Encrypted local offline event buffering.
- Heartbeat reporting and telemetry delivery.

The connector explicitly rejects executable policy keys and does not provide arbitrary remote shell execution. It is not a remote administration or command-and-control agent.

Other security principles:

- Keep `.env`, API keys, passwords, device credentials, and certificates out of Git.
- Keep PostgreSQL and Redis on private networks.
- Use HTTPS for any public deployment.
- Use least-privilege operating-system accounts.
- Keep human approval requirements for security response actions.
- Treat logs, imported evidence, and AI-generated text as untrusted data.
- Review integration permissions before connecting external security platforms.

### Features that require additional configuration

- OpenRouter, Groq, Ollama, and FROGÉ Agent require a valid configured provider endpoint and, where applicable, credentials.
- SIEM/EDR/cloud integrations require customer-side credentials, permissions, network access, and provider-specific setup.
- Public HTTPS requires a valid TLS configuration; the checked-in Nginx file is not a complete TLS deployment.
- The Windows connector installer does not register a Windows Service.
- A connector is not connected until enrollment, authenticated heartbeat, and telemetry delivery are verified.

### Project documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Existing Feature Audit](docs/AUDIT.md)
- [Production Deployment Guide](docs/DEPLOYMENT.md)
- [Connector Guide](froge-cyber-connector/README.md)
- [Backup and Restore Notes](deploy/restore.md)

---

## License

Check the repository's license file and terms before redistributing or deploying FROGÉ CYBER for third parties.
