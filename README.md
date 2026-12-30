# FROGÉ CYBER

**Enterprise AI-powered defensive cybersecurity operations platform** — built around one principle: **human-controlled AI cybersecurity**.

AI investigates, analyzes, explains, and recommends. Authorized humans retain control over every security action.

> **Terminal-First Web Platform — No Desktop Installer Required.**  
> Install and launch FROGÉ CYBER cleanly from your terminal on Linux, macOS, Windows, or Docker. The existing Tauri desktop app (`src-tauri/`) is also preserved intact.

---

## Quick Terminal Install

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

Then open **`http://127.0.0.1:8000`** in your browser.  
API interactive OpenAPI docs: **`http://127.0.0.1:8000/api/v1/docs`**.

### Production Docker Compose (PostgreSQL + Redis + FastAPI + Worker + Nginx)
```bash
cp .env.example .env
# Configure APP_ENV=production, POSTGRES_PASSWORD, SECRET_KEY, ENCRYPTION_KEY, CORS_ALLOWED_ORIGINS
docker compose up -d --build
```

---

## Architecture (Five Layers)

| Layer | Location | Stack |
| --- | --- | --- |
| **A — Enterprise Web UI** | `src/` | React 19, TypeScript, Vite, WebSocket live updates |
| **B — Application Server** | `backend/app/` | FastAPI, Pydantic v2, SQLAlchemy 2.x, Alembic |
| **C — Data & Event Pipeline** | `backend/app/pipeline.py`, `worker.py` | PostgreSQL (prod) / SQLite (dev), Redis option, durable queue + DLQ |
| **D — Customer Connector** | `froge-cyber-connector/` | Lightweight Python Linux/Windows connector, encrypted offline buffer, outbound HTTPS only |
| **E — External Providers** | `backend/app/ai_orchestrator.py`, `integrations.py` | OpenRouter, Groq, Ollama, FROGÉ AI Agent adapter, Sentinel, Splunk, CrowdStrike, Wiz, Signed Webhooks |

---

## Key Capabilities

- **Server Management Center:** Fleet dashboard, server groups, 6-step Add Server enrollment wizard, device certificates, credential rotation/revocation, and heartbeat-verified statuses (never shows `Connected` from DB insert alone).
- **Standalone Customer Connector:** Outbound HTTPS/TLS only, single-use expiring enrollment tokens, encrypted SQLite offline buffering, strict read-only declarative telemetry policy, **zero remote shell / arbitrary execution**.
- **Event Pipeline & Threat Detection:** Deduplication, server-side secret redaction, durable queue with retry & dead-letter queue, 10 built-in defensive rules mapped to MITRE ATT&CK, auto-correlation of critical alerts into incidents.
- **Human-Controlled Approvals & Response:** Dual-approval policy (blocks self-approval), expiry, replay protection, tenant isolation, provider-confirmation honesty, and hash-chained audit logs.
- **AI Security Analyst & Specialist Agents:** Structured investigation output, prompt-injection resistance (`<UNTRUSTED_EVIDENCE>` isolation), pre-transfer server-side redaction, organization-level `Local Only` data transfer controls, interchangeable providers.
- **Multi-Tenant Enterprise RBAC & Governance:** 7 roles enforced in backend, optional TOTP MFA, organization isolation, hash-chained audit trail with integrity verification, backups & SHA-256 verification.

---

## Running Tests

```bash
# Backend integration & security tests
pytest backend/tests

# Connector unit & encryption tests
pytest froge-cyber-connector/tests

# Frontend TypeScript & Vite production build
npm run build
```

---

## Documentation

- [Existing Repository Feature Audit](docs/AUDIT.md)
- [Five-Layer Architecture](docs/ARCHITECTURE.md)
- [Production Deployment Guide](docs/DEPLOYMENT.md)
- [Customer Server Connector](froge-cyber-connector/README.md)
- [Disaster Recovery & Restore](deploy/restore.md)

## Security & Honesty Principles

- Never commits `.env`, real API keys, private keys, or device certificates.
- Never displays demo/mock records as live production data.
- Never marks unconfigured AI or SIEM providers as connected.
- Never executes arbitrary shell commands on customer servers or treats logs/AI text as executable instructions.
