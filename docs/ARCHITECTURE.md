# FROGÉ CYBER — Five-Layer Architecture

## Overview

FROGÉ CYBER is an enterprise AI-powered defensive cybersecurity operations platform built around one core principle: **human-controlled AI cybersecurity**.

```
Layer A: Enterprise Web Frontend (React 19 + TypeScript + Vite)
   │  REST (/api/v1/*) + WebSocket (/api/v1/ws)
   ▼
Layer B: Application Server (FastAPI + Pydantic v2 + SQLAlchemy 2.x + Alembic)
   │  Auth, RBAC, Tenant Isolation, Enrollment, API, Redaction, AI Orchestration, Approvals
   ▼
Layer C: Data & Processing Infrastructure
   │  PostgreSQL (prod) / SQLite (dev)  │  Durable Event Queue + DLQ (DB / Redis)  │  Background Worker
   ▲
   │  Outbound HTTPS/TLS + HMAC/Cert Auth (NO inbound customer ports, NO remote shell)
Layer D: Customer Security Connectors (froge-cyber-connector/)
   │  Linux & Windows read-only telemetry collectors, encrypted offline SQLite queue, heartbeats
   ▼
Layer E: External Providers (Adapter-based, opt-in credentials)
   OpenRouter · Groq · Ollama/Local AI · FROGÉ AI Agent Service
   Microsoft Sentinel · Splunk · CrowdStrike · Wiz · Signed Webhooks
```

## Security Guarantees

1. **Multi-tenant isolation:** Every record carries `organization_id`; all queries scope strictly by authenticated user's active organization.
2. **No remote shell / arbitrary execution:** Connectors only execute read-only, allowlisted OS collectors and never interpret event payloads or AI output as commands.
3. **Single-use expiring enrollment tokens:** Tokens are hashed (SHA-256) at rest, single-use, bound to one organization, and time-limited.
4. **Device credentials & rotation:** Enrollment issues a unique device identity, X.509 client certificate (self-signed internal CA when configured), and rotatable HMAC API secret encrypted at rest.
5. **Heartbeat-verified status:** A server is never marked `Connected` merely by DB insertion. It transitions to `Connected` only after valid authenticated enrollment/heartbeat within `CONNECTOR_HEARTBEAT_WARNING_SECONDS`.
6. **Pre-AI server-side privacy redaction:** External AI calls pass through `backend/app/privacy.py` before leaving the server and obey organization `allow_external_ai` data-transfer controls.
7. **Human-in-the-loop response:** Destructive/external actions always require an explicit `ApprovalRequest`. Backend enforces expiry, non-self-approval (configurable), replay protection, tenant matching, and immutable audit logging.
8. **Prompt-injection resistance:** Imported logs, alerts, and evidence are wrapped as untrusted quoted data with read-only tool permissions.
9. **Append-oriented hash-chained audit trail:** Every sensitive action records `previous_hash` and `event_hash` (SHA-256) for tamper-evidence verification.

## Deployment Modes

1. **Development (terminal, zero external services):** SQLite + embedded background worker + Vite dev or built SPA served by FastAPI.
2. **Single-server Docker Compose:** Nginx TLS proxy + FastAPI + Worker + PostgreSQL + Redis.
3. **On-premises:** Customer-hosted Docker Compose or systemd/PowerShell inside private network; connectors dial outbound over internal HTTPS.
4. **Cloud / Hybrid:** Central backend behind managed TLS; customer connectors dial outbound over HTTPS with zero inbound firewall rules on customer networks.
