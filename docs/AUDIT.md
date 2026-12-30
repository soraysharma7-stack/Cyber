# FROGÉ CYBER — Existing Repository Feature Audit

Date: 2026-12-30  
Repository inspected: `c:\Users\HP\Downloads\froge cyber`  
Remote repository checked: `https://github.com/soraysharma7-stack/Cyber.git` (empty — 0 commits, 0 branches at audit time)

## Existing Stack Summary

- **Frontend:** React 19.1, TypeScript 5.8, Vite 7.1 (`src/App.tsx`, `src/styles.css`, `src/data/tools.ts`)
- **Desktop shell / local backend:** Tauri v2 + Rust (`src-tauri/src/main.rs`) + bundled SQLite (`rusqlite`)
- **Existing tests:** Rust unit tests in `src-tauri/src/main.rs` covering scanner normalization, local chat validation, web target parsing, and private IP filtering
- **Other files:** `download_aura_7b_colab.ipynb` (standalone experimental Qwen2.5-7B Colab notebook, not connected to app), `generate_icons.py`
- **No existing:** Central Python/FastAPI backend, PostgreSQL schema/migrations, Redis/queue, multi-tenant auth/RBAC, Server Manager, Customer Connector, AI Agent backend service, Docker/Compose deployment files, or external SIEM integrations.

## Feature Classification

| Feature | Classification | Evidence & Notes |
| --- | --- | --- |
| Tauri desktop shell & SQLite storage | **Working** | `src-tauri/src/main.rs` initializes WAL SQLite DB with 9 local tables. Preserved untouched. |
| Local tool PATH detection | **Working** | `get_tool_availability` checks executables on `PATH` without launching them. |
| Windows device summary & TCP snapshot | **Working** | `get_device_summary` and `get_network_connections` (Windows-only, Tauri IPC). |
| Windows failed-login monitoring (Event ID 4625) | **Working** | Read-only, opt-in refresh while desktop app is open. |
| File SHA-256 evidence metadata | **Working** | Rejects files > 1 GiB and network shares; never executes files. |
| Approved local scanner runs (Trivy/Gitleaks/Semgrep/ClamAV/YARA) | **Working** | Gated by short-lived, single-use `guardian_approvals`, emergency stop, and hash-chained `guardian_audit_events`. |
| Read-only web header assessment | **Working** | Single request, rejects private/loopback/link-local IPs and credentials in URLs. |
| Ollama local chat (`127.0.0.1:11434`) | **Working** | Preserved; advisory-only, alternating user/assistant turns, no tool execution. |
| NCM Cyber local knowledge notes & reports | **Working** | Deterministic SQLite note search; JSON/HTML/CSV report export. |
| Redaction preview (`redactSensitiveText`) | **Partially working** | Frontend regex preview only (3 patterns). Missing server-side policy engine & pre-AI enforcement. |
| AI Analyst page | **Partially working** | Works only inside Tauri with local Ollama; no OpenRouter/Groq/FROGÉ Agent adapters, no structured investigation schema, no memory. |
| Security Intelligence (MITRE / Advisories) | **UI only** | Hardcoded static arrays of MITRE tactics and sample advisories. |
| Digital Footprint | **UI only** | Generates passive reference URLs/commands locally without backend requests. |
| API Connections / Model Center | **Partially working** | Checks Ollama only; other providers shown as planned/unconfigured. |
| Web-only deployment (no desktop installer) | **Missing** | App displayed an error when opened outside Tauri (`!desktop`). |
| Central FastAPI backend & `/api/v1` REST API | **Missing** | To be built in `backend/`. |
| PostgreSQL / Alembic migrations / Redis option | **Missing** | To be built in `backend/alembic/` and `docker-compose.yml`. |
| Authentication, sessions, MFA, RBAC, multi-tenancy | **Missing** | To be built in `backend/app/security.py` and routers. |
| Server Management Center & Server Connection Wizard | **Missing** | To be built end-to-end (backend + DB + UI). |
| Customer Server Connector (`froge-cyber-connector`) | **Missing** | To be built as standalone Linux/Windows Python project. |
| Heartbeat monitoring & real-time WebSocket updates | **Missing** | To be built in `backend/app/worker.py` and `notifications.py`. |
| Event ingestion pipeline, queue, DLQ, detection rules | **Missing** | To be built in `backend/app/pipeline.py` and `detections.py`. |
| Alerts, Incidents, Evidence repository, Baselines | **Missing** | To be built end-to-end. |
| Human Approval Center & Controlled Response | **Missing** | To be built in backend with strict non-self-approval, expiry, replay & tenant enforcement. |
| External Integrations (Sentinel, Splunk, CrowdStrike, Wiz, Webhooks) | **Missing** | Adapter framework + real HTTP/webhook verification to be built (honestly marked unconfigured without credentials). |
| FROGÉ AI Agent Service integration | **Missing** | No sibling FROGÉ AI Agent repo exists in workspace; documented configurable adapter created without inventing live connectivity. |
| Deployment Center, Backups/Restore, Diagnostics | **Missing** | To be built end-to-end with terminal install scripts (`scripts/install.sh`, `scripts/install.ps1`). |
| Automated backend/connector integration tests | **Missing** | To be built with `pytest`. |

## Preservation Strategy

- Keep `src-tauri/` and `src/data/tools.ts` intact so existing Tauri desktop functionality is preserved.
- Upgrade the React frontend (`src/`) into a full **web-first enterprise SOC console** connected to the new FastAPI `/api/v1` backend and WebSocket stream — installable and runnable strictly from the terminal with **no desktop installer**.
- Keep all unconfigured external providers honestly reported as `Not Configured` — never fake connectivity or demo metrics as production telemetry.
