"""System health, dashboard summary, diagnostics, deployment metadata, backups, updates, and live WebSocket."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, WebSocket, WebSocketDisconnect
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.ai_orchestrator import list_provider_statuses
from app.audit import record_audit, verify_audit_chain
from app.backups import create_database_backup, verify_backup
from app.config import get_settings
from app.database import get_db
from app.models import (
    Alert,
    ApprovalRequest,
    Asset,
    BackupRecord,
    ConnectorAgent,
    EventQueueItem,
    Incident,
    IntegrationConfig,
    NormalizedEvent,
    Notification,
    Server,
)
from app.notifications import hub
from app.security import AuthContext, decode_access_token, require_permission
from app.worker import worker

router = APIRouter(prefix="/api/v1", tags=["System"])


@router.get("/health")
def health_check(db: Session = Depends(get_db)):
    settings = get_settings()
    db_ok = True
    db_error = ""
    try:
        db.execute(text("SELECT 1"))
    except Exception as exc:
        db_ok = False
        db_error = str(exc)
    return {
        "status": "healthy" if db_ok else "degraded",
        "service": settings.app_name,
        "version": settings.app_version,
        "environment": settings.app_env,
        "database": {"ok": db_ok, "dialect": db.bind.dialect.name if db.bind else "unknown", "error": db_error or None},
        "worker": {"running": worker.running, "last_tick_at": worker.last_tick_at, "processed_total": worker.processed_total},
    }


@router.get("/dashboard")
def dashboard_summary(ctx: AuthContext = Depends(require_permission("org:read")), db: Session = Depends(get_db)):
    org_id = ctx.organization.id
    servers = db.query(Server).filter(Server.organization_id == org_id).all()
    alerts_open = db.query(Alert).filter(Alert.organization_id == org_id, Alert.status.in_(["open", "investigating", "escalated"])).count()
    alerts_crit = db.query(Alert).filter(Alert.organization_id == org_id, Alert.severity == "critical", Alert.status != "resolved").count()
    incidents_open = db.query(Incident).filter(Incident.organization_id == org_id, Incident.status.in_(["open", "investigating", "contained"])).count()
    approvals_pending = db.query(ApprovalRequest).filter(ApprovalRequest.organization_id == org_id, ApprovalRequest.status == "pending").count()
    events_total = db.query(NormalizedEvent).filter(NormalizedEvent.organization_id == org_id).count()
    assets_total = db.query(Asset).filter(Asset.organization_id == org_id).count()
    integrations = db.query(IntegrationConfig).filter(IntegrationConfig.organization_id == org_id).all()
    recent_alerts = db.query(Alert).filter(Alert.organization_id == org_id).order_by(Alert.created_at.desc()).limit(6).all()
    notifications = db.query(Notification).filter(Notification.organization_id == org_id).order_by(Notification.created_at.desc()).limit(8).all()
    return {
        "metrics": {
            "monitored_assets": assets_total + len(servers),
            "enrolled_servers": len(servers),
            "connected_servers": sum(1 for s in servers if s.connection_status == "Connected"),
            "disconnected_servers": sum(1 for s in servers if s.connection_status == "Disconnected"),
            "open_alerts": alerts_open,
            "critical_alerts": alerts_crit,
            "open_incidents": incidents_open,
            "pending_approvals": approvals_pending,
            "event_volume": events_total,
            "integrations_total": len(integrations),
            "integrations_connected": sum(1 for i in integrations if i.connection_status == "Connected"),
        },
        "recent_alerts": [
            {"id": a.id, "title": a.title, "severity": a.severity, "status": a.status, "created_at": a.created_at.isoformat()}
            for a in recent_alerts
        ],
        "notifications": [
            {"id": n.id, "severity": n.severity, "title": n.title, "message": n.message, "created_at": n.created_at.isoformat()}
            for n in notifications
        ],
    }


@router.get("/diagnostics")
def connection_diagnostics(ctx: AuthContext = Depends(require_permission("system:read")), db: Session = Depends(get_db)):
    settings = get_settings()
    checks = []

    # 1. Backend / API
    checks.append({"check": "Backend API", "status": "ok", "detail": f"FastAPI v{settings.app_version} ({settings.app_env}) reachable."})

    # 2. Database
    try:
        db.execute(text("SELECT 1"))
        checks.append({"check": "Database", "status": "ok", "detail": f"Connected ({db.bind.dialect.name})."})
    except Exception as exc:
        checks.append({"check": "Database", "status": "error", "detail": f"Database error: {str(exc)[:180]}"})

    # 3. TLS
    if settings.backend_url.startswith("https://") or settings.tls_cert_file:
        checks.append({"check": "TLS Configuration", "status": "ok", "detail": "HTTPS/TLS configured."})
    else:
        checks.append({
            "check": "TLS Configuration",
            "status": "warning",
            "detail": "Running plain HTTP (acceptable for localhost dev; configure TLS_CERT_FILE or deploy/nginx.conf for production).",
        })

    # 4. Event Queue
    pending = db.query(EventQueueItem).filter(EventQueueItem.status == "pending").count()
    dlq = db.query(EventQueueItem).filter(EventQueueItem.status == "dead_letter").count()
    checks.append({
        "check": "Event Queue",
        "status": "warning" if dlq > 0 else "ok",
        "detail": f"backend={settings.event_queue_backend}, pending={pending}, dead_letter={dlq}",
    })

    # 5. Background Worker
    checks.append({
        "check": "Background Worker",
        "status": "ok" if worker.running else "warning",
        "detail": f"running={worker.running}, last_tick={worker.last_tick_at or 'never'}, processed={worker.processed_total}",
    })

    # 6. Connectors
    agents_total = db.query(ConnectorAgent).filter(ConnectorAgent.organization_id == ctx.organization.id, ConnectorAgent.revoked_at.is_(None)).count()
    agents_live = db.query(ConnectorAgent).filter(ConnectorAgent.organization_id == ctx.organization.id, ConnectorAgent.status == "Connected").count()
    checks.append({
        "check": "Customer Connectors",
        "status": "ok" if agents_live > 0 or agents_total == 0 else "warning",
        "detail": f"{agents_live}/{agents_total} active connectors sending heartbeats.",
    })

    # 7. AI Providers
    ai_statuses = list_provider_statuses(db, ctx.organization)
    configured_ai = [p["provider"] for p in ai_statuses if p["configured"]]
    checks.append({
        "check": "AI Providers",
        "status": "ok" if configured_ai else "warning",
        "detail": f"Configured: {', '.join(configured_ai)}" if configured_ai else "No AI provider configured (optional).",
    })

    # 8. Integrations
    ints = db.query(IntegrationConfig).filter(IntegrationConfig.organization_id == ctx.organization.id).all()
    conn_ints = sum(1 for i in ints if i.connection_status == "Connected")
    checks.append({
        "check": "External Integrations",
        "status": "ok" if conn_ints == len(ints) and ints else "info",
        "detail": f"{conn_ints}/{len(ints)} configured integrations verified Connected.",
    })

    # 9. Audit Chain
    chain = verify_audit_chain(db, limit=1000)
    checks.append({
        "check": "Audit Hash Chain",
        "status": "ok" if chain["valid"] else "error",
        "detail": f"valid={chain['valid']}, checked={chain['checked']} entries.",
    })

    return {"checks": checks}


@router.get("/deployment")
def deployment_overview(ctx: AuthContext = Depends(require_permission("system:read")), db: Session = Depends(get_db)):
    settings = get_settings()
    return {
        "app_env": settings.app_env,
        "app_version": settings.app_version,
        "backend_url": settings.backend_url,
        "frontend_url": settings.frontend_url,
        "database_dialect": db.bind.dialect.name if db.bind else "unknown",
        "redis_configured": bool(settings.redis_url),
        "event_queue_backend": settings.event_queue_backend,
        "tls_configured": bool(settings.tls_cert_file or settings.backend_url.startswith("https://")),
        "worker_running": worker.running,
        "repo_url": "https://github.com/soraysharma7-stack/Cyber",
        "install_commands": {
            "linux_macos": "git clone https://github.com/soraysharma7-stack/Cyber.git && cd Cyber && bash scripts/install.sh && bash scripts/start.sh",
            "windows_powershell": "git clone https://github.com/soraysharma7-stack/Cyber.git; cd Cyber; .\\scripts\\install.ps1; .\\scripts\\start.ps1",
            "docker_compose": "cp .env.example .env && docker compose up -d --build",
            "connector_linux": "cd froge-cyber-connector && python3 -m venv .venv && . .venv/bin/activate && pip install -r requirements.txt && python -m src.main enroll --help",
        },
        "environment_flags": {
            "CORS_ALLOWED_ORIGINS": settings.cors_allowed_origins,
            "CONNECTOR_HEARTBEAT_INTERVAL_SECONDS": settings.connector_heartbeat_interval_seconds,
            "CONNECTOR_HEARTBEAT_TIMEOUT_SECONDS": settings.connector_heartbeat_timeout_seconds,
            "EVENT_RETENTION_DAYS": settings.event_retention_days,
        },
    }


@router.get("/infrastructure/map")
def infrastructure_map(ctx: AuthContext = Depends(require_permission("servers:read")), db: Session = Depends(get_db)):
    org_id = ctx.organization.id
    servers = db.query(Server).filter(Server.organization_id == org_id).all()
    integrations = db.query(IntegrationConfig).filter(IntegrationConfig.organization_id == org_id).all()
    ai_providers = [p for p in list_provider_statuses(db, ctx.organization) if p["configured"]]
    return {
        "core": {
            "backend": {"label": "FROGÉ FastAPI Backend", "status": "Connected"},
            "database": {"label": f"Database ({db.bind.dialect.name if db.bind else 'db'})", "status": "Connected"},
            "worker": {"label": "Background Worker", "status": "Connected" if worker.running else "Disconnected"},
        },
        "servers": [
            {
                "id": s.id,
                "label": s.name,
                "connection_status": s.connection_status,
                "health_status": s.health_status,
                "events_received": s.events_received,
            }
            for s in servers
        ],
        "integrations": [
            {"id": i.id, "label": i.name, "provider": i.provider, "status": i.connection_status}
            for i in integrations
        ],
        "ai_providers": [
            {"id": p["provider"], "label": p["label"], "status": p["status"]}
            for p in ai_providers
        ],
    }


@router.get("/backups")
def list_backups(ctx: AuthContext = Depends(require_permission("backups:manage")), db: Session = Depends(get_db)):
    rows = db.query(BackupRecord).order_by(BackupRecord.created_at.desc()).limit(50).all()
    return {
        "items": [
            {
                "id": b.id,
                "file_name": b.file_name,
                "backup_type": b.backup_type,
                "size_bytes": b.size_bytes,
                "sha256": b.sha256,
                "status": b.status,
                "verified_at": b.verified_at.isoformat() if b.verified_at else None,
                "created_at": b.created_at.isoformat(),
            }
            for b in rows
        ]
    }


@router.post("/backups", status_code=201)
def run_backup(ctx: AuthContext = Depends(require_permission("backups:manage")), db: Session = Depends(get_db)):
    rec = create_database_backup(db, org_id=ctx.organization.id, user_id=ctx.user.id)
    record_audit(
        db,
        "backup_created",
        organization_id=ctx.organization.id,
        actor_user_id=ctx.user.id,
        actor_label=ctx.user.email,
        target_type="backup",
        target_id=rec.id,
        detail=f"Created backup {rec.file_name} ({rec.size_bytes} bytes, sha256={rec.sha256[:12]}).",
    )
    db.commit()
    return {"id": rec.id, "file_name": rec.file_name, "sha256": rec.sha256, "size_bytes": rec.size_bytes, "status": rec.status}


@router.post("/backups/{backup_id}/verify")
def verify_backup_endpoint(
    backup_id: str,
    ctx: AuthContext = Depends(require_permission("backups:manage")),
    db: Session = Depends(get_db),
):
    return verify_backup(db, backup_id)


@router.get("/updates")
def update_center(ctx: AuthContext = Depends(require_permission("system:read")), db: Session = Depends(get_db)):
    settings = get_settings()
    versions: dict[str, int] = {}
    for a in db.query(ConnectorAgent).filter(ConnectorAgent.organization_id == ctx.organization.id).all():
        versions[a.version] = versions.get(a.version, 0) + 1
    return {
        "application_version": settings.app_version,
        "backend_version": settings.app_version,
        "min_connector_version": settings.connector_min_version,
        "deployed_connector_versions": versions,
        "release_channel": "stable",
        "release_verification": "Signed git releases & SHA-256 checksums required before upgrade.",
    }


@router.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket, token: str = Query(default="")):
    raw_token = token or websocket.cookies.get("froge_access", "")
    if not raw_token:
        await websocket.close(code=4401)
        return
    try:
        payload = decode_access_token(raw_token)
        org_id = str(payload.get("org") or "")
        if not org_id:
            await websocket.close(code=4401)
            return
    except ValueError:
        await websocket.close(code=4401)
        return

    await hub.connect(org_id, websocket)
    try:
        while True:
            msg = await websocket.receive_text()
            if msg == "ping":
                await websocket.send_text('{"type":"pong"}')
    except WebSocketDisconnect:
        hub.disconnect(org_id, websocket)
    except Exception:
        hub.disconnect(org_id, websocket)
