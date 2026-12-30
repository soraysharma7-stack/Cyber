"""Connector agent management, authenticated heartbeats, config updates, credential rotation, and AI task listing."""

from __future__ import annotations

import secrets
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.audit import record_audit
from app.config import get_settings
from app.database import get_db
from app.models import (
    AgentHeartbeat,
    AITask,
    ConnectorAgent,
    DeviceCertificate,
    Server,
    ServerActivity,
    ServerHealthRecord,
    utcnow,
)
from app.notifications import hub
from app.security import AuthContext, issue_device_certificate, require_permission, sha256_hex, store_secret, verify_agent_auth

router = APIRouter(prefix="/api/v1/agents", tags=["Agents"])


class HeartbeatRequest(BaseModel):
    server_id: str
    connector_version: str = Field(default="1.0.0", max_length=40)
    os_info: str = Field(default="", max_length=160)
    collector_status: dict = Field(default_factory=dict)
    queue_depth: int = Field(default=0, ge=0)
    last_event_delivery_at: str | None = None
    service_health: dict = Field(default_factory=dict)
    reported_at: str | None = None


class AgentConfigUpdate(BaseModel):
    telemetry_policy: dict


@router.get("/tasks")
def list_ai_agent_tasks(ctx: AuthContext = Depends(require_permission("ai:use")), db: Session = Depends(get_db)):
    rows = (
        db.query(AITask)
        .filter(AITask.organization_id == ctx.organization.id)
        .order_by(AITask.created_at.desc())
        .limit(50)
        .all()
    )
    return {
        "items": [
            {
                "id": t.id,
                "provider": t.provider,
                "model": t.model,
                "agent_type": t.agent_type,
                "mode": t.mode,
                "status": t.status,
                "incident_id": t.incident_id,
                "alert_id": t.alert_id,
                "correlation_id": t.correlation_id,
                "redaction_categories": t.redaction_categories,
                "prompt_tokens": t.prompt_tokens,
                "completion_tokens": t.completion_tokens,
                "error_message": t.error_message,
                "created_at": t.created_at.isoformat(),
                "completed_at": t.completed_at.isoformat() if t.completed_at else None,
            }
            for t in rows
        ]
    }


@router.get("")
def list_agents(ctx: AuthContext = Depends(require_permission("servers:read")), db: Session = Depends(get_db)):
    agents = (
        db.query(ConnectorAgent)
        .filter(ConnectorAgent.organization_id == ctx.organization.id)
        .order_by(ConnectorAgent.created_at.desc())
        .all()
    )
    items = []
    for a in agents:
        srv = db.get(Server, a.server_id)
        cert = (
            db.query(DeviceCertificate)
            .filter(DeviceCertificate.agent_id == a.id)
            .order_by(DeviceCertificate.created_at.desc())
            .first()
        )
        items.append(
            {
                "id": a.id,
                "server_id": a.server_id,
                "server_name": srv.name if srv else None,
                "version": a.version,
                "status": a.status,
                "queue_depth": a.queue_depth,
                "collector_status": a.collector_status,
                "telemetry_policy": a.telemetry_policy,
                "last_heartbeat_at": a.last_heartbeat_at.isoformat() if a.last_heartbeat_at else None,
                "last_event_delivery_at": a.last_event_delivery_at.isoformat() if a.last_event_delivery_at else None,
                "certificate_serial": cert.serial_number if cert else None,
                "certificate_expires_at": cert.not_after.isoformat() if cert else None,
                "certificate_revoked": bool(cert and cert.revoked_at),
                "revoked_at": a.revoked_at.isoformat() if a.revoked_at else None,
                "created_at": a.created_at.isoformat(),
            }
        )
    return {"items": items}


@router.post("/{agent_id}/heartbeat")
def agent_heartbeat(
    agent_id: str,
    body: HeartbeatRequest,
    agent: ConnectorAgent = Depends(verify_agent_auth),
    db: Session = Depends(get_db),
):
    if body.server_id != agent.server_id:
        raise HTTPException(status_code=403, detail="Heartbeat server_id does not match enrolled agent.")
    srv = db.get(Server, agent.server_id)
    if not srv or srv.connection_status == "Revoked":
        raise HTTPException(status_code=403, detail="Server revoked or missing.")

    now = utcnow()
    reported_dt = now
    if body.reported_at:
        try:
            dt = datetime.fromisoformat(body.reported_at.replace("Z", "+00:00"))
            reported_dt = dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    last_deliv = None
    if body.last_event_delivery_at:
        try:
            dt = datetime.fromisoformat(body.last_event_delivery_at.replace("Z", "+00:00"))
            last_deliv = dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            pass

    previous_status = srv.connection_status
    agent.version = body.connector_version.strip()
    agent.status = "Connected"
    agent.collector_status = body.collector_status
    agent.queue_depth = body.queue_depth
    agent.last_heartbeat_at = now
    if last_deliv:
        agent.last_event_delivery_at = last_deliv

    srv.connection_status = "Connected"
    srv.health_status = "Healthy"
    srv.os_version = body.os_info or srv.os_version
    srv.last_heartbeat_at = now

    db.add(
        AgentHeartbeat(
            organization_id=agent.organization_id,
            server_id=srv.id,
            agent_id=agent.id,
            connector_version=agent.version,
            os_info=body.os_info,
            connection_status="Connected",
            collector_status=body.collector_status,
            queue_depth=body.queue_depth,
            last_event_delivery_at=last_deliv,
            service_health=body.service_health,
            reported_at=reported_dt,
            received_at=now,
        )
    )
    if previous_status != "Connected":
        db.add(
            ServerHealthRecord(
                organization_id=agent.organization_id,
                server_id=srv.id,
                health_status="Healthy",
                connection_status="Connected",
                reason="Authenticated connector heartbeat received.",
                metrics={"queue_depth": body.queue_depth},
            )
        )
        db.add(
            ServerActivity(
                organization_id=agent.organization_id,
                server_id=srv.id,
                event_type="server_connected",
                severity="info",
                message=f"Server verified Connected via authenticated heartbeat from {agent.id} (v{agent.version}).",
            )
        )
    db.commit()
    hub.publish_sync(
        agent.organization_id,
        "server_status_changed",
        {"server_id": srv.id, "connection_status": "Connected", "health_status": "Healthy", "last_heartbeat_at": now.isoformat()},
    )
    return {
        "ok": True,
        "server_id": srv.id,
        "agent_id": agent.id,
        "connection_status": "Connected",
        "server_time": now.isoformat(),
        "telemetry_policy": agent.telemetry_policy,
    }


@router.get("/{agent_id}/configuration")
def get_agent_configuration(
    agent_id: str,
    agent: ConnectorAgent = Depends(verify_agent_auth),
):
    # Strictly non-executable declarative telemetry policy only
    return {
        "agent_id": agent.id,
        "server_id": agent.server_id,
        "telemetry_policy": {
            **(agent.telemetry_policy or {}),
            "remote_shell_allowed": False,
        },
        "min_version": get_settings().connector_min_version,
    }


@router.put("/{agent_id}/configuration")
def update_agent_configuration(
    agent_id: str,
    body: AgentConfigUpdate,
    ctx: AuthContext = Depends(require_permission("servers:write")),
    db: Session = Depends(get_db),
):
    agent = db.get(ConnectorAgent, agent_id)
    if not agent or agent.organization_id != ctx.organization.id:
        raise HTTPException(status_code=404, detail="Agent not found.")
    allowed_keys = {
        "collect_system_health",
        "collect_auth_logs",
        "collect_audit_events",
        "collect_app_security_logs",
        "log_paths",
    }
    clean = {k: v for k, v in body.telemetry_policy.items() if k in allowed_keys}
    clean["remote_shell_allowed"] = False
    agent.telemetry_policy = clean
    record_audit(
        db,
        "agent_config_updated",
        organization_id=ctx.organization.id,
        actor_user_id=ctx.user.id,
        actor_label=ctx.user.email,
        target_type="agent",
        target_id=agent.id,
        detail="Updated validated non-executable telemetry policy.",
    )
    db.commit()
    return {"agent_id": agent.id, "telemetry_policy": agent.telemetry_policy}


@router.post("/{agent_id}/rotate-credentials")
def rotate_agent_credentials(
    agent_id: str,
    ctx: AuthContext = Depends(require_permission("servers:revoke")),
    db: Session = Depends(get_db),
):
    agent = db.get(ConnectorAgent, agent_id)
    if not agent or agent.organization_id != ctx.organization.id:
        raise HTTPException(status_code=404, detail="Agent not found.")
    if agent.revoked_at is not None:
        raise HTTPException(status_code=400, detail="Cannot rotate credentials for a revoked agent.")

    now = utcnow()
    for old_cert in db.query(DeviceCertificate).filter(DeviceCertificate.agent_id == agent.id, DeviceCertificate.revoked_at.is_(None)).all():
        old_cert.revoked_at = now

    new_secret = f"frg_agt_{secrets.token_urlsafe(32)}"
    ref = store_secret(db, ctx.organization.id, f"connector:{agent.server_id}", "connector_secret", new_secret)
    agent.api_secret_hash = sha256_hex(new_secret)
    agent.api_secret_ref_id = ref.id

    cert_bundle = issue_device_certificate(
        common_name=f"{agent.id}.{ctx.organization.slug}.froge.local",
        organization_name=ctx.organization.name,
        validity_days=get_settings().connector_cert_validity_days,
    )
    cert = DeviceCertificate(
        organization_id=ctx.organization.id,
        agent_id=agent.id,
        serial_number=cert_bundle["serial_number"],
        fingerprint_sha256=cert_bundle["fingerprint_sha256"],
        subject_cn=cert_bundle["subject_cn"],
        not_before=cert_bundle["not_before"],
        not_after=cert_bundle["not_after"],
    )
    db.add(cert)
    record_audit(
        db,
        "agent_credentials_rotated",
        organization_id=ctx.organization.id,
        actor_user_id=ctx.user.id,
        actor_label=ctx.user.email,
        target_type="agent",
        target_id=agent.id,
        detail=f"Rotated API secret and issued certificate {cert.serial_number}.",
    )
    db.commit()
    return {
        "agent_id": agent.id,
        "api_secret": new_secret,
        "certificate_pem": cert_bundle["certificate_pem"],
        "private_key_pem": cert_bundle["private_key_pem"],
        "certificate_serial": cert.serial_number,
        "certificate_expires_at": cert.not_after.isoformat(),
    }


@router.post("/{agent_id}/revoke")
def revoke_agent(
    agent_id: str,
    ctx: AuthContext = Depends(require_permission("servers:revoke")),
    db: Session = Depends(get_db),
):
    agent = db.get(ConnectorAgent, agent_id)
    if not agent or agent.organization_id != ctx.organization.id:
        raise HTTPException(status_code=404, detail="Agent not found.")
    now = utcnow()
    agent.revoked_at = now
    agent.status = "Revoked"
    for cert in db.query(DeviceCertificate).filter(DeviceCertificate.agent_id == agent.id, DeviceCertificate.revoked_at.is_(None)).all():
        cert.revoked_at = now
    srv = db.get(Server, agent.server_id)
    if srv:
        srv.connection_status = "Revoked"
        srv.health_status = "Unknown"
    record_audit(
        db,
        "agent_revoked",
        organization_id=ctx.organization.id,
        actor_user_id=ctx.user.id,
        actor_label=ctx.user.email,
        target_type="agent",
        target_id=agent.id,
        detail="Revoked connector agent and certificate.",
    )
    db.commit()
    return {"ok": True, "agent_id": agent.id, "status": "Revoked"}
