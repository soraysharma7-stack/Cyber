"""Secure single-use, expiring, org-bound server enrollment flow."""

from __future__ import annotations

import secrets
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.audit import record_audit
from app.config import get_settings
from app.database import get_db
from app.models import (
    ConnectorAgent,
    DeviceCertificate,
    EnrollmentToken,
    Organization,
    Server,
    ServerActivity,
    ServerGroup,
    utcnow,
)
from app.notifications import hub
from app.security import AuthContext, issue_device_certificate, require_permission, sha256_hex, store_secret, verify_token_expiry

router = APIRouter(prefix="/api/v1/enrollment", tags=["Enrollment"])


class EnrollmentCreateRequest(BaseModel):
    server_id: str | None = None
    name: str | None = Field(default=None, min_length=2, max_length=160)
    hostname: str = ""
    environment: str = "production"
    operating_system: str = "linux"
    deployment_type: str = "linux_server"
    group_id: str | None = None
    expiry_minutes: int | None = Field(default=None, ge=1, le=120)


class EnrollmentCompleteRequest(BaseModel):
    enrollment_token: str = Field(min_length=16, max_length=200)
    organization_id: str = Field(min_length=3, max_length=60)
    hostname: str = Field(default="", max_length=255)
    os_version: str = Field(default="", max_length=120)
    connector_version: str = Field(default="1.0.0", max_length=40)


@router.post("/create", status_code=201)
def create_enrollment(
    body: EnrollmentCreateRequest,
    ctx: AuthContext = Depends(require_permission("servers:enroll")),
    db: Session = Depends(get_db),
):
    settings = get_settings()
    if body.server_id:
        srv = db.get(Server, body.server_id)
        if not srv or srv.organization_id != ctx.organization.id:
            raise HTTPException(status_code=404, detail="Server not found in organization.")
        if srv.connection_status == "Revoked":
            raise HTTPException(status_code=400, detail="Cannot enroll a revoked server.")
    else:
        if not body.name:
            raise HTTPException(status_code=400, detail="Either server_id or name is required.")
        current_count = db.query(Server).filter(Server.organization_id == ctx.organization.id).count()
        if current_count >= ctx.organization.server_limit:
            raise HTTPException(status_code=403, detail="Organization server limit reached.")
        if body.group_id:
            grp = db.get(ServerGroup, body.group_id)
            if not grp or grp.organization_id != ctx.organization.id:
                raise HTTPException(status_code=400, detail="Invalid server group.")
        srv = Server(
            organization_id=ctx.organization.id,
            group_id=body.group_id,
            name=body.name.strip(),
            hostname=body.hostname.strip(),
            environment=body.environment.strip(),
            operating_system=body.operating_system.strip(),
            deployment_type=body.deployment_type.strip(),
            connection_status="Awaiting Enrollment",
            health_status="Unknown",
        )
        db.add(srv)
        db.flush()

    raw_token = f"frg_enr_{secrets.token_urlsafe(28)}"
    expiry_mins = body.expiry_minutes or settings.connector_enrollment_expiry_minutes
    expires_at = utcnow() + timedelta(minutes=expiry_mins)

    enr = EnrollmentToken(
        organization_id=ctx.organization.id,
        server_id=srv.id,
        token_hash=sha256_hex(raw_token),
        token_prefix=raw_token[:14],
        deployment_type=srv.deployment_type,
        created_by_user_id=ctx.user.id,
        expires_at=expires_at,
    )
    db.add(enr)
    db.add(
        ServerActivity(
            organization_id=ctx.organization.id,
            server_id=srv.id,
            event_type="enrollment_token_created",
            severity="info",
            message=f"Single-use enrollment token ({enr.token_prefix}…) issued by {ctx.user.email}, expires {expires_at.isoformat()}.",
        )
    )
    record_audit(
        db,
        "enrollment_created",
        organization_id=ctx.organization.id,
        actor_user_id=ctx.user.id,
        actor_label=ctx.user.email,
        target_type="server",
        target_id=srv.id,
        detail=f"Issued single-use enrollment token (prefix {enr.token_prefix}).",
    )
    db.commit()

    return {
        "enrollment_id": enr.id,
        "server_id": srv.id,
        "server_name": srv.name,
        "organization_id": ctx.organization.id,
        "backend_url": settings.backend_url,
        "enrollment_token": raw_token,  # Returned ONCE; only SHA-256 hash stored
        "token_prefix": enr.token_prefix,
        "expires_at": expires_at.isoformat(),
        "heartbeat_interval_seconds": ctx.organization.heartbeat_interval_seconds,
        "deployment_type": srv.deployment_type,
    }


@router.post("/complete", status_code=201)
def complete_enrollment(
    body: EnrollmentCompleteRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    token_hash = sha256_hex(body.enrollment_token.strip())
    enr = db.query(EnrollmentToken).filter(EnrollmentToken.token_hash == token_hash).first()
    if not enr:
        raise HTTPException(status_code=401, detail="Invalid enrollment token.")
    if enr.revoked_at is not None:
        raise HTTPException(status_code=403, detail="Enrollment token has been revoked.")
    if enr.used_at is not None:
        raise HTTPException(status_code=409, detail="Enrollment token has already been used (single-use enforced).")
    if not verify_token_expiry(enr.expires_at):
        raise HTTPException(status_code=401, detail="Enrollment token has expired.")
    if enr.organization_id != body.organization_id:
        record_audit(
            db,
            "enrollment_cross_org_rejected",
            organization_id=enr.organization_id,
            actor_label="connector_enrollment",
            target_type="server",
            target_id=enr.server_id,
            result="denied",
            detail="Rejected cross-organization enrollment attempt.",
        )
        db.commit()
        raise HTTPException(status_code=403, detail="Cross-organization enrollment rejected.")

    srv = db.get(Server, enr.server_id)
    org = db.get(Organization, enr.organization_id)
    if not srv or not org or srv.connection_status == "Revoked":
        raise HTTPException(status_code=403, detail="Target server is revoked or unavailable.")

    # Mark token single-use consumed
    now = utcnow()
    enr.used_at = now

    # Issue rotatable device secret + X.509 device certificate
    raw_secret = f"frg_agt_{secrets.token_urlsafe(32)}"
    secret_ref = store_secret(db, org.id, f"connector:{srv.id}", "connector_secret", raw_secret)
    default_policy = {
        "collect_system_health": True,
        "collect_auth_logs": True,
        "collect_audit_events": True,
        "collect_app_security_logs": False,
        "remote_shell_allowed": False,
    }
    agent = ConnectorAgent(
        organization_id=org.id,
        server_id=srv.id,
        version=body.connector_version.strip(),
        status="Connecting",
        api_secret_hash=sha256_hex(raw_secret),
        api_secret_ref_id=secret_ref.id,
        telemetry_policy=default_policy,
    )
    db.add(agent)
    db.flush()

    settings = get_settings()
    cert_bundle = issue_device_certificate(
        common_name=f"{agent.id}.{org.slug}.froge.local",
        organization_name=org.name,
        validity_days=settings.connector_cert_validity_days,
    )
    cert = DeviceCertificate(
        organization_id=org.id,
        agent_id=agent.id,
        serial_number=cert_bundle["serial_number"],
        fingerprint_sha256=cert_bundle["fingerprint_sha256"],
        subject_cn=cert_bundle["subject_cn"],
        not_before=cert_bundle["not_before"],
        not_after=cert_bundle["not_after"],
    )
    db.add(cert)

    # Server stays "Connecting" until first valid heartbeat arrives!
    srv.hostname = body.hostname.strip() or srv.hostname
    srv.os_version = body.os_version.strip() or srv.os_version
    srv.ip_address = request.client.host if request.client else srv.ip_address
    srv.connection_status = "Connecting"
    srv.health_status = "Unknown"

    db.add(
        ServerActivity(
            organization_id=org.id,
            server_id=srv.id,
            event_type="enrollment_completed",
            severity="info",
            message=f"Connector agent {agent.id} enrolled (v{agent.version}). Awaiting first authenticated heartbeat.",
        )
    )
    record_audit(
        db,
        "enrollment_completed",
        organization_id=org.id,
        actor_label=f"agent:{agent.id}",
        target_type="server",
        target_id=srv.id,
        detail=f"Issued device cert {cert.serial_number} for connector v{agent.version}.",
    )
    db.commit()
    hub.publish_sync(org.id, "server_status_changed", {"server_id": srv.id, "connection_status": "Connecting", "agent_id": agent.id})

    return {
        "agent_id": agent.id,
        "server_id": srv.id,
        "organization_id": org.id,
        "api_secret": raw_secret,
        "certificate_pem": cert_bundle["certificate_pem"],
        "private_key_pem": cert_bundle["private_key_pem"],
        "certificate_serial": cert.serial_number,
        "certificate_expires_at": cert.not_after.isoformat(),
        "heartbeat_interval_seconds": org.heartbeat_interval_seconds,
        "telemetry_policy": default_policy,
        "status": "Connecting",
    }


@router.get("/status")
def enrollment_status(
    server_id: str | None = Query(default=None),
    enrollment_id: str | None = Query(default=None),
    ctx: AuthContext = Depends(require_permission("servers:read")),
    db: Session = Depends(get_db),
):
    q = db.query(EnrollmentToken).filter(EnrollmentToken.organization_id == ctx.organization.id)
    if server_id:
        q = q.filter(EnrollmentToken.server_id == server_id)
    if enrollment_id:
        q = q.filter(EnrollmentToken.id == enrollment_id)
    rows = q.order_by(EnrollmentToken.created_at.desc()).limit(25).all()
    items = []
    for r in rows:
        srv = db.get(Server, r.server_id)
        if r.revoked_at:
            state = "revoked"
        elif r.used_at:
            state = "completed"
        elif not verify_token_expiry(r.expires_at):
            state = "expired"
        else:
            state = "pending"
        items.append(
            {
                "enrollment_id": r.id,
                "server_id": r.server_id,
                "server_name": srv.name if srv else None,
                "server_connection_status": srv.connection_status if srv else None,
                "token_prefix": r.token_prefix,
                "state": state,
                "expires_at": r.expires_at.isoformat(),
                "used_at": r.used_at.isoformat() if r.used_at else None,
            }
        )
    return {"items": items}
