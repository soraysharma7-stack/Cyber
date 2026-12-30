"""Server Management Center API: fleet CRUD, groups, health, activity, and revocation."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.audit import record_audit
from app.database import get_db
from app.models import (
    AgentHeartbeat,
    ConnectorAgent,
    DeviceCertificate,
    EnrollmentToken,
    NormalizedEvent,
    Server,
    ServerActivity,
    ServerGroup,
    ServerHealthRecord,
    utcnow,
)
from app.notifications import hub
from app.security import AuthContext, require_permission

router = APIRouter(prefix="/api/v1/servers", tags=["Servers"])


class ServerGroupCreate(BaseModel):
    name: str = Field(min_length=2, max_length=100)
    description: str = Field(default="", max_length=300)
    environment: str = Field(default="production", max_length=40)


class ServerCreate(BaseModel):
    name: str = Field(min_length=2, max_length=160)
    hostname: str = Field(default="", max_length=255)
    environment: str = Field(default="production", max_length=40)
    operating_system: str = Field(default="linux", max_length=80)
    deployment_type: str = Field(default="linux_server", max_length=60)
    group_id: str | None = None
    tags: list[str] = Field(default_factory=list)


class ServerUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=160)
    group_id: str | None = None
    environment: str | None = None
    tags: list[str] | None = None


def _serialize_server(db: Session, srv: Server) -> dict:
    agent = (
        db.query(ConnectorAgent)
        .filter(ConnectorAgent.server_id == srv.id)
        .order_by(ConnectorAgent.created_at.desc())
        .first()
    )
    group = db.get(ServerGroup, srv.group_id) if srv.group_id else None
    return {
        "id": srv.id,
        "organization_id": srv.organization_id,
        "group_id": srv.group_id,
        "group_name": group.name if group else None,
        "name": srv.name,
        "hostname": srv.hostname,
        "environment": srv.environment,
        "operating_system": srv.operating_system,
        "os_version": srv.os_version,
        "server_version": srv.server_version,
        "deployment_type": srv.deployment_type,
        "connection_status": srv.connection_status,
        "health_status": srv.health_status,
        "ingestion_status": srv.ingestion_status,
        "events_received": srv.events_received,
        "connector_version": agent.version if agent else None,
        "agent_id": agent.id if agent else None,
        "agent_status": agent.status if agent else None,
        "last_heartbeat_at": srv.last_heartbeat_at.isoformat() if srv.last_heartbeat_at else None,
        "last_sync_at": srv.last_sync_at.isoformat() if srv.last_sync_at else None,
        "ip_address": srv.ip_address,
        "tags": srv.tags or [],
        "created_at": srv.created_at.isoformat() if srv.created_at else None,
    }


@router.get("/summary")
def fleet_summary(ctx: AuthContext = Depends(require_permission("servers:read")), db: Session = Depends(get_db)):
    servers = db.query(Server).filter(Server.organization_id == ctx.organization.id).all()
    agents_active = (
        db.query(ConnectorAgent)
        .filter(
            ConnectorAgent.organization_id == ctx.organization.id,
            ConnectorAgent.revoked_at.is_(None),
            ConnectorAgent.status == "Connected",
        )
        .count()
    )
    return {
        "total_servers": len(servers),
        "connected": sum(1 for s in servers if s.connection_status == "Connected"),
        "disconnected": sum(1 for s in servers if s.connection_status == "Disconnected"),
        "awaiting_enrollment": sum(1 for s in servers if s.connection_status == "Awaiting Enrollment"),
        "degraded": sum(1 for s in servers if s.connection_status == "Degraded"),
        "revoked": sum(1 for s in servers if s.connection_status == "Revoked"),
        "warnings": sum(1 for s in servers if s.health_status == "Warning"),
        "critical": sum(1 for s in servers if s.health_status == "Critical"),
        "healthy": sum(1 for s in servers if s.health_status == "Healthy"),
        "active_connectors": agents_active,
        "total_events_received": sum(s.events_received or 0 for s in servers),
        "server_limit": ctx.organization.server_limit,
    }


@router.get("/groups")
def list_groups(ctx: AuthContext = Depends(require_permission("servers:read")), db: Session = Depends(get_db)):
    groups = db.query(ServerGroup).filter(ServerGroup.organization_id == ctx.organization.id).order_by(ServerGroup.name).all()
    items = []
    for g in groups:
        count = db.query(Server).filter(Server.organization_id == ctx.organization.id, Server.group_id == g.id).count()
        items.append(
            {"id": g.id, "name": g.name, "description": g.description, "environment": g.environment, "server_count": count}
        )
    return {"items": items}


@router.post("/groups", status_code=201)
def create_group(
    body: ServerGroupCreate,
    ctx: AuthContext = Depends(require_permission("servers:write")),
    db: Session = Depends(get_db),
):
    exists = (
        db.query(ServerGroup)
        .filter(ServerGroup.organization_id == ctx.organization.id, ServerGroup.name == body.name.strip())
        .first()
    )
    if exists:
        raise HTTPException(status_code=409, detail="Server group with that name already exists.")
    grp = ServerGroup(
        organization_id=ctx.organization.id,
        name=body.name.strip(),
        description=body.description.strip(),
        environment=body.environment.strip(),
    )
    db.add(grp)
    db.commit()
    return {"id": grp.id, "name": grp.name, "description": grp.description, "environment": grp.environment, "server_count": 0}


@router.get("")
def list_servers(
    search: str = Query(default=""),
    status_filter: str = Query(default="", alias="status"),
    group_id: str = Query(default=""),
    environment: str = Query(default=""),
    sort: str = Query(default="created_desc"),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    ctx: AuthContext = Depends(require_permission("servers:read")),
    db: Session = Depends(get_db),
):
    q = db.query(Server).filter(Server.organization_id == ctx.organization.id)
    if search.strip():
        like = f"%{search.strip()}%"
        q = q.filter((Server.name.ilike(like)) | (Server.hostname.ilike(like)) | (Server.id.ilike(like)))
    if status_filter:
        q = q.filter(Server.connection_status == status_filter)
    if group_id:
        q = q.filter(Server.group_id == group_id)
    if environment:
        q = q.filter(Server.environment == environment)
    if sort == "name_asc":
        q = q.order_by(Server.name.asc())
    elif sort == "heartbeat_desc":
        q = q.order_by(Server.last_heartbeat_at.desc())
    elif sort == "events_desc":
        q = q.order_by(Server.events_received.desc())
    else:
        q = q.order_by(Server.created_at.desc())

    total = q.count()
    rows = q.offset(offset).limit(limit).all()
    return {"total": total, "items": [_serialize_server(db, r) for r in rows]}


@router.post("", status_code=201)
def create_server(
    body: ServerCreate,
    ctx: AuthContext = Depends(require_permission("servers:enroll")),
    db: Session = Depends(get_db),
):
    current_count = db.query(Server).filter(Server.organization_id == ctx.organization.id).count()
    if current_count >= ctx.organization.server_limit:
        raise HTTPException(status_code=403, detail=f"Organization server limit ({ctx.organization.server_limit}) reached.")
    if body.group_id:
        grp = db.get(ServerGroup, body.group_id)
        if not grp or grp.organization_id != ctx.organization.id:
            raise HTTPException(status_code=400, detail="Invalid server group.")
    # Never mark Connected on DB insert! Starts strictly as Awaiting Enrollment.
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
        ingestion_status="idle",
        tags=body.tags,
    )
    db.add(srv)
    db.flush()
    db.add(
        ServerActivity(
            organization_id=ctx.organization.id,
            server_id=srv.id,
            event_type="server_registered",
            severity="info",
            message=f"Pending server '{srv.name}' created by {ctx.user.email}. Awaiting authenticated connector enrollment.",
        )
    )
    record_audit(
        db,
        "server_created",
        organization_id=ctx.organization.id,
        actor_user_id=ctx.user.id,
        actor_label=ctx.user.email,
        target_type="server",
        target_id=srv.id,
        detail=f"Registered pending server '{srv.name}' ({srv.deployment_type}).",
    )
    db.commit()
    return _serialize_server(db, srv)


@router.get("/{server_id}")
def get_server(server_id: str, ctx: AuthContext = Depends(require_permission("servers:read")), db: Session = Depends(get_db)):
    srv = db.get(Server, server_id)
    if not srv or srv.organization_id != ctx.organization.id:
        raise HTTPException(status_code=404, detail="Server not found.")
    data = _serialize_server(db, srv)
    events = (
        db.query(NormalizedEvent)
        .filter(NormalizedEvent.organization_id == ctx.organization.id, NormalizedEvent.server_id == srv.id)
        .order_by(NormalizedEvent.event_timestamp.desc())
        .limit(20)
        .all()
    )
    data["recent_events"] = [
        {
            "id": e.id,
            "event_type": e.event_type,
            "severity": e.severity,
            "message": e.message,
            "event_timestamp": e.event_timestamp.isoformat(),
        }
        for e in events
    ]
    return data


@router.patch("/{server_id}")
def update_server(
    server_id: str,
    body: ServerUpdate,
    ctx: AuthContext = Depends(require_permission("servers:write")),
    db: Session = Depends(get_db),
):
    srv = db.get(Server, server_id)
    if not srv or srv.organization_id != ctx.organization.id:
        raise HTTPException(status_code=404, detail="Server not found.")
    for k, v in body.model_dump(exclude_unset=True).items():
        setattr(srv, k, v)
    db.commit()
    return _serialize_server(db, srv)


@router.get("/{server_id}/health")
def server_health(server_id: str, ctx: AuthContext = Depends(require_permission("servers:read")), db: Session = Depends(get_db)):
    srv = db.get(Server, server_id)
    if not srv or srv.organization_id != ctx.organization.id:
        raise HTTPException(status_code=404, detail="Server not found.")
    history = (
        db.query(ServerHealthRecord)
        .filter(ServerHealthRecord.server_id == srv.id)
        .order_by(ServerHealthRecord.recorded_at.desc())
        .limit(30)
        .all()
    )
    heartbeats = (
        db.query(AgentHeartbeat)
        .filter(AgentHeartbeat.server_id == srv.id)
        .order_by(AgentHeartbeat.received_at.desc())
        .limit(20)
        .all()
    )
    return {
        "server_id": srv.id,
        "connection_status": srv.connection_status,
        "health_status": srv.health_status,
        "last_heartbeat_at": srv.last_heartbeat_at.isoformat() if srv.last_heartbeat_at else None,
        "history": [
            {
                "health_status": h.health_status,
                "connection_status": h.connection_status,
                "reason": h.reason,
                "metrics": h.metrics,
                "recorded_at": h.recorded_at.isoformat(),
            }
            for h in history
        ],
        "heartbeats": [
            {
                "agent_id": hb.agent_id,
                "connector_version": hb.connector_version,
                "os_info": hb.os_info,
                "queue_depth": hb.queue_depth,
                "collector_status": hb.collector_status,
                "service_health": hb.service_health,
                "received_at": hb.received_at.isoformat(),
            }
            for hb in heartbeats
        ],
    }


@router.get("/{server_id}/activity")
def server_activity(server_id: str, ctx: AuthContext = Depends(require_permission("servers:read")), db: Session = Depends(get_db)):
    srv = db.get(Server, server_id)
    if not srv or srv.organization_id != ctx.organization.id:
        raise HTTPException(status_code=404, detail="Server not found.")
    rows = (
        db.query(ServerActivity)
        .filter(ServerActivity.server_id == srv.id)
        .order_by(ServerActivity.created_at.desc())
        .limit(50)
        .all()
    )
    return {
        "items": [
            {
                "id": r.id,
                "event_type": r.event_type,
                "severity": r.severity,
                "message": r.message,
                "details": r.details,
                "created_at": r.created_at.isoformat(),
            }
            for r in rows
        ]
    }


@router.post("/{server_id}/revoke")
def revoke_server(server_id: str, ctx: AuthContext = Depends(require_permission("servers:revoke")), db: Session = Depends(get_db)):
    srv = db.get(Server, server_id)
    if not srv or srv.organization_id != ctx.organization.id:
        raise HTTPException(status_code=404, detail="Server not found.")
    now = utcnow()
    srv.connection_status = "Revoked"
    srv.health_status = "Unknown"
    for tok in db.query(EnrollmentToken).filter(EnrollmentToken.server_id == srv.id, EnrollmentToken.revoked_at.is_(None)).all():
        tok.revoked_at = now
    for agt in db.query(ConnectorAgent).filter(ConnectorAgent.server_id == srv.id, ConnectorAgent.revoked_at.is_(None)).all():
        agt.revoked_at = now
        agt.status = "Revoked"
        for cert in db.query(DeviceCertificate).filter(DeviceCertificate.agent_id == agt.id, DeviceCertificate.revoked_at.is_(None)).all():
            cert.revoked_at = now
    db.add(
        ServerActivity(
            organization_id=ctx.organization.id,
            server_id=srv.id,
            event_type="server_revoked",
            severity="warning",
            message=f"Server and all connector credentials revoked by {ctx.user.email}.",
        )
    )
    record_audit(
        db,
        "server_revoked",
        organization_id=ctx.organization.id,
        actor_user_id=ctx.user.id,
        actor_label=ctx.user.email,
        target_type="server",
        target_id=srv.id,
        detail=f"Revoked server '{srv.name}' and associated connector certificates.",
    )
    db.commit()
    hub.publish_sync(ctx.organization.id, "server_status_changed", {"server_id": srv.id, "connection_status": "Revoked", "health_status": "Unknown"})
    return {"ok": True, "server_id": srv.id, "connection_status": "Revoked"}
