"""Event ingestion (both user-authenticated and connector-authenticated), browsing, and queue/DLQ status."""

from __future__ import annotations

import hmac
from typing import Any

from fastapi import APIRouter, Depends, Header, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import ConnectorAgent, EventQueueItem, NormalizedEvent, Organization, Server
from app.pipeline import drain_pending_queue, ingest_event
from app.security import AuthContext, get_auth_context, require_permission, sha256_hex

router = APIRouter(prefix="/api/v1/events", tags=["Events"])


class EventIngestItem(BaseModel):
    event_id: str | None = None
    timestamp: str | None = None
    source: str = Field(default="connector", max_length=120)
    event_type: str = Field(default="telemetry", max_length=100)
    severity: str = Field(default="low", max_length=20)
    category: str = Field(default="telemetry", max_length=60)
    actor: str = Field(default="", max_length=180)
    source_ip: str = Field(default="", max_length=64)
    target: str = Field(default="", max_length=255)
    message: str = Field(default="", max_length=8000)
    attributes: dict[str, Any] = Field(default_factory=dict)


class EventIngestRequest(BaseModel):
    server_id: str | None = None
    events: list[EventIngestItem] = Field(min_length=1, max_length=200)
    process_immediately: bool = True


@router.post("/ingest", status_code=202)
def ingest_events_endpoint(
    body: EventIngestRequest,
    x_froge_agent_id: str | None = Header(default=None),
    x_froge_agent_secret: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
    db: Session = Depends(get_db),
):
    org: Organization | None = None
    agent_id: str | None = None
    server_id: str | None = body.server_id

    if x_froge_agent_id and x_froge_agent_secret:
        agent = db.get(ConnectorAgent, x_froge_agent_id)
        if not agent or agent.revoked_at is not None:
            raise HTTPException(status_code=403, detail="Connector invalid or revoked.")
        if not hmac.compare_digest(sha256_hex(x_froge_agent_secret), agent.api_secret_hash):
            raise HTTPException(status_code=401, detail="Invalid connector credentials.")
        org = db.get(Organization, agent.organization_id)
        agent_id = agent.id
        server_id = agent.server_id
    elif authorization:
        from starlette.requests import Request
        from app.security import decode_access_token
        token = authorization[7:].strip() if authorization.lower().startswith("bearer ") else ""
        try:
            payload = decode_access_token(token)
        except ValueError as exc:
            raise HTTPException(status_code=401, detail=str(exc)) from exc
        org = db.get(Organization, payload.get("org"))
        if server_id and org:
            srv = db.get(Server, server_id)
            if not srv or srv.organization_id != org.id:
                raise HTTPException(status_code=403, detail="Server does not belong to organization.")
    else:
        raise HTTPException(status_code=401, detail="Connector or bearer authentication required.")

    if not org:
        raise HTTPException(status_code=404, detail="Organization not found.")

    results = []
    accepted = 0
    duplicates = 0
    alerts_created = 0
    for item in body.events:
        res = ingest_event(
            db,
            organization=org,
            payload=item.model_dump(),
            server_id=server_id,
            agent_id=agent_id,
            process_immediately=body.process_immediately,
        )
        results.append(res)
        if res.get("accepted"):
            accepted += 1
        if res.get("duplicate"):
            duplicates += 1
        alerts_created += res.get("alerts_created", 0)

    return {
        "accepted": accepted,
        "duplicates": duplicates,
        "alerts_created": alerts_created,
        "results": results,
    }


@router.get("/queue/status")
def queue_status(ctx: AuthContext = Depends(require_permission("events:read")), db: Session = Depends(get_db)):
    org_id = ctx.organization.id
    return {
        "pending": db.query(EventQueueItem).filter(EventQueueItem.organization_id == org_id, EventQueueItem.status == "pending").count(),
        "processing": db.query(EventQueueItem).filter(EventQueueItem.organization_id == org_id, EventQueueItem.status == "processing").count(),
        "done": db.query(EventQueueItem).filter(EventQueueItem.organization_id == org_id, EventQueueItem.status == "done").count(),
        "dead_letter": db.query(EventQueueItem).filter(EventQueueItem.organization_id == org_id, EventQueueItem.status == "dead_letter").count(),
    }


@router.post("/queue/drain")
def trigger_queue_drain(ctx: AuthContext = Depends(require_permission("detections:write")), db: Session = Depends(get_db)):
    return drain_pending_queue(db)


@router.get("")
def list_events(
    server_id: str = Query(default=""),
    event_type: str = Query(default=""),
    severity: str = Query(default=""),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    ctx: AuthContext = Depends(require_permission("events:read")),
    db: Session = Depends(get_db),
):
    q = db.query(NormalizedEvent).filter(NormalizedEvent.organization_id == ctx.organization.id)
    if server_id:
        q = q.filter(NormalizedEvent.server_id == server_id)
    if event_type:
        q = q.filter(NormalizedEvent.event_type == event_type)
    if severity:
        q = q.filter(NormalizedEvent.severity == severity)
    total = q.count()
    rows = q.order_by(NormalizedEvent.event_timestamp.desc()).offset(offset).limit(limit).all()
    return {
        "total": total,
        "items": [
            {
                "id": e.id,
                "server_id": e.server_id,
                "source": e.source,
                "event_type": e.event_type,
                "severity": e.severity,
                "category": e.category,
                "actor": e.actor,
                "source_ip": e.source_ip,
                "target": e.target,
                "message": e.message,
                "attributes": e.attributes,
                "redaction_categories": e.redaction_categories,
                "event_timestamp": e.event_timestamp.isoformat(),
                "ingested_at": e.ingested_at.isoformat(),
            }
            for e in rows
        ],
    }


@router.get("/{event_id}")
def get_event(event_id: str, ctx: AuthContext = Depends(require_permission("events:read")), db: Session = Depends(get_db)):
    e = db.get(NormalizedEvent, event_id)
    if not e or e.organization_id != ctx.organization.id:
        raise HTTPException(status_code=404, detail="Event not found.")
    return {
        "id": e.id,
        "raw_event_id": e.raw_event_id,
        "server_id": e.server_id,
        "agent_id": e.agent_id,
        "source": e.source,
        "event_type": e.event_type,
        "severity": e.severity,
        "category": e.category,
        "actor": e.actor,
        "source_ip": e.source_ip,
        "target": e.target,
        "message": e.message,
        "attributes": e.attributes,
        "redaction_categories": e.redaction_categories,
        "event_timestamp": e.event_timestamp.isoformat(),
        "ingested_at": e.ingested_at.isoformat(),
    }
