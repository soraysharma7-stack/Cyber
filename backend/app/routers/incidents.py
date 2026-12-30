"""Incident Center & Evidence Repository API."""

from __future__ import annotations

import hashlib
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.audit import record_audit
from app.config import get_settings
from app.database import get_db
from app.models import Alert, ApprovalRequest, Evidence, Incident, utcnow
from app.notifications import hub
from app.security import AuthContext, require_permission

router = APIRouter(prefix="/api/v1/incidents", tags=["Incidents"])


class IncidentCreate(BaseModel):
    title: str = Field(min_length=3, max_length=240)
    summary: str = ""
    severity: str = "medium"
    alert_ids: list[str] = Field(default_factory=list)


class IncidentUpdate(BaseModel):
    title: str | None = None
    summary: str | None = None
    severity: str | None = None
    status: str | None = None
    assigned_to_user_id: str | None = None
    resolution_summary: str | None = None
    timeline_note: str | None = None


class EvidenceCreate(BaseModel):
    name: str = Field(min_length=1, max_length=240)
    evidence_type: str = "note"
    content: str = Field(default="", max_length=100_000)
    alert_id: str | None = None


def _serialize_incident(inc: Incident) -> dict:
    return {
        "id": inc.id,
        "title": inc.title,
        "summary": inc.summary,
        "severity": inc.severity,
        "status": inc.status,
        "assigned_to_user_id": inc.assigned_to_user_id,
        "resolution_summary": inc.resolution_summary,
        "ai_summary": inc.ai_summary,
        "timeline": inc.timeline or [],
        "created_at": inc.created_at.isoformat(),
        "updated_at": inc.updated_at.isoformat() if inc.updated_at else None,
        "resolved_at": inc.resolved_at.isoformat() if inc.resolved_at else None,
    }


@router.get("")
def list_incidents(
    status_filter: str = Query(default="", alias="status"),
    severity: str = Query(default=""),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    ctx: AuthContext = Depends(require_permission("incidents:read")),
    db: Session = Depends(get_db),
):
    q = db.query(Incident).filter(Incident.organization_id == ctx.organization.id)
    if status_filter:
        q = q.filter(Incident.status == status_filter)
    if severity:
        q = q.filter(Incident.severity == severity)
    total = q.count()
    rows = q.order_by(Incident.created_at.desc()).offset(offset).limit(limit).all()
    return {"total": total, "items": [_serialize_incident(r) for r in rows]}


@router.post("", status_code=201)
def create_incident(
    body: IncidentCreate,
    ctx: AuthContext = Depends(require_permission("incidents:write")),
    db: Session = Depends(get_db),
):
    inc = Incident(
        organization_id=ctx.organization.id,
        title=body.title.strip(),
        summary=body.summary.strip(),
        severity=body.severity.lower(),
        status="open",
        assigned_to_user_id=ctx.user.id,
        timeline=[
            {
                "timestamp": utcnow().isoformat(),
                "type": "created",
                "actor": ctx.user.email,
                "message": "Incident opened.",
            }
        ],
    )
    db.add(inc)
    db.flush()
    for aid in body.alert_ids:
        a = db.get(Alert, aid)
        if a and a.organization_id == ctx.organization.id:
            a.incident_id = inc.id
    record_audit(
        db,
        "incident_created",
        organization_id=ctx.organization.id,
        actor_user_id=ctx.user.id,
        actor_label=ctx.user.email,
        target_type="incident",
        target_id=inc.id,
        detail=f"Opened incident '{inc.title}'.",
    )
    db.commit()
    hub.publish_sync(ctx.organization.id, "incident_updated", {"id": inc.id, "title": inc.title, "status": inc.status})
    return _serialize_incident(inc)


@router.get("/{incident_id}")
def get_incident(incident_id: str, ctx: AuthContext = Depends(require_permission("incidents:read")), db: Session = Depends(get_db)):
    inc = db.get(Incident, incident_id)
    if not inc or inc.organization_id != ctx.organization.id:
        raise HTTPException(status_code=404, detail="Incident not found.")
    data = _serialize_incident(inc)
    alerts = db.query(Alert).filter(Alert.incident_id == inc.id).all()
    evidence = db.query(Evidence).filter(Evidence.incident_id == inc.id).order_by(Evidence.created_at.desc()).all()
    approvals = db.query(ApprovalRequest).filter(ApprovalRequest.incident_id == inc.id).order_by(ApprovalRequest.created_at.desc()).all()
    data["alerts"] = [{"id": a.id, "title": a.title, "severity": a.severity, "status": a.status} for a in alerts]
    data["evidence"] = [
        {"id": e.id, "name": e.name, "evidence_type": e.evidence_type, "sha256": e.sha256, "size_bytes": e.size_bytes, "created_at": e.created_at.isoformat()}
        for e in evidence
    ]
    data["approvals"] = [
        {"id": ap.id, "action_type": ap.action_type, "target": ap.target, "status": ap.status, "created_at": ap.created_at.isoformat()}
        for ap in approvals
    ]
    return data


@router.patch("/{incident_id}")
def update_incident(
    incident_id: str,
    body: IncidentUpdate,
    ctx: AuthContext = Depends(require_permission("incidents:write")),
    db: Session = Depends(get_db),
):
    inc = db.get(Incident, incident_id)
    if not inc or inc.organization_id != ctx.organization.id:
        raise HTTPException(status_code=404, detail="Incident not found.")
    timeline = list(inc.timeline or [])
    if body.title is not None:
        inc.title = body.title.strip()
    if body.summary is not None:
        inc.summary = body.summary.strip()
    if body.severity is not None:
        inc.severity = body.severity.lower()
    if body.assigned_to_user_id is not None:
        inc.assigned_to_user_id = body.assigned_to_user_id or None
    if body.resolution_summary is not None:
        inc.resolution_summary = body.resolution_summary.strip()
    if body.status is not None:
        if body.status not in {"open", "investigating", "contained", "resolved", "closed"}:
            raise HTTPException(status_code=400, detail="Invalid incident status.")
        old = inc.status
        inc.status = body.status
        if body.status in {"resolved", "closed"}:
            inc.resolved_at = utcnow()
        timeline.append(
            {"timestamp": utcnow().isoformat(), "type": "status_change", "actor": ctx.user.email, "message": f"{old} → {body.status}"}
        )
    if body.timeline_note:
        timeline.append(
            {"timestamp": utcnow().isoformat(), "type": "note", "actor": ctx.user.email, "message": body.timeline_note.strip()}
        )
    inc.timeline = timeline
    record_audit(
        db,
        "incident_updated",
        organization_id=ctx.organization.id,
        actor_user_id=ctx.user.id,
        actor_label=ctx.user.email,
        target_type="incident",
        target_id=inc.id,
        detail=f"Updated incident status={inc.status}.",
    )
    db.commit()
    hub.publish_sync(ctx.organization.id, "incident_updated", {"id": inc.id, "status": inc.status})
    return _serialize_incident(inc)


@router.post("/{incident_id}/evidence", status_code=201)
def add_evidence(
    incident_id: str,
    body: EvidenceCreate,
    ctx: AuthContext = Depends(require_permission("incidents:write")),
    db: Session = Depends(get_db),
):
    inc = db.get(Incident, incident_id)
    if not inc or inc.organization_id != ctx.organization.id:
        raise HTTPException(status_code=404, detail="Incident not found.")
    raw = body.content.encode("utf-8")
    digest = hashlib.sha256(raw).hexdigest()
    # Store passively on disk (never executed, hashed name)
    evd_dir = Path(get_settings().evidence_dir) / ctx.organization.id
    evd_dir.mkdir(parents=True, exist_ok=True)
    safe_path = evd_dir / f"{digest}.evd"
    if not safe_path.exists():
        safe_path.write_bytes(raw)
    evd = Evidence(
        organization_id=ctx.organization.id,
        incident_id=inc.id,
        alert_id=body.alert_id,
        name=body.name.strip(),
        evidence_type=body.evidence_type.strip(),
        content_type="text/plain",
        size_bytes=len(raw),
        sha256=digest,
        storage_ref=safe_path.name,
        uploaded_by_user_id=ctx.user.id,
    )
    db.add(evd)
    record_audit(
        db,
        "evidence_added",
        organization_id=ctx.organization.id,
        actor_user_id=ctx.user.id,
        actor_label=ctx.user.email,
        target_type="evidence",
        target_id=digest[:16],
        detail=f"Added passive evidence '{evd.name}' ({evd.size_bytes} bytes) to incident {inc.id}.",
    )
    db.commit()
    return {"id": evd.id, "name": evd.name, "sha256": evd.sha256, "size_bytes": evd.size_bytes, "created_at": evd.created_at.isoformat()}
