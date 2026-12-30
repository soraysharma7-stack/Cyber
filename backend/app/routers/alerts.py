"""Alert Center API: listing, assignment, escalation, notes, status transitions, and incident linking."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.audit import record_audit
from app.database import get_db
from app.models import Alert, Incident, utcnow
from app.notifications import hub
from app.security import AuthContext, require_permission

router = APIRouter(prefix="/api/v1/alerts", tags=["Alerts"])


class AlertUpdate(BaseModel):
    status: str | None = None
    assigned_to_user_id: str | None = None
    incident_id: str | None = None
    note: str | None = Field(default=None, max_length=2000)


class AlertCreate(BaseModel):
    title: str = Field(min_length=3, max_length=240)
    reason: str = ""
    severity: str = "medium"
    source: str = "manual_analyst"
    server_id: str | None = None


def _serialize_alert(a: Alert) -> dict:
    return {
        "id": a.id,
        "server_id": a.server_id,
        "rule_id": a.rule_id,
        "incident_id": a.incident_id,
        "title": a.title,
        "reason": a.reason,
        "severity": a.severity,
        "status": a.status,
        "source": a.source,
        "assigned_to_user_id": a.assigned_to_user_id,
        "evidence": a.evidence,
        "notes": a.notes or [],
        "created_at": a.created_at.isoformat(),
        "updated_at": a.updated_at.isoformat() if a.updated_at else None,
    }


@router.get("")
def list_alerts(
    status_filter: str = Query(default="", alias="status"),
    severity: str = Query(default=""),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    ctx: AuthContext = Depends(require_permission("alerts:read")),
    db: Session = Depends(get_db),
):
    q = db.query(Alert).filter(Alert.organization_id == ctx.organization.id)
    if status_filter:
        q = q.filter(Alert.status == status_filter)
    if severity:
        q = q.filter(Alert.severity == severity)
    total = q.count()
    rows = q.order_by(Alert.created_at.desc()).offset(offset).limit(limit).all()
    return {"total": total, "items": [_serialize_alert(r) for r in rows]}


@router.post("", status_code=201)
def create_alert(
    body: AlertCreate,
    ctx: AuthContext = Depends(require_permission("alerts:write")),
    db: Session = Depends(get_db),
):
    a = Alert(
        organization_id=ctx.organization.id,
        server_id=body.server_id,
        title=body.title.strip(),
        reason=body.reason.strip(),
        severity=body.severity.lower(),
        source=body.source,
        status="open",
    )
    db.add(a)
    db.commit()
    hub.publish_sync(ctx.organization.id, "alert_created", {"id": a.id, "title": a.title, "severity": a.severity})
    return _serialize_alert(a)


@router.get("/{alert_id}")
def get_alert(alert_id: str, ctx: AuthContext = Depends(require_permission("alerts:read")), db: Session = Depends(get_db)):
    a = db.get(Alert, alert_id)
    if not a or a.organization_id != ctx.organization.id:
        raise HTTPException(status_code=404, detail="Alert not found.")
    return _serialize_alert(a)


@router.patch("/{alert_id}")
def update_alert(
    alert_id: str,
    body: AlertUpdate,
    ctx: AuthContext = Depends(require_permission("alerts:write")),
    db: Session = Depends(get_db),
):
    a = db.get(Alert, alert_id)
    if not a or a.organization_id != ctx.organization.id:
        raise HTTPException(status_code=404, detail="Alert not found.")

    allowed_statuses = {"open", "acknowledged", "investigating", "escalated", "resolved", "false_positive"}
    if body.status is not None:
        if body.status not in allowed_statuses:
            raise HTTPException(status_code=400, detail="Invalid alert status.")
        a.status = body.status
    if body.assigned_to_user_id is not None:
        a.assigned_to_user_id = body.assigned_to_user_id or None
    if body.incident_id is not None:
        if body.incident_id:
            inc = db.get(Incident, body.incident_id)
            if not inc or inc.organization_id != ctx.organization.id:
                raise HTTPException(status_code=400, detail="Target incident not found in organization.")
        a.incident_id = body.incident_id or None
    if body.note and body.note.strip():
        notes = list(a.notes or [])
        notes.append({"author": ctx.user.email, "text": body.note.strip(), "created_at": utcnow().isoformat()})
        a.notes = notes

    record_audit(
        db,
        "alert_updated",
        organization_id=ctx.organization.id,
        actor_user_id=ctx.user.id,
        actor_label=ctx.user.email,
        target_type="alert",
        target_id=a.id,
        detail=f"Updated alert status={a.status}.",
    )
    db.commit()
    hub.publish_sync(ctx.organization.id, "alert_updated", {"id": a.id, "status": a.status})
    return _serialize_alert(a)
