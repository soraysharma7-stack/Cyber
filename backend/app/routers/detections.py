"""Detection rules management and on-demand evaluation."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.audit import record_audit
from app.database import get_db
from app.detections import evaluate_event_against_rules
from app.models import DetectionRule, NormalizedEvent
from app.security import AuthContext, require_permission

router = APIRouter(prefix="/api/v1/detections", tags=["Detections"])


class RuleCreate(BaseModel):
    rule_key: str = Field(min_length=2, max_length=80)
    name: str = Field(min_length=2, max_length=180)
    description: str = ""
    category: str = "custom"
    severity: str = "medium"
    mitre_tactic: str = ""
    conditions: dict = Field(default_factory=dict)
    threshold: int = Field(default=1, ge=1, le=1000)
    window_minutes: int = Field(default=15, ge=1, le=1440)


class RuleToggle(BaseModel):
    enabled: bool


@router.get("/rules")
def list_rules(ctx: AuthContext = Depends(require_permission("detections:read")), db: Session = Depends(get_db)):
    rows = (
        db.query(DetectionRule)
        .filter((DetectionRule.organization_id == ctx.organization.id) | (DetectionRule.organization_id.is_(None)))
        .order_by(DetectionRule.category, DetectionRule.name)
        .all()
    )
    return {
        "items": [
            {
                "id": r.id,
                "rule_key": r.rule_key,
                "name": r.name,
                "description": r.description,
                "category": r.category,
                "severity": r.severity,
                "enabled": r.enabled,
                "built_in": r.organization_id is None,
                "mitre_tactic": r.mitre_tactic,
                "conditions": r.conditions,
                "threshold": r.threshold,
                "window_minutes": r.window_minutes,
                "hits_count": r.hits_count,
            }
            for r in rows
        ]
    }


@router.post("/rules", status_code=201)
def create_rule(
    body: RuleCreate,
    ctx: AuthContext = Depends(require_permission("detections:write")),
    db: Session = Depends(get_db),
):
    rule = DetectionRule(
        organization_id=ctx.organization.id,
        rule_key=body.rule_key.strip().lower(),
        name=body.name.strip(),
        description=body.description.strip(),
        category=body.category.strip(),
        severity=body.severity.strip().lower(),
        mitre_tactic=body.mitre_tactic.strip(),
        conditions=body.conditions,
        threshold=body.threshold,
        window_minutes=body.window_minutes,
    )
    db.add(rule)
    record_audit(
        db,
        "detection_rule_created",
        organization_id=ctx.organization.id,
        actor_user_id=ctx.user.id,
        actor_label=ctx.user.email,
        target_type="detection_rule",
        target_id=rule.rule_key,
        detail=f"Created custom detection rule '{rule.name}'.",
    )
    db.commit()
    return {"id": rule.id, "rule_key": rule.rule_key, "name": rule.name, "enabled": rule.enabled}


@router.patch("/rules/{rule_id}")
def toggle_rule(
    rule_id: str,
    body: RuleToggle,
    ctx: AuthContext = Depends(require_permission("detections:write")),
    db: Session = Depends(get_db),
):
    rule = db.get(DetectionRule, rule_id)
    if not rule or (rule.organization_id is not None and rule.organization_id != ctx.organization.id):
        raise HTTPException(status_code=404, detail="Detection rule not found.")
    rule.enabled = body.enabled
    db.commit()
    return {"id": rule.id, "enabled": rule.enabled}


@router.post("/evaluate")
def evaluate_recent_events(
    ctx: AuthContext = Depends(require_permission("detections:write")),
    db: Session = Depends(get_db),
):
    events = (
        db.query(NormalizedEvent)
        .filter(NormalizedEvent.organization_id == ctx.organization.id)
        .order_by(NormalizedEvent.event_timestamp.desc())
        .limit(100)
        .all()
    )
    alerts_created = 0
    for evt in events:
        alerts_created += len(evaluate_event_against_rules(db, evt))
    db.commit()
    return {"evaluated_events": len(events), "alerts_created": alerts_created}
