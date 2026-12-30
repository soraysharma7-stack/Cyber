"""Human Approval Center API: enforces non-self-approval, expiry, replay protection, and tenant isolation."""

from __future__ import annotations

import secrets
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.audit import record_audit
from app.database import get_db
from app.models import ApprovalRequest, Incident, Notification, utcnow
from app.notifications import hub
from app.security import AuthContext, require_permission, verify_token_expiry

router = APIRouter(prefix="/api/v1/approvals", tags=["Approvals"])

ALLOWED_ACTION_TYPES = {
    "add_blocklist_indicator",
    "request_endpoint_isolation",
    "request_account_restriction",
    "request_token_revocation",
    "send_security_notification",
    "apply_policy_change",
}


class ApprovalCreate(BaseModel):
    action_type: str
    target: str = Field(min_length=1, max_length=255)
    scope: str = Field(default="organization", max_length=255)
    reason: str = Field(min_length=5, max_length=2000)
    incident_id: str | None = None
    expected_impact: str = ""
    risk_level: str = "medium"
    rollback_available: bool = True
    rollback_plan: str = ""
    parameters: dict = Field(default_factory=dict)
    expires_in_minutes: int = Field(default=60, ge=5, le=1440)
    idempotency_key: str | None = None
    requested_by_label: str | None = None


class ApprovalDecision(BaseModel):
    decision: str  # approve | reject | revoke
    note: str = ""


def _serialize(ap: ApprovalRequest) -> dict:
    effective_status = ap.status
    if effective_status == "pending" and not verify_token_expiry(ap.expires_at):
        effective_status = "expired"
    return {
        "id": ap.id,
        "incident_id": ap.incident_id,
        "action_type": ap.action_type,
        "target": ap.target,
        "scope": ap.scope,
        "reason": ap.reason,
        "expected_impact": ap.expected_impact,
        "risk_level": ap.risk_level,
        "rollback_available": ap.rollback_available,
        "rollback_plan": ap.rollback_plan,
        "requested_by_user_id": ap.requested_by_user_id,
        "requested_by_label": ap.requested_by_label,
        "status": effective_status,
        "decided_by_user_id": ap.decided_by_user_id,
        "decision_note": ap.decision_note,
        "expires_at": ap.expires_at.isoformat(),
        "decided_at": ap.decided_at.isoformat() if ap.decided_at else None,
        "executed_at": ap.executed_at.isoformat() if ap.executed_at else None,
        "created_at": ap.created_at.isoformat(),
    }


@router.get("")
def list_approvals(
    status_filter: str = Query(default="", alias="status"),
    ctx: AuthContext = Depends(require_permission("approvals:read")),
    db: Session = Depends(get_db),
):
    q = db.query(ApprovalRequest).filter(ApprovalRequest.organization_id == ctx.organization.id)
    if status_filter:
        q = q.filter(ApprovalRequest.status == status_filter)
    rows = q.order_by(ApprovalRequest.created_at.desc()).limit(100).all()
    return {"items": [_serialize(r) for r in rows]}


@router.post("", status_code=201)
def create_approval_request(
    body: ApprovalCreate,
    ctx: AuthContext = Depends(require_permission("approvals:request")),
    db: Session = Depends(get_db),
):
    if body.action_type not in ALLOWED_ACTION_TYPES:
        raise HTTPException(status_code=400, detail=f"Unsupported action_type. Allowed: {sorted(ALLOWED_ACTION_TYPES)}")
    if body.incident_id:
        inc = db.get(Incident, body.incident_id)
        if not inc or inc.organization_id != ctx.organization.id:
            raise HTTPException(status_code=404, detail="Incident not found in organization.")
    idem = body.idempotency_key or f"idem_{secrets.token_hex(12)}"
    existing = db.query(ApprovalRequest).filter(ApprovalRequest.idempotency_key == idem).first()
    if existing:
        if existing.organization_id != ctx.organization.id:
            raise HTTPException(status_code=403, detail="Idempotency key conflict.")
        return _serialize(existing)

    ap = ApprovalRequest(
        organization_id=ctx.organization.id,
        incident_id=body.incident_id,
        action_type=body.action_type,
        target=body.target.strip(),
        scope=body.scope.strip(),
        reason=body.reason.strip(),
        expected_impact=body.expected_impact.strip(),
        risk_level=body.risk_level.lower(),
        rollback_available=body.rollback_available,
        rollback_plan=body.rollback_plan.strip(),
        parameters=body.parameters,
        requested_by_user_id=ctx.user.id,
        requested_by_label=body.requested_by_label or ctx.user.email,
        status="pending",
        idempotency_key=idem,
        expires_at=utcnow() + timedelta(minutes=body.expires_in_minutes),
    )
    db.add(ap)
    db.flush()
    db.add(
        Notification(
            organization_id=ctx.organization.id,
            severity="medium",
            title="Approval Required",
            message=f"{ap.action_type} on {ap.target} awaits human review.",
        )
    )
    record_audit(
        db,
        "approval_requested",
        organization_id=ctx.organization.id,
        actor_user_id=ctx.user.id,
        actor_label=ctx.user.email,
        target_type="approval",
        target_id=ap.id,
        detail=f"Requested approval for {ap.action_type} on '{ap.target}' (risk={ap.risk_level}).",
    )
    db.commit()
    hub.publish_sync(ctx.organization.id, "approval_created", {"id": ap.id, "action_type": ap.action_type, "target": ap.target})
    return _serialize(ap)


@router.post("/{approval_id}/decide")
def decide_approval(
    approval_id: str,
    body: ApprovalDecision,
    ctx: AuthContext = Depends(require_permission("approvals:decide")),
    db: Session = Depends(get_db),
):
    ap = db.get(ApprovalRequest, approval_id)
    if not ap or ap.organization_id != ctx.organization.id:
        raise HTTPException(status_code=404, detail="Approval request not found.")
    if ap.status != "pending":
        raise HTTPException(status_code=409, detail=f"Approval is already '{ap.status}'.")
    if not verify_token_expiry(ap.expires_at):
        ap.status = "expired"
        db.commit()
        raise HTTPException(status_code=400, detail="Approval request has expired.")

    decision = body.decision.lower().strip()
    if decision not in {"approve", "reject", "revoke"}:
        raise HTTPException(status_code=400, detail="Decision must be approve, reject, or revoke.")

    # Enforce no self-approval when dual approval is required by org policy
    if decision == "approve" and ctx.organization.require_dual_approval and ap.requested_by_user_id == ctx.user.id:
        record_audit(
            db,
            "approval_self_approve_blocked",
            organization_id=ctx.organization.id,
            actor_user_id=ctx.user.id,
            actor_label=ctx.user.email,
            target_type="approval",
            target_id=ap.id,
            result="denied",
            detail="Blocked self-approval under organization dual-approval policy.",
        )
        db.commit()
        raise HTTPException(
            status_code=403,
            detail="Self-approval is prohibited by organization policy. Another authorized approver must review this request.",
        )

    ap.status = "approved" if decision == "approve" else ("rejected" if decision == "reject" else "revoked")
    ap.decided_by_user_id = ctx.user.id
    ap.decision_note = body.note.strip()
    ap.decided_at = utcnow()
    record_audit(
        db,
        f"approval_{ap.status}",
        organization_id=ctx.organization.id,
        actor_user_id=ctx.user.id,
        actor_label=ctx.user.email,
        target_type="approval",
        target_id=ap.id,
        detail=f"{ap.action_type} on '{ap.target}' marked {ap.status}.",
    )
    db.commit()
    hub.publish_sync(ctx.organization.id, "approval_decided", {"id": ap.id, "status": ap.status})
    return _serialize(ap)
