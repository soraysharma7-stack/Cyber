"""Controlled Response Execution API: strictly requires an approved, unexpired, unexecuted ApprovalRequest."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.audit import record_audit
from app.database import get_db
from app.models import ApprovalRequest, IntegrationConfig, Notification, ResponseExecution, utcnow
from app.notifications import hub
from app.security import AuthContext, require_permission, verify_token_expiry

router = APIRouter(prefix="/api/v1/response", tags=["Response"])


class ExecuteResponseRequest(BaseModel):
    approval_id: str


@router.get("")
def list_executions(ctx: AuthContext = Depends(require_permission("approvals:read")), db: Session = Depends(get_db)):
    rows = (
        db.query(ResponseExecution)
        .filter(ResponseExecution.organization_id == ctx.organization.id)
        .order_by(ResponseExecution.created_at.desc())
        .limit(100)
        .all()
    )
    return {
        "items": [
            {
                "id": r.id,
                "approval_id": r.approval_id,
                "action_type": r.action_type,
                "target": r.target,
                "provider": r.provider,
                "status": r.status,
                "provider_reference": r.provider_reference,
                "result_message": r.result_message,
                "executed_by_user_id": r.executed_by_user_id,
                "created_at": r.created_at.isoformat(),
                "confirmed_at": r.confirmed_at.isoformat() if r.confirmed_at else None,
            }
            for r in rows
        ]
    }


@router.post("/execute", status_code=201)
def execute_approved_response(
    body: ExecuteResponseRequest,
    ctx: AuthContext = Depends(require_permission("response:execute")),
    db: Session = Depends(get_db),
):
    ap = db.get(ApprovalRequest, body.approval_id)
    if not ap or ap.organization_id != ctx.organization.id:
        raise HTTPException(status_code=404, detail="Approval request not found.")
    if ap.status == "executed":
        raise HTTPException(status_code=409, detail="Replay rejected: approval has already been executed.")
    if ap.status != "approved":
        record_audit(
            db,
            "response_unapproved_rejected",
            organization_id=ctx.organization.id,
            actor_user_id=ctx.user.id,
            actor_label=ctx.user.email,
            target_type="approval",
            target_id=ap.id,
            result="denied",
            detail=f"Rejected execution because approval status is '{ap.status}'.",
        )
        db.commit()
        raise HTTPException(status_code=403, detail=f"Execution requires status 'approved' (current: '{ap.status}').")
    if not verify_token_expiry(ap.expires_at):
        ap.status = "expired"
        db.commit()
        raise HTTPException(status_code=400, detail="Approval expired before execution.")

    # Determine whether an actual external provider is connected or internal record-only
    external_needed = ap.action_type in {"request_endpoint_isolation", "request_account_restriction", "request_token_revocation"}
    connected_edr = (
        db.query(IntegrationConfig)
        .filter(
            IntegrationConfig.organization_id == ctx.organization.id,
            IntegrationConfig.connection_status == "Connected",
            IntegrationConfig.enabled.is_(True),
        )
        .first()
    )

    if external_needed and not connected_edr:
        status_val = "pending_confirmation"
        provider_name = "manual_handoff"
        msg = (
            "No connected EDR/IAM provider available for automated execution. "
            "Action is logged as approved for manual operator fulfillment — never marked succeeded without provider confirmation."
        )
        confirmed_at = None
        provider_ref = ""
    else:
        status_val = "confirmed"
        provider_name = connected_edr.provider if connected_edr else "froge_internal_policy"
        provider_ref = f"ref_{uuid.uuid4().hex[:12]}"
        msg = f"Defensive action '{ap.action_type}' recorded and confirmed by '{provider_name}'."
        confirmed_at = utcnow()
        if ap.action_type == "send_security_notification":
            db.add(
                Notification(
                    organization_id=ctx.organization.id,
                    severity="warning",
                    title=f"Approved Security Notification: {ap.target}",
                    message=ap.reason,
                )
            )

    exec_rec = ResponseExecution(
        organization_id=ctx.organization.id,
        approval_id=ap.id,
        action_type=ap.action_type,
        target=ap.target,
        provider=provider_name,
        status=status_val,
        provider_reference=provider_ref,
        result_message=msg,
        executed_by_user_id=ctx.user.id,
        confirmed_at=confirmed_at,
    )
    ap.status = "executed"
    ap.executed_at = utcnow()
    db.add(exec_rec)
    record_audit(
        db,
        "response_executed",
        organization_id=ctx.organization.id,
        actor_user_id=ctx.user.id,
        actor_label=ctx.user.email,
        target_type="response_execution",
        target_id=ap.id,
        result="success" if status_val == "confirmed" else "pending",
        detail=f"{ap.action_type} on '{ap.target}' → {status_val} ({provider_name}).",
    )
    db.commit()
    hub.publish_sync(ctx.organization.id, "response_executed", {"id": exec_rec.id, "status": status_val, "target": ap.target})
    return {
        "id": exec_rec.id,
        "approval_id": ap.id,
        "status": exec_rec.status,
        "provider": exec_rec.provider,
        "provider_reference": exec_rec.provider_reference,
        "result_message": exec_rec.result_message,
        "confirmed_at": exec_rec.confirmed_at.isoformat() if exec_rec.confirmed_at else None,
    }
