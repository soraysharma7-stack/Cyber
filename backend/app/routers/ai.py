"""AI Analyst, Specialist Agents, Provider Status, Usage & Investigation Memory API."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.ai_orchestrator import SPECIALIST_AGENTS, list_provider_statuses, run_ai_analysis
from app.audit import record_audit
from app.database import get_db
from app.models import AITask, Alert, Incident
from app.security import AuthContext, require_permission

router = APIRouter(prefix="/api/v1/ai", tags=["AI"])


class AIAnalyzeRequest(BaseModel):
    prompt: str = Field(min_length=2, max_length=4000)
    evidence_context: str = Field(default="", max_length=12000)
    provider: str | None = None
    model: str | None = None
    agent_type: str = "alert_analysis"
    mode: str = "investigate"
    incident_id: str | None = None
    alert_id: str | None = None


@router.get("/providers")
def providers(ctx: AuthContext = Depends(require_permission("ai:use")), db: Session = Depends(get_db)):
    return {
        "local_only_ai": ctx.organization.local_only_ai,
        "allow_external_ai": ctx.organization.allow_external_ai,
        "providers": list_provider_statuses(db, ctx.organization),
    }


@router.get("/agents")
def specialist_agents(ctx: AuthContext = Depends(require_permission("ai:use"))):
    return {"items": SPECIALIST_AGENTS}


@router.post("/analyze")
def analyze(
    body: AIAnalyzeRequest,
    ctx: AuthContext = Depends(require_permission("ai:use")),
    db: Session = Depends(get_db),
):
    extra_ctx = body.evidence_context
    if body.alert_id:
        a = db.get(Alert, body.alert_id)
        if not a or a.organization_id != ctx.organization.id:
            raise HTTPException(status_code=404, detail="Alert not found.")
        extra_ctx += f"\nAlert: [{a.severity}] {a.title}\nReason: {a.reason}\nEvidence: {a.evidence}"
    if body.incident_id:
        inc = db.get(Incident, body.incident_id)
        if not inc or inc.organization_id != ctx.organization.id:
            raise HTTPException(status_code=404, detail="Incident not found.")
        extra_ctx += f"\nIncident: [{inc.severity}] {inc.title}\nSummary: {inc.summary}"

    task = run_ai_analysis(
        db,
        org=ctx.organization,
        user_id=ctx.user.id,
        prompt=body.prompt,
        evidence_context=extra_ctx,
        provider=body.provider,
        model=body.model,
        agent_type=body.agent_type,
        mode=body.mode,
        incident_id=body.incident_id,
        alert_id=body.alert_id,
    )
    record_audit(
        db,
        "ai_analysis_requested",
        organization_id=ctx.organization.id,
        actor_user_id=ctx.user.id,
        actor_label=ctx.user.email,
        target_type="ai_task",
        target_id=task.id,
        result="success" if task.status == "completed" else "failed",
        detail=f"provider={task.provider} agent={task.agent_type} redactions={task.redaction_categories}",
    )
    db.commit()
    return {
        "id": task.id,
        "status": task.status,
        "provider": task.provider,
        "model": task.model,
        "agent_type": task.agent_type,
        "correlation_id": task.correlation_id,
        "redaction_categories": task.redaction_categories,
        "response_text": task.response_text,
        "structured_output": task.structured_output,
        "prompt_tokens": task.prompt_tokens,
        "completion_tokens": task.completion_tokens,
        "error_message": task.error_message,
        "created_at": task.created_at.isoformat(),
    }


@router.get("/memory")
def investigation_memory(ctx: AuthContext = Depends(require_permission("ai:use")), db: Session = Depends(get_db)):
    """Strict org-scoped historical AI investigation memory."""
    rows = (
        db.query(AITask)
        .filter(AITask.organization_id == ctx.organization.id, AITask.status == "completed")
        .order_by(AITask.created_at.desc())
        .limit(50)
        .all()
    )
    return {
        "items": [
            {
                "id": t.id,
                "agent_type": t.agent_type,
                "provider": t.provider,
                "model": t.model,
                "incident_id": t.incident_id,
                "alert_id": t.alert_id,
                "prompt_redacted": t.prompt_redacted,
                "response_preview": (t.response_text or "")[:600],
                "created_at": t.created_at.isoformat(),
            }
            for t in rows
        ]
    }


@router.get("/usage")
def ai_usage(ctx: AuthContext = Depends(require_permission("ai:use")), db: Session = Depends(get_db)):
    tasks = db.query(AITask).filter(AITask.organization_id == ctx.organization.id).all()
    return {
        "total_requests": len(tasks),
        "completed": sum(1 for t in tasks if t.status == "completed"),
        "failed": sum(1 for t in tasks if t.status == "failed"),
        "prompt_tokens": sum(t.prompt_tokens or 0 for t in tasks),
        "completion_tokens": sum(t.completion_tokens or 0 for t in tasks),
        "total_tokens": sum((t.prompt_tokens or 0) + (t.completion_tokens or 0) for t in tasks),
    }
