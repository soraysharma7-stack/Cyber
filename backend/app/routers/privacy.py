"""Server-side Privacy, Redaction Policies, Preview/Test, and Data Transfer Controls."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.audit import record_audit
from app.database import get_db
from app.models import RedactionPolicy
from app.privacy import BUILTIN_PATTERNS, redact_text
from app.security import AuthContext, require_permission

router = APIRouter(prefix="/api/v1/privacy", tags=["Privacy"])


class RedactionPolicyCreate(BaseModel):
    name: str = Field(min_length=2, max_length=160)
    enabled: bool = True
    categories: list[str] = Field(default_factory=list)
    custom_patterns: list[str] = Field(default_factory=list)
    apply_to_ingestion: bool = True
    apply_to_external_ai: bool = True


class RedactionPreviewRequest(BaseModel):
    text: str = Field(max_length=20000)
    categories: list[str] | None = None
    custom_patterns: list[str] | None = None


@router.get("/categories")
def categories(ctx: AuthContext = Depends(require_permission("privacy:read"))):
    return {"items": list(BUILTIN_PATTERNS.keys())}


@router.get("/policies")
def list_policies(ctx: AuthContext = Depends(require_permission("privacy:read")), db: Session = Depends(get_db)):
    rows = db.query(RedactionPolicy).filter(RedactionPolicy.organization_id == ctx.organization.id).all()
    return {
        "items": [
            {
                "id": p.id,
                "name": p.name,
                "enabled": p.enabled,
                "categories": p.categories,
                "custom_patterns": p.custom_patterns,
                "apply_to_ingestion": p.apply_to_ingestion,
                "apply_to_external_ai": p.apply_to_external_ai,
            }
            for p in rows
        ]
    }


@router.post("/policies", status_code=201)
def create_policy(
    body: RedactionPolicyCreate,
    ctx: AuthContext = Depends(require_permission("privacy:write")),
    db: Session = Depends(get_db),
):
    p = RedactionPolicy(
        organization_id=ctx.organization.id,
        name=body.name.strip(),
        enabled=body.enabled,
        categories=body.categories,
        custom_patterns=body.custom_patterns,
        apply_to_ingestion=body.apply_to_ingestion,
        apply_to_external_ai=body.apply_to_external_ai,
    )
    db.add(p)
    record_audit(
        db,
        "redaction_policy_created",
        organization_id=ctx.organization.id,
        actor_user_id=ctx.user.id,
        actor_label=ctx.user.email,
        target_type="redaction_policy",
        target_id=p.name,
        detail=f"Created policy covering categories: {p.categories}",
    )
    db.commit()
    return {"id": p.id, "name": p.name, "enabled": p.enabled, "categories": p.categories}


@router.post("/preview")
def preview_redaction(
    body: RedactionPreviewRequest,
    ctx: AuthContext = Depends(require_permission("privacy:read")),
):
    cleaned, detected = redact_text(body.text, categories=body.categories, custom_patterns=body.custom_patterns)
    return {"redacted_text": cleaned, "detected_categories": detected}
