"""External Integration Center & Signed Webhook ingestion API."""

from __future__ import annotations

import json

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.audit import record_audit
from app.database import get_db
from app.integrations import INTEGRATION_CATALOG, test_integration_connection, verify_webhook_signature
from app.models import IntegrationConfig, Organization
from app.pipeline import ingest_event
from app.security import AuthContext, read_secret, require_permission, store_secret

router = APIRouter(prefix="/api/v1/integrations", tags=["Integrations"])


class IntegrationUpsert(BaseModel):
    provider: str = Field(min_length=2, max_length=60)
    name: str = Field(min_length=2, max_length=160)
    base_url: str = Field(default="", max_length=400)
    enabled: bool = True
    config_json: dict = Field(default_factory=dict)
    api_secret: str | None = None
    permissions: list[str] = Field(default_factory=list)


def _serialize(i: IntegrationConfig) -> dict:
    return {
        "id": i.id,
        "provider": i.provider,
        "name": i.name,
        "enabled": i.enabled,
        "base_url": i.base_url,
        "config_json": i.config_json or {},
        "has_secret": bool(i.secret_ref_id),
        "connection_status": i.connection_status,
        "auth_status": i.auth_status,
        "permissions": i.permissions or [],
        "last_sync_at": i.last_sync_at.isoformat() if i.last_sync_at else None,
        "last_error": i.last_error,
        "updated_at": i.updated_at.isoformat() if i.updated_at else None,
    }


@router.get("/catalog")
def catalog(ctx: AuthContext = Depends(require_permission("integrations:read"))):
    return {"items": INTEGRATION_CATALOG}


@router.get("")
def list_integrations(ctx: AuthContext = Depends(require_permission("integrations:read")), db: Session = Depends(get_db)):
    rows = (
        db.query(IntegrationConfig)
        .filter(IntegrationConfig.organization_id == ctx.organization.id)
        .order_by(IntegrationConfig.provider, IntegrationConfig.name)
        .all()
    )
    return {"items": [_serialize(r) for r in rows]}


@router.post("", status_code=201)
def upsert_integration(
    body: IntegrationUpsert,
    ctx: AuthContext = Depends(require_permission("integrations:write")),
    db: Session = Depends(get_db),
):
    provider = body.provider.strip().lower()
    existing = (
        db.query(IntegrationConfig)
        .filter(
            IntegrationConfig.organization_id == ctx.organization.id,
            IntegrationConfig.provider == provider,
            IntegrationConfig.name == body.name.strip(),
        )
        .first()
    )
    if existing:
        existing.base_url = body.base_url.strip()
        existing.enabled = body.enabled
        existing.config_json = body.config_json
        existing.permissions = body.permissions
        if body.api_secret:
            ref = store_secret(db, ctx.organization.id, f"integration:{provider}:{body.name}", provider, body.api_secret)
            existing.secret_ref_id = ref.id
            existing.auth_status = "Credentials Stored"
        integ = existing
    else:
        secret_ref_id = None
        if body.api_secret:
            ref = store_secret(db, ctx.organization.id, f"integration:{provider}:{body.name}", provider, body.api_secret)
            secret_ref_id = ref.id
        integ = IntegrationConfig(
            organization_id=ctx.organization.id,
            provider=provider,
            name=body.name.strip(),
            enabled=body.enabled,
            base_url=body.base_url.strip(),
            config_json=body.config_json,
            secret_ref_id=secret_ref_id,
            permissions=body.permissions,
            connection_status="Unverified",
            auth_status="Credentials Stored" if secret_ref_id else "Missing Credentials",
        )
        db.add(integ)
        db.flush()

    record_audit(
        db,
        "integration_configured",
        organization_id=ctx.organization.id,
        actor_user_id=ctx.user.id,
        actor_label=ctx.user.email,
        target_type="integration",
        target_id=integ.id,
        detail=f"Configured integration '{integ.name}' ({integ.provider}). Secret stored encrypted={bool(integ.secret_ref_id)}.",
    )
    db.commit()
    return _serialize(integ)


@router.post("/{integration_id}/test")
def test_integration(
    integration_id: str,
    ctx: AuthContext = Depends(require_permission("integrations:write")),
    db: Session = Depends(get_db),
):
    integ = db.get(IntegrationConfig, integration_id)
    if not integ or integ.organization_id != ctx.organization.id:
        raise HTTPException(status_code=404, detail="Integration not found.")
    secret = read_secret(db, integ.secret_ref_id)
    res = test_integration_connection(integ, secret)
    integ.connection_status = res["connection_status"]
    integ.auth_status = res["auth_status"]
    integ.last_error = "" if res["ok"] else res["detail"]
    db.commit()
    return {"integration": _serialize(integ), "test_result": res}


@router.delete("/{integration_id}")
def delete_integration(
    integration_id: str,
    ctx: AuthContext = Depends(require_permission("integrations:write")),
    db: Session = Depends(get_db),
):
    integ = db.get(IntegrationConfig, integration_id)
    if not integ or integ.organization_id != ctx.organization.id:
        raise HTTPException(status_code=404, detail="Integration not found.")
    record_audit(
        db,
        "integration_deleted",
        organization_id=ctx.organization.id,
        actor_user_id=ctx.user.id,
        actor_label=ctx.user.email,
        target_type="integration",
        target_id=integ.id,
        detail=f"Disconnected integration '{integ.name}'.",
    )
    db.delete(integ)
    db.commit()
    return {"ok": True}


@router.post("/webhooks/{integration_id}/receive", status_code=202)
async def receive_webhook(
    integration_id: str,
    request: Request,
    x_froge_signature: str = Header(default=""),
    db: Session = Depends(get_db),
):
    integ = db.get(IntegrationConfig, integration_id)
    if not integ or integ.provider != "webhook" or not integ.enabled:
        raise HTTPException(status_code=404, detail="Webhook endpoint not found or disabled.")
    secret = read_secret(db, integ.secret_ref_id) or ""
    raw_body = await request.body()
    if not verify_webhook_signature(secret, raw_body, x_froge_signature):
        raise HTTPException(status_code=401, detail="Invalid webhook HMAC-SHA256 signature.")
    try:
        payload = json.loads(raw_body.decode("utf-8"))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="Invalid JSON webhook payload.") from exc
    org = db.get(Organization, integ.organization_id)
    if not org:
        raise HTTPException(status_code=404, detail="Organization not found.")
    payload.setdefault("source", f"webhook:{integ.name}")
    res = ingest_event(db, organization=org, payload=payload, process_immediately=True)
    return res
