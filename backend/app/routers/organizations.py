"""Organizations, team memberships, and RBAC role management."""

from __future__ import annotations

import secrets

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.audit import record_audit
from app.database import get_db
from app.models import Membership, Organization, Role, User
from app.security import AuthContext, get_auth_context, hash_password, require_permission
from app.seed import _slugify, ensure_org_defaults

router = APIRouter(prefix="/api/v1/organizations", tags=["Organizations"])


class OrgCreate(BaseModel):
    name: str = Field(min_length=2, max_length=160)
    server_limit: int = Field(default=100, ge=1, le=100_000)
    daily_event_limit: int = Field(default=500_000, ge=1000, le=50_000_000)


class OrgUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=160)
    server_limit: int | None = Field(default=None, ge=1, le=100_000)
    daily_event_limit: int | None = Field(default=None, ge=1000, le=50_000_000)
    event_retention_days: int | None = Field(default=None, ge=1, le=3650)
    audit_retention_days: int | None = Field(default=None, ge=30, le=3650)
    allow_external_ai: bool | None = None
    local_only_ai: bool | None = None
    require_dual_approval: bool | None = None
    heartbeat_interval_seconds: int | None = Field(default=None, ge=10, le=300)
    heartbeat_warning_seconds: int | None = Field(default=None, ge=20, le=600)
    heartbeat_timeout_seconds: int | None = Field(default=None, ge=30, le=1800)
    operator_data_access_allowed: bool | None = None


class MemberInvite(BaseModel):
    email: str = Field(min_length=5, max_length=255)
    full_name: str = Field(min_length=2, max_length=160)
    role_id: str
    temporary_password: str | None = Field(default=None, min_length=10, max_length=256)


class MemberRoleUpdate(BaseModel):
    role_id: str


def _serialize_org(org: Organization) -> dict:
    return {
        "id": org.id,
        "name": org.name,
        "slug": org.slug,
        "server_limit": org.server_limit,
        "daily_event_limit": org.daily_event_limit,
        "event_retention_days": org.event_retention_days,
        "audit_retention_days": org.audit_retention_days,
        "allow_external_ai": org.allow_external_ai,
        "local_only_ai": org.local_only_ai,
        "require_dual_approval": org.require_dual_approval,
        "heartbeat_interval_seconds": org.heartbeat_interval_seconds,
        "heartbeat_warning_seconds": org.heartbeat_warning_seconds,
        "heartbeat_timeout_seconds": org.heartbeat_timeout_seconds,
        "operator_data_access_allowed": org.operator_data_access_allowed,
        "created_at": org.created_at.isoformat() if org.created_at else None,
    }


@router.get("")
def list_organizations(ctx: AuthContext = Depends(get_auth_context), db: Session = Depends(get_db)):
    memberships = db.query(Membership).filter(Membership.user_id == ctx.user.id).all()
    return {"items": [_serialize_org(m.organization) for m in memberships]}


@router.post("", status_code=201)
def create_organization(body: OrgCreate, ctx: AuthContext = Depends(get_auth_context), db: Session = Depends(get_db)):
    slug = _slugify(body.name)
    if db.query(Organization).filter(Organization.slug == slug).first():
        slug = f"{slug}-{secrets.token_hex(3)}"
    org = Organization(
        name=body.name.strip(),
        slug=slug,
        server_limit=body.server_limit,
        daily_event_limit=body.daily_event_limit,
    )
    db.add(org)
    db.flush()
    ensure_org_defaults(db, org)
    db.add(Membership(user_id=ctx.user.id, organization_id=org.id, role_id="owner"))
    record_audit(
        db,
        "organization_created",
        organization_id=org.id,
        actor_user_id=ctx.user.id,
        actor_label=ctx.user.email,
        target_type="organization",
        target_id=org.id,
        detail=f"Created organization '{org.name}'.",
    )
    db.commit()
    return _serialize_org(org)


@router.get("/{organization_id}")
def get_organization(organization_id: str, ctx: AuthContext = Depends(get_auth_context), db: Session = Depends(get_db)):
    if organization_id != ctx.organization.id:
        raise HTTPException(status_code=403, detail="Cross-organization access denied.")
    return _serialize_org(ctx.organization)


@router.patch("/{organization_id}")
def update_organization(
    organization_id: str,
    body: OrgUpdate,
    ctx: AuthContext = Depends(require_permission("org:write")),
    db: Session = Depends(get_db),
):
    if organization_id != ctx.organization.id:
        raise HTTPException(status_code=403, detail="Cross-organization access denied.")
    org = db.get(Organization, organization_id)
    if not org:
        raise HTTPException(status_code=404, detail="Organization not found.")
    updates = body.model_dump(exclude_unset=True)
    for k, v in updates.items():
        setattr(org, k, v)
    record_audit(
        db,
        "organization_updated",
        organization_id=org.id,
        actor_user_id=ctx.user.id,
        actor_label=ctx.user.email,
        target_type="organization",
        target_id=org.id,
        detail=f"Updated fields: {', '.join(sorted(updates.keys()))}",
    )
    db.commit()
    return _serialize_org(org)


@router.get("/{organization_id}/members")
def list_members(
    organization_id: str,
    ctx: AuthContext = Depends(require_permission("org:read")),
    db: Session = Depends(get_db),
):
    if organization_id != ctx.organization.id:
        raise HTTPException(status_code=403, detail="Cross-organization access denied.")
    rows = db.query(Membership).filter(Membership.organization_id == organization_id).all()
    return {
        "items": [
            {
                "id": m.id,
                "user_id": m.user_id,
                "email": m.user.email,
                "full_name": m.user.full_name,
                "role_id": m.role_id,
                "role_name": m.role.name,
                "mfa_enabled": m.user.mfa_enabled,
                "is_active": m.user.is_active,
                "last_login_at": m.user.last_login_at.isoformat() if m.user.last_login_at else None,
            }
            for m in rows
        ]
    }


@router.post("/{organization_id}/members", status_code=201)
def add_member(
    organization_id: str,
    body: MemberInvite,
    ctx: AuthContext = Depends(require_permission("team:write")),
    db: Session = Depends(get_db),
):
    if organization_id != ctx.organization.id:
        raise HTTPException(status_code=403, detail="Cross-organization access denied.")
    role = db.get(Role, body.role_id)
    if not role:
        raise HTTPException(status_code=400, detail="Unknown role_id.")
    email = body.email.lower().strip()
    user = db.query(User).filter(User.email == email).first()
    generated_temp = None
    if not user:
        raw_pw = body.temporary_password or f"Frg!{secrets.token_urlsafe(12)}"
        generated_temp = raw_pw if not body.temporary_password else None
        user = User(email=email, full_name=body.full_name.strip(), password_hash=hash_password(raw_pw))
        db.add(user)
        db.flush()
    existing = (
        db.query(Membership)
        .filter(Membership.user_id == user.id, Membership.organization_id == organization_id)
        .first()
    )
    if existing:
        raise HTTPException(status_code=409, detail="User is already a member of this organization.")
    mem = Membership(user_id=user.id, organization_id=organization_id, role_id=role.id)
    db.add(mem)
    record_audit(
        db,
        "team_member_added",
        organization_id=organization_id,
        actor_user_id=ctx.user.id,
        actor_label=ctx.user.email,
        target_type="user",
        target_id=user.id,
        detail=f"Added {email} with role {role.id}.",
    )
    db.commit()
    return {
        "membership_id": mem.id,
        "user_id": user.id,
        "email": user.email,
        "role_id": role.id,
        "temporary_password": generated_temp,
    }


@router.patch("/{organization_id}/members/{membership_id}")
def update_member_role(
    organization_id: str,
    membership_id: str,
    body: MemberRoleUpdate,
    ctx: AuthContext = Depends(require_permission("team:write")),
    db: Session = Depends(get_db),
):
    if organization_id != ctx.organization.id:
        raise HTTPException(status_code=403, detail="Cross-organization access denied.")
    mem = db.get(Membership, membership_id)
    if not mem or mem.organization_id != organization_id:
        raise HTTPException(status_code=404, detail="Membership not found.")
    if not db.get(Role, body.role_id):
        raise HTTPException(status_code=400, detail="Unknown role_id.")
    old = mem.role_id
    mem.role_id = body.role_id
    record_audit(
        db,
        "team_role_changed",
        organization_id=organization_id,
        actor_user_id=ctx.user.id,
        actor_label=ctx.user.email,
        target_type="membership",
        target_id=mem.id,
        detail=f"Role changed {old} → {body.role_id}.",
    )
    db.commit()
    return {"id": mem.id, "role_id": mem.role_id}


@router.get("/{organization_id}/roles")
def list_roles(organization_id: str, ctx: AuthContext = Depends(get_auth_context), db: Session = Depends(get_db)):
    if organization_id != ctx.organization.id:
        raise HTTPException(status_code=403, detail="Cross-organization access denied.")
    roles = db.query(Role).all()
    return {"items": [{"id": r.id, "name": r.name, "description": r.description, "permissions": r.permissions} for r in roles]}
