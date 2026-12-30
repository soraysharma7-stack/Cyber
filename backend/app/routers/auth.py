"""Authentication, session management, bootstrap setup, and optional TOTP MFA."""

from __future__ import annotations

import secrets
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.audit import record_audit
from app.config import get_settings
from app.database import get_db
from app.models import Membership, Organization, User, UserSession, utcnow
from app.security import (
    AuthContext,
    create_access_token,
    decrypt_secret,
    encrypt_secret,
    generate_totp_secret,
    get_auth_context,
    hash_password,
    sha256_hex,
    verify_password,
    verify_token_expiry,
    verify_totp,
)
from app.seed import _slugify, ensure_org_defaults, seed_builtin_rules, seed_roles

router = APIRouter(prefix="/api/v1/auth", tags=["Authentication"])


class LoginRequest(BaseModel):
    email: str = Field(min_length=3, max_length=255)
    password: str = Field(min_length=1, max_length=256)
    organization_id: str | None = None
    totp_code: str | None = None


class BootstrapRequest(BaseModel):
    organization_name: str = Field(min_length=2, max_length=160)
    full_name: str = Field(min_length=2, max_length=160)
    email: str = Field(min_length=5, max_length=255)
    password: str = Field(min_length=10, max_length=256)


class RefreshRequest(BaseModel):
    refresh_token: str | None = None


class MFAVerifyRequest(BaseModel):
    code: str = Field(min_length=6, max_length=8)


def _issue_session(
    db: Session,
    response: Response,
    request: Request,
    user: User,
    org: Organization,
    role_id: str,
) -> dict:
    settings = get_settings()
    access_token = create_access_token(user.id, org.id, role_id)
    raw_refresh = f"frg_ref_{secrets.token_urlsafe(36)}"
    session = UserSession(
        user_id=user.id,
        organization_id=org.id,
        refresh_token_hash=sha256_hex(raw_refresh),
        ip_address=request.client.host if request.client else "",
        user_agent=(request.headers.get("user-agent") or "")[:300],
        expires_at=utcnow() + timedelta(days=settings.refresh_token_expire_days),
    )
    db.add(session)
    user.last_login_at = utcnow()
    db.commit()

    response.set_cookie(
        "froge_access",
        access_token,
        httponly=True,
        samesite="lax",
        secure=settings.cookie_secure,
        max_age=settings.access_token_expire_minutes * 60,
    )
    response.set_cookie(
        "froge_refresh",
        raw_refresh,
        httponly=True,
        samesite="lax",
        secure=settings.cookie_secure,
        max_age=settings.refresh_token_expire_days * 86400,
    )
    return {
        "access_token": access_token,
        "refresh_token": raw_refresh,
        "token_type": "bearer",
        "expires_in_minutes": settings.access_token_expire_minutes,
        "user": {
            "id": user.id,
            "email": user.email,
            "full_name": user.full_name,
            "mfa_enabled": user.mfa_enabled,
            "is_platform_operator": user.is_platform_operator,
        },
        "organization": {"id": org.id, "name": org.name, "slug": org.slug},
        "role": role_id,
    }


@router.get("/bootstrap-status")
def bootstrap_status(db: Session = Depends(get_db)):
    return {
        "needs_setup": db.query(User).count() == 0,
        "sso_providers": {
            "oidc": {"status": "interface_ready", "configured": False},
            "saml": {"status": "interface_ready", "configured": False},
        },
    }


@router.post("/bootstrap", status_code=201)
def bootstrap_first_owner(
    body: BootstrapRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
):
    if db.query(User).count() > 0:
        raise HTTPException(status_code=403, detail="Platform is already initialized. Use /auth/login.")
    seed_roles(db)
    seed_builtin_rules(db)
    org = Organization(name=body.organization_name.strip(), slug=_slugify(body.organization_name))
    db.add(org)
    db.flush()
    ensure_org_defaults(db, org)
    user = User(
        email=body.email.lower().strip(),
        full_name=body.full_name.strip(),
        password_hash=hash_password(body.password),
        is_platform_operator=True,
    )
    db.add(user)
    db.flush()
    db.add(Membership(user_id=user.id, organization_id=org.id, role_id="owner"))
    record_audit(
        db,
        "auth_bootstrap",
        organization_id=org.id,
        actor_user_id=user.id,
        actor_label=user.email,
        target_type="organization",
        target_id=org.id,
        detail="Created initial organization and owner account.",
        request_id=getattr(request.state, "request_id", ""),
    )
    return _issue_session(db, response, request, user, org, "owner")


@router.post("/login")
def login(body: LoginRequest, request: Request, response: Response, db: Session = Depends(get_db)):
    email = body.email.lower().strip()
    user = db.query(User).filter(User.email == email).first()
    if not user or not user.is_active or not verify_password(body.password, user.password_hash):
        record_audit(
            db,
            "auth_login_failed",
            actor_label=email,
            result="denied",
            detail="Invalid credentials or inactive account.",
            request_id=getattr(request.state, "request_id", ""),
        )
        db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid email or password.")

    if user.mfa_enabled and user.mfa_secret_encrypted:
        secret = decrypt_secret(user.mfa_secret_encrypted)
        if not body.totp_code or not verify_totp(secret, body.totp_code):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Valid TOTP MFA code required.")

    memberships = db.query(Membership).filter(Membership.user_id == user.id).all()
    if not memberships:
        raise HTTPException(status_code=403, detail="No organization membership found for this user.")

    chosen = memberships[0]
    if body.organization_id:
        match = next((m for m in memberships if m.organization_id == body.organization_id), None)
        if not match:
            raise HTTPException(status_code=403, detail="User does not belong to requested organization.")
        chosen = match

    record_audit(
        db,
        "auth_login",
        organization_id=chosen.organization_id,
        actor_user_id=user.id,
        actor_label=user.email,
        target_type="user",
        target_id=user.id,
        detail="Authenticated session established.",
        request_id=getattr(request.state, "request_id", ""),
    )
    return _issue_session(db, response, request, user, chosen.organization, chosen.role_id)


@router.post("/refresh")
def refresh_token(
    body: RefreshRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
):
    raw = (body.refresh_token or request.cookies.get("froge_refresh") or "").strip()
    if not raw:
        raise HTTPException(status_code=401, detail="Refresh token required.")
    token_hash = sha256_hex(raw)
    sess = db.query(UserSession).filter(UserSession.refresh_token_hash == token_hash).first()
    if not sess or sess.revoked or not verify_token_expiry(sess.expires_at):
        raise HTTPException(status_code=401, detail="Refresh token expired or revoked.")

    user = db.get(User, sess.user_id)
    membership = (
        db.query(Membership)
        .filter(Membership.user_id == sess.user_id, Membership.organization_id == sess.organization_id)
        .first()
    )
    if not user or not user.is_active or not membership:
        raise HTTPException(status_code=401, detail="Session no longer valid.")

    # Rotate refresh token
    sess.revoked = True
    return _issue_session(db, response, request, user, membership.organization, membership.role_id)


@router.post("/logout")
def logout(
    request: Request,
    response: Response,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
):
    raw_ref = request.cookies.get("froge_refresh")
    if raw_ref:
        sess = db.query(UserSession).filter(UserSession.refresh_token_hash == sha256_hex(raw_ref)).first()
        if sess:
            sess.revoked = True
    record_audit(
        db,
        "auth_logout",
        organization_id=ctx.organization.id,
        actor_user_id=ctx.user.id,
        actor_label=ctx.user.email,
        target_type="user",
        target_id=ctx.user.id,
        detail="User signed out.",
    )
    db.commit()
    response.delete_cookie("froge_access")
    response.delete_cookie("froge_refresh")
    return {"ok": True}


@router.get("/me")
def me(ctx: AuthContext = Depends(get_auth_context), db: Session = Depends(get_db)):
    memberships = db.query(Membership).filter(Membership.user_id == ctx.user.id).all()
    return {
        "user": {
            "id": ctx.user.id,
            "email": ctx.user.email,
            "full_name": ctx.user.full_name,
            "mfa_enabled": ctx.user.mfa_enabled,
            "is_platform_operator": ctx.user.is_platform_operator,
        },
        "organization": {
            "id": ctx.organization.id,
            "name": ctx.organization.name,
            "slug": ctx.organization.slug,
            "allow_external_ai": ctx.organization.allow_external_ai,
            "local_only_ai": ctx.organization.local_only_ai,
            "require_dual_approval": ctx.organization.require_dual_approval,
        },
        "role": {"id": ctx.role.id, "name": ctx.role.name, "permissions": ctx.role.permissions},
        "organizations": [
            {"id": m.organization_id, "name": m.organization.name, "role": m.role_id} for m in memberships
        ],
    }


@router.post("/mfa/setup")
def mfa_setup(ctx: AuthContext = Depends(get_auth_context), db: Session = Depends(get_db)):
    secret = generate_totp_secret()
    ctx.user.mfa_secret_encrypted = encrypt_secret(secret)
    ctx.user.mfa_enabled = False
    db.commit()
    issuer = "FROGE-Cyber"
    otpauth_uri = f"otpauth://totp/{issuer}:{ctx.user.email}?secret={secret}&issuer={issuer}"
    return {"secret": secret, "otpauth_uri": otpauth_uri, "enabled": False}


@router.post("/mfa/verify")
def mfa_verify(body: MFAVerifyRequest, ctx: AuthContext = Depends(get_auth_context), db: Session = Depends(get_db)):
    if not ctx.user.mfa_secret_encrypted:
        raise HTTPException(status_code=400, detail="Run /mfa/setup first.")
    secret = decrypt_secret(ctx.user.mfa_secret_encrypted)
    if not verify_totp(secret, body.code):
        raise HTTPException(status_code=400, detail="Invalid TOTP verification code.")
    ctx.user.mfa_enabled = True
    record_audit(
        db,
        "mfa_enabled",
        organization_id=ctx.organization.id,
        actor_user_id=ctx.user.id,
        actor_label=ctx.user.email,
        target_type="user",
        target_id=ctx.user.id,
        detail="TOTP MFA verified and enabled.",
    )
    db.commit()
    return {"ok": True, "mfa_enabled": True}
