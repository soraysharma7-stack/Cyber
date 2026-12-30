"""Idempotent bootstrap seeding for RBAC roles, built-in detection rules, and optional owner account.

Does NOT insert fake production servers, fake alerts, or fake telemetry.
"""

from __future__ import annotations

import logging
import re

from sqlalchemy.orm import Session

from app.audit import record_audit
from app.config import get_settings
from app.detections import BUILTIN_RULES
from app.models import DetectionRule, Membership, Organization, RedactionPolicy, Role, ServerGroup, User
from app.privacy import DEFAULT_CATEGORIES
from app.security import ROLE_DEFINITIONS, hash_password

logger = logging.getLogger("froge.seed")


def _slugify(name: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
    return slug or "default-org"


def seed_roles(db: Session) -> None:
    for role_id, (name, desc, perms) in ROLE_DEFINITIONS.items():
        existing = db.get(Role, role_id)
        if not existing:
            db.add(Role(id=role_id, name=name, description=desc, permissions=perms))
        else:
            existing.permissions = perms
            existing.description = desc
    db.flush()


def seed_builtin_rules(db: Session) -> None:
    for r in BUILTIN_RULES:
        exists = (
            db.query(DetectionRule)
            .filter(DetectionRule.organization_id.is_(None), DetectionRule.rule_key == r["rule_key"])
            .first()
        )
        if not exists:
            db.add(DetectionRule(organization_id=None, **r))
    db.flush()


def ensure_org_defaults(db: Session, org: Organization) -> None:
    default_groups = [
        ("Production", "Critical customer-facing production servers", "production"),
        ("Development", "Development and engineering systems", "development"),
        ("Testing", "Staging and QA systems", "testing"),
        ("Cloud", "Authorized cloud environments and workloads", "cloud"),
        ("Internal Infrastructure", "Internal corp and on-premises infrastructure", "internal"),
    ]
    for gname, gdesc, genv in default_groups:
        exists = (
            db.query(ServerGroup)
            .filter(ServerGroup.organization_id == org.id, ServerGroup.name == gname)
            .first()
        )
        if not exists:
            db.add(ServerGroup(organization_id=org.id, name=gname, description=gdesc, environment=genv))

    has_policy = db.query(RedactionPolicy).filter(RedactionPolicy.organization_id == org.id).first()
    if not has_policy:
        db.add(
            RedactionPolicy(
                organization_id=org.id,
                name="Default Enterprise Privacy Policy",
                enabled=True,
                categories=list(DEFAULT_CATEGORIES),
                custom_patterns=[],
                apply_to_ingestion=True,
                apply_to_external_ai=True,
            )
        )
    db.flush()


def bootstrap_database(db: Session) -> None:
    settings = get_settings()
    seed_roles(db)
    seed_builtin_rules(db)

    # Create initial owner ONLY if explicitly supplied via BOOTSTRAP_ADMIN_PASSWORD and zero users exist
    if db.query(User).count() == 0 and settings.bootstrap_admin_password:
        org = Organization(
            name=settings.bootstrap_org_name,
            slug=_slugify(settings.bootstrap_org_name),
            heartbeat_interval_seconds=settings.connector_heartbeat_interval_seconds,
            heartbeat_warning_seconds=settings.connector_heartbeat_warning_seconds,
            heartbeat_timeout_seconds=settings.connector_heartbeat_timeout_seconds,
        )
        db.add(org)
        db.flush()
        ensure_org_defaults(db, org)
        user = User(
            email=settings.bootstrap_admin_email.lower().strip(),
            full_name=settings.bootstrap_admin_name,
            password_hash=hash_password(settings.bootstrap_admin_password),
            is_platform_operator=True,
        )
        db.add(user)
        db.flush()
        db.add(Membership(user_id=user.id, organization_id=org.id, role_id="owner"))
        record_audit(
            db,
            "bootstrap_owner_created",
            organization_id=org.id,
            actor_user_id=user.id,
            actor_label=user.email,
            target_type="organization",
            target_id=org.id,
            detail="Initial organization and owner bootstrapped from environment configuration.",
        )
        logger.info("Bootstrapped initial owner account %s for org %s", user.email, org.name)
    db.commit()
