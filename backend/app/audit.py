"""Append-oriented SHA-256 hash-chained audit logging."""

from __future__ import annotations

from sqlalchemy.orm import Session

from app.models import AuditLog, utcnow
from app.security import sha256_hex


def _chain_payload(
    created_at_iso: str,
    org_id: str | None,
    actor_label: str,
    action: str,
    target_type: str,
    target_id: str,
    result: str,
    detail: str,
    previous_hash: str,
) -> str:
    return f"v1|{created_at_iso}|{org_id or ''}|{actor_label}|{action}|{target_type}|{target_id}|{result}|{detail}|{previous_hash}"


def _canonical_ts(dt) -> str:
    from datetime import timezone
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def record_audit(
    db: Session,
    action: str,
    *,
    organization_id: str | None = None,
    actor_user_id: str | None = None,
    actor_label: str = "system",
    target_type: str = "",
    target_id: str = "",
    result: str = "success",
    detail: str = "",
    request_id: str = "",
) -> AuditLog:
    last = db.query(AuditLog).order_by(AuditLog.id.desc()).first()
    previous_hash = last.event_hash if last else "GENESIS"
    now = utcnow()
    # Strip any accidental newline or huge payload
    safe_detail = str(detail or "")[:1000]
    safe_target_id = str(target_id or "")
    safe_target_type = str(target_type or "")
    event_hash = sha256_hex(
        _chain_payload(
            _canonical_ts(now), organization_id, actor_label, action, safe_target_type, safe_target_id, result, safe_detail, previous_hash
        )
    )
    entry = AuditLog(
        organization_id=organization_id,
        actor_user_id=actor_user_id,
        actor_label=actor_label,
        action=action,
        target_type=safe_target_type,
        target_id=safe_target_id,
        result=result,
        detail=safe_detail,
        request_id=request_id,
        previous_hash=previous_hash,
        event_hash=event_hash,
        created_at=now,
    )
    db.add(entry)
    db.flush()
    return entry


def verify_audit_chain(db: Session, limit: int = 5000) -> dict:
    rows = db.query(AuditLog).order_by(AuditLog.id.asc()).limit(limit).all()
    prev = "GENESIS"
    for row in rows:
        expected = sha256_hex(
            _chain_payload(
                _canonical_ts(row.created_at),
                row.organization_id,
                row.actor_label,
                row.action,
                row.target_type,
                row.target_id,
                row.result,
                row.detail,
                prev,
            )
        )
        if row.previous_hash != prev or row.event_hash != expected:
            return {"valid": False, "checked": len(rows), "broken_at_id": row.id, "head_hash": prev}
        prev = row.event_hash
    return {"valid": True, "checked": len(rows), "broken_at_id": None, "head_hash": prev}
