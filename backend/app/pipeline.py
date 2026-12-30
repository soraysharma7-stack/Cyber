"""Reliable event ingestion pipeline with durable queue abstraction, dedupe, redaction, and DLQ."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Protocol

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.config import get_settings
from app.detections import evaluate_event_against_rules
from app.models import (
    EventQueueItem,
    NormalizedEvent,
    Organization,
    RawEvent,
    RedactionPolicy,
    Server,
    UsageRecord,
    utcnow,
)
from app.notifications import hub
from app.privacy import DEFAULT_CATEGORIES, redact_object, redact_text
from app.security import sha256_hex


class QueueBackend(Protocol):
    def enqueue(self, db: Session, org_id: str, event_id: str, payload: dict[str, Any]) -> EventQueueItem: ...


class DatabaseQueueBackend:
    """Durable SQL-backed event queue (PostgreSQL/SQLite compatible, swap-ready for Redis/RabbitMQ)."""

    def enqueue(self, db: Session, org_id: str, event_id: str, payload: dict[str, Any]) -> EventQueueItem:
        item = EventQueueItem(
            organization_id=org_id,
            event_id=event_id,
            payload=payload,
            status="pending",
            attempts=0,
            next_attempt_at=utcnow(),
        )
        db.add(item)
        db.flush()
        return item


queue_backend: QueueBackend = DatabaseQueueBackend()


def _parse_timestamp(raw: Any) -> datetime:
    if isinstance(raw, datetime):
        return raw if raw.tzinfo else raw.replace(tzinfo=timezone.utc)
    if isinstance(raw, str) and raw.strip():
        candidate = raw.strip().replace("Z", "+00:00")
        try:
            dt = datetime.fromisoformat(candidate)
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    return utcnow()


def _org_redaction_settings(db: Session, org_id: str, *, for_external_ai: bool = False) -> tuple[list[str], list[str]]:
    policies = db.query(RedactionPolicy).filter(RedactionPolicy.organization_id == org_id, RedactionPolicy.enabled.is_(True)).all()
    if not policies:
        return list(DEFAULT_CATEGORIES), []
    cats: set[str] = set()
    custom: list[str] = []
    for p in policies:
        if for_external_ai and not p.apply_to_external_ai:
            continue
        if not for_external_ai and not p.apply_to_ingestion:
            continue
        cats.update(p.categories or [])
        custom.extend(p.custom_patterns or [])
    return sorted(cats), custom


def ingest_event(
    db: Session,
    *,
    organization: Organization,
    payload: dict[str, Any],
    server_id: str | None = None,
    agent_id: str | None = None,
    process_immediately: bool = False,
) -> dict[str, Any]:
    # Enforce daily org event limit (backpressure protection)
    day_start = utcnow().replace(hour=0, minute=0, second=0, microsecond=0)
    today_count = (
        db.query(RawEvent)
        .filter(RawEvent.organization_id == organization.id, RawEvent.ingested_at >= day_start)
        .count()
    )
    if today_count >= organization.daily_event_limit:
        return {"accepted": False, "duplicate": False, "reason": "Organization daily event limit reached."}

    event_ts = _parse_timestamp(payload.get("timestamp") or payload.get("event_timestamp"))
    # Reject wildly future timestamps (> 24h skew)
    if event_ts > utcnow() + timedelta(hours=24):
        event_ts = utcnow()

    source = str(payload.get("source") or "api_ingest")[:120]
    event_type = str(payload.get("event_type") or "telemetry")[:100].lower()
    raw_id = str(payload.get("event_id") or "").strip()
    if raw_id:
        dedupe_key = sha256_hex(f"{organization.id}|{server_id or ''}|{source}|{event_type}|{raw_id}")
    else:
        dedupe_key = sha256_hex(
            f"{organization.id}|{server_id or ''}|{source}|{event_type}|{payload.get('message','')}|{event_ts.isoformat()}"
        )

    existing = (
        db.query(RawEvent)
        .filter(RawEvent.organization_id == organization.id, RawEvent.dedupe_key == dedupe_key)
        .first()
    )
    if existing:
        return {"accepted": True, "duplicate": True, "raw_event_id": existing.id, "alerts_created": 0}

    cats, custom = _org_redaction_settings(db, organization.id, for_external_ai=False)
    redacted_payload, redaction_hits = redact_object(payload, categories=cats, custom_patterns=custom)

    raw_event = RawEvent(
        organization_id=organization.id,
        server_id=server_id,
        source=source,
        dedupe_key=dedupe_key,
        payload=redacted_payload,
        redacted=True,
        event_timestamp=event_ts,
    )
    db.add(raw_event)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        return {"accepted": True, "duplicate": True, "raw_event_id": None, "alerts_created": 0}

    job_payload = {
        "raw_event_id": raw_event.id,
        "server_id": server_id,
        "agent_id": agent_id,
        "source": source,
        "event_type": event_type,
        "severity": str(payload.get("severity") or "low").lower(),
        "category": str(payload.get("category") or "telemetry")[:60],
        "actor": str(redacted_payload.get("actor") or "")[:180],
        "source_ip": str(redacted_payload.get("source_ip") or "")[:64],
        "target": str(redacted_payload.get("target") or "")[:255],
        "message": str(redacted_payload.get("message") or ""),
        "attributes": redacted_payload.get("attributes") if isinstance(redacted_payload.get("attributes"), dict) else {},
        "redaction_categories": redaction_hits,
        "event_timestamp": event_ts.isoformat(),
    }
    job = queue_backend.enqueue(db, organization.id, raw_event.id, job_payload)

    if server_id:
        srv = db.get(Server, server_id)
        if srv and srv.organization_id == organization.id:
            srv.events_received = (srv.events_received or 0) + 1
            srv.last_sync_at = utcnow()
            srv.ingestion_status = "active"

    db.add(UsageRecord(organization_id=organization.id, metric_name="events_ingested", metric_value=1, unit="event"))
    db.commit()

    alerts_created = 0
    if process_immediately:
        result = process_queue_job(db, job.id)
        alerts_created = result.get("alerts_created", 0)

    hub.publish_sync(
        organization.id,
        "event_ingested",
        {"raw_event_id": raw_event.id, "server_id": server_id, "event_type": event_type, "alerts_created": alerts_created},
    )
    return {
        "accepted": True,
        "duplicate": False,
        "raw_event_id": raw_event.id,
        "queue_job_id": job.id,
        "redaction_categories": redaction_hits,
        "alerts_created": alerts_created,
    }


def process_queue_job(db: Session, job_id: str) -> dict[str, Any]:
    settings = get_settings()
    job = db.get(EventQueueItem, job_id)
    if not job or job.status not in {"pending", "processing"}:
        return {"processed": False, "alerts_created": 0}
    job.status = "processing"
    job.attempts += 1
    db.flush()
    try:
        p = job.payload
        norm_msg, extra_hits = redact_text(str(p.get("message") or ""))
        sev = str(p.get("severity") or "low").lower()
        if sev not in {"info", "low", "medium", "high", "critical"}:
            sev = "low"
        event = NormalizedEvent(
            organization_id=job.organization_id,
            raw_event_id=p.get("raw_event_id"),
            server_id=p.get("server_id"),
            agent_id=p.get("agent_id"),
            source=str(p.get("source") or "api_ingest"),
            event_type=str(p.get("event_type") or "telemetry"),
            severity=sev,
            category=str(p.get("category") or "telemetry"),
            actor=str(p.get("actor") or ""),
            source_ip=str(p.get("source_ip") or ""),
            target=str(p.get("target") or ""),
            message=norm_msg,
            attributes=p.get("attributes") if isinstance(p.get("attributes"), dict) else {},
            redaction_categories=sorted(set((p.get("redaction_categories") or []) + extra_hits)),
            event_timestamp=_parse_timestamp(p.get("event_timestamp")),
        )
        db.add(event)
        db.flush()
        alerts = evaluate_event_against_rules(db, event)
        job.status = "done"
        job.processed_at = utcnow()
        job.last_error = ""
        db.commit()

        for alert in alerts:
            hub.publish_sync(
                job.organization_id,
                "alert_created",
                {"id": alert.id, "title": alert.title, "severity": alert.severity, "incident_id": alert.incident_id},
            )
        return {"processed": True, "normalized_event_id": event.id, "alerts_created": len(alerts)}
    except Exception as exc:
        job.last_error = str(exc)[:500]
        if job.attempts >= settings.event_queue_max_retries:
            job.status = "dead_letter"
        else:
            job.status = "pending"
            job.next_attempt_at = utcnow() + timedelta(seconds=min(60, 2 ** job.attempts))
        db.commit()
        return {"processed": False, "error": job.last_error, "alerts_created": 0}


def drain_pending_queue(db: Session, batch_size: int = 50) -> dict[str, int]:
    now = utcnow()
    jobs = (
        db.query(EventQueueItem)
        .filter(EventQueueItem.status == "pending", EventQueueItem.next_attempt_at <= now)
        .order_by(EventQueueItem.created_at.asc())
        .limit(batch_size)
        .all()
    )
    processed = 0
    failed = 0
    alerts = 0
    for job in jobs:
        res = process_queue_job(db, job.id)
        if res.get("processed"):
            processed += 1
            alerts += res.get("alerts_created", 0)
        else:
            failed += 1
    return {"processed": processed, "failed": failed, "alerts_created": alerts}
