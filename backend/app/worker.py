"""Background worker: event queue processing, heartbeat monitoring, and retention enforcement."""

from __future__ import annotations

import logging
import threading
import time
from datetime import timedelta, timezone

from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import get_session_factory
from app.models import (
    Alert,
    ConnectorAgent,
    Notification,
    Organization,
    RawEvent,
    Server,
    ServerActivity,
    ServerHealthRecord,
    utcnow,
)
from app.notifications import hub
from app.pipeline import drain_pending_queue

logger = logging.getLogger("froge.worker")


def _as_utc(dt):
    if dt is None:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def evaluate_server_heartbeats(db: Session) -> dict[str, int]:
    """Update real connection & health statuses from heartbeat timestamps."""
    now = utcnow()
    servers = db.query(Server).filter(Server.connection_status != "Revoked").all()
    changed = 0
    offline_alerts = 0
    for srv in servers:
        org = db.get(Organization, srv.organization_id)
        if not org:
            continue
        warn_s = org.heartbeat_warning_seconds or 75
        timeout_s = org.heartbeat_timeout_seconds or 120
        last_hb = _as_utc(srv.last_heartbeat_at)
        old_conn = srv.connection_status
        old_health = srv.health_status

        if last_hb is None:
            continue

        age = (now - last_hb).total_seconds()
        if age <= warn_s:
            srv.connection_status = "Connected"
            srv.health_status = "Healthy"
        elif age <= timeout_s:
            srv.connection_status = "Degraded"
            srv.health_status = "Warning"
        else:
            srv.connection_status = "Disconnected"
            srv.health_status = "Critical"

        if srv.connection_status != old_conn or srv.health_status != old_health:
            changed += 1
            reason = f"Heartbeat age is {int(age)}s (warn={warn_s}s, timeout={timeout_s}s)."
            db.add(
                ServerHealthRecord(
                    organization_id=srv.organization_id,
                    server_id=srv.id,
                    health_status=srv.health_status,
                    connection_status=srv.connection_status,
                    reason=reason,
                    metrics={"heartbeat_age_seconds": round(age, 1)},
                )
            )
            db.add(
                ServerActivity(
                    organization_id=srv.organization_id,
                    server_id=srv.id,
                    event_type="heartbeat_state_change",
                    severity="warning" if srv.connection_status == "Degraded" else ("critical" if srv.connection_status == "Disconnected" else "info"),
                    message=f"Server transitioned {old_conn} → {srv.connection_status}: {reason}",
                )
            )
            agent = (
                db.query(ConnectorAgent)
                .filter(ConnectorAgent.server_id == srv.id, ConnectorAgent.revoked_at.is_(None))
                .first()
            )
            if agent:
                agent.status = srv.connection_status

            if srv.connection_status == "Disconnected" and old_conn != "Disconnected":
                alert = Alert(
                    organization_id=srv.organization_id,
                    server_id=srv.id,
                    title=f"Monitored server offline: {srv.name}",
                    reason=reason,
                    severity="high",
                    status="open",
                    source="heartbeat_monitor",
                    evidence={"server_id": srv.id, "last_heartbeat_at": last_hb.isoformat(), "age_seconds": round(age, 1)},
                )
                db.add(alert)
                db.add(
                    Notification(
                        organization_id=srv.organization_id,
                        severity="high",
                        title="Server Disconnected",
                        message=f"{srv.name} missed heartbeat threshold ({int(age)}s).",
                    )
                )
                offline_alerts += 1

            hub.publish_sync(
                srv.organization_id,
                "server_status_changed",
                {"server_id": srv.id, "connection_status": srv.connection_status, "health_status": srv.health_status},
            )
    if changed:
        db.commit()
    return {"checked": len(servers), "changed": changed, "offline_alerts": offline_alerts}


def enforce_retention(db: Session) -> dict[str, int]:
    deleted_raw = 0
    for org in db.query(Organization).all():
        cutoff = utcnow() - timedelta(days=max(1, org.event_retention_days or 90))
        res = (
            db.query(RawEvent)
            .filter(RawEvent.organization_id == org.id, RawEvent.ingested_at < cutoff)
            .delete(synchronize_session=False)
        )
        deleted_raw += res
    if deleted_raw:
        db.commit()
    return {"deleted_raw_events": deleted_raw}


class BackgroundWorker:
    def __init__(self) -> None:
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.last_tick_at = None
        self.running = False
        self.processed_total = 0

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="froge-worker", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=3)
        self.running = False

    def _run(self) -> None:
        settings = get_settings()
        self.running = True
        last_hb_check = 0.0
        last_retention = 0.0
        while not self._stop.is_set():
            try:
                SessionLocal = get_session_factory()
                with SessionLocal() as db:
                    q_res = drain_pending_queue(db, batch_size=settings.event_queue_batch_size)
                    self.processed_total += q_res["processed"]
                    now_m = time.monotonic()
                    if now_m - last_hb_check >= settings.heartbeat_monitor_interval_seconds:
                        evaluate_server_heartbeats(db)
                        last_hb_check = now_m
                    if now_m - last_retention >= 3600:
                        enforce_retention(db)
                        last_retention = now_m
                    self.last_tick_at = utcnow().isoformat()
            except Exception as exc:
                logger.warning("Background worker cycle failed: %s", exc)
            self._stop.wait(timeout=max(1, settings.worker_poll_interval_seconds))
        self.running = False


worker = BackgroundWorker()


if __name__ == "__main__":
    from app.database import init_db
    init_db()
    logging.basicConfig(level=logging.INFO)
    logger.info("Starting standalone FROGÉ Cyber background worker...")
    worker._run()
