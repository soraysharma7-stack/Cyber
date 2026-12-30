"""CLI entrypoint for FROGÉ Cyber Connector (enroll, run, status, diagnostics, uninstall)."""

from __future__ import annotations

import argparse
import json
import shutil
import sys
import time
from datetime import datetime, timezone

from src import __version__
from src.authentication import load_credentials
from src.config import load_config
from src.enrollment import enroll
from src.event_queue import OfflineEventQueue
from src.heartbeat import send_heartbeat
from src.logging_setup import configure_logging
from src.telemetry import collect_system_health_event, collect_tail_log_events
from src.transport import TransportClient


def cmd_enroll(args: argparse.Namespace) -> int:
    logger = configure_logging()
    config = load_config(args.config)
    creds = enroll(config, args.token)
    logger.info("Enrollment complete: agent_id=%s server_id=%s", creds.agent_id, creds.server_id)
    logger.info("Device certificate serial=%s expires=%s", creds.certificate_serial, creds.certificate_expires_at)
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    logger = configure_logging()
    config = load_config(args.config)
    creds = load_credentials(config.state_path)
    if not creds:
        logger.error("Connector is not enrolled. Run: python -m src.main enroll --config %s --token <TOKEN>", args.config)
        return 1
    queue = OfflineEventQueue(config.state_path, max_events=config.max_buffer_events)
    client = TransportClient(config)
    last_hb = 0.0
    last_flush = 0.0
    last_delivery: str | None = None
    policy = dict(config.telemetry_policy)
    logger.info("FROGÉ Cyber Connector v%s started for server %s (read-only telemetry).", __version__, creds.server_id)

    while True:
        now = time.monotonic()
        if now - last_hb >= config.heartbeat_interval_seconds:
            try:
                status = {
                    "system_health": "active" if policy.get("collect_system_health") else "disabled",
                    "log_collector": "active" if policy.get("log_paths") else "idle",
                }
                resp = send_heartbeat(config, creds, queue.size(), status, last_delivery)
                if "telemetry_policy" in resp:
                    policy = resp["telemetry_policy"]
                logger.info("Heartbeat acknowledged (status=%s, buffered=%d).", resp.get("connection_status"), queue.size())
            except Exception as exc:
                logger.warning("Heartbeat failed (will retry): %s", exc)
            last_hb = now

        if now - last_flush >= config.flush_interval_seconds:
            if policy.get("collect_system_health"):
                queue.enqueue(collect_system_health_event())
            if policy.get("log_paths"):
                for evt in collect_tail_log_events(policy["log_paths"]):
                    queue.enqueue(evt)
            batch = queue.peek_batch(limit=50)
            if batch:
                ids = [item[0] for item in batch]
                events = [item[1] for item in batch]
                try:
                    resp = client.post("/api/v1/events/ingest", {"events": events}, creds=creds)
                    queue.delete_ids(ids)
                    last_delivery = datetime.now(timezone.utc).isoformat()
                    logger.info("Delivered %d event(s) (duplicates=%s).", len(events), resp.get("duplicates", 0))
                except Exception as exc:
                    logger.warning("Event delivery failed; %d event(s) remain encrypted in offline buffer: %s", queue.size(), exc)
            last_flush = now

        if args.once:
            return 0
        time.sleep(2)


def cmd_status(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    creds = load_credentials(config.state_path)
    queue = OfflineEventQueue(config.state_path, max_events=config.max_buffer_events)
    print(
        json.dumps(
            {
                "version": __version__,
                "enrolled": creds is not None,
                "agent_id": creds.agent_id if creds else None,
                "server_id": creds.server_id if creds else None,
                "backend_url": config.backend_url,
                "buffered_events": queue.size(),
                "remote_shell_allowed": False,
            },
            indent=2,
        )
    )
    return 0


def cmd_diagnostics(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    client = TransportClient(config)
    try:
        health = client.get("/api/v1/health")
        print(json.dumps({"backend_reachable": True, "health": health}, indent=2))
        return 0
    except Exception as exc:
        print(json.dumps({"backend_reachable": False, "error": str(exc)}, indent=2))
        return 1


def cmd_uninstall(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    if config.state_path.exists():
        shutil.rmtree(config.state_path)
    print("Connector local credentials and offline buffer removed cleanly.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="FROGÉ Cyber defensive telemetry connector")
    sub = parser.add_subparsers(dest="command", required=True)

    for name in ("enroll", "run", "status", "diagnostics", "uninstall"):
        p = sub.add_parser(name)
        p.add_argument("--config", default="config.yaml", help="Path to connector YAML config")
        if name == "enroll":
            p.add_argument("--token", required=True, help="Single-use enrollment token from Server Manager")
        if name == "run":
            p.add_argument("--once", action="store_true", help="Run one heartbeat+flush cycle and exit")

    args = parser.parse_args()
    dispatch = {
        "enroll": cmd_enroll,
        "run": cmd_run,
        "status": cmd_status,
        "diagnostics": cmd_diagnostics,
        "uninstall": cmd_uninstall,
    }
    return dispatch[args.command](args)


if __name__ == "__main__":
    sys.exit(main())
