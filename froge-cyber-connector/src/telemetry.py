"""Read-only defensive telemetry collectors (no shell execution, configurable policy)."""

from __future__ import annotations

import os
import platform
import socket
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def collect_system_health_event() -> dict[str, Any]:
    load_avg = None
    if hasattr(os, "getloadavg"):
        try:
            load_avg = [round(x, 2) for x in os.getloadavg()]
        except OSError:
            load_avg = None
    return {
        "event_id": f"sys_{uuid.uuid4().hex[:16]}",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source": "froge_connector",
        "event_type": "system_health",
        "severity": "info",
        "category": "health",
        "target": socket.gethostname(),
        "message": f"Host health snapshot: {platform.system()} {platform.release()}",
        "attributes": {
            "os": platform.system(),
            "release": platform.release(),
            "machine": platform.machine(),
            "load_avg": load_avg,
        },
    }


def collect_tail_log_events(log_paths: list[str], max_lines_per_file: int = 20) -> list[dict[str, Any]]:
    """Read tail lines of explicitly authorized local log files (read-only)."""
    events: list[dict[str, Any]] = []
    for raw_path in log_paths:
        p = Path(raw_path)
        if not p.is_file():
            continue
        try:
            lines = p.read_text(encoding="utf-8", errors="ignore").splitlines()[-max_lines_per_file:]
        except OSError:
            continue
        for line in lines:
            if not line.strip():
                continue
            low = line.lower()
            event_type = "auth_failure" if ("failed password" in low or "authentication failure" in low) else "app_log"
            severity = "medium" if event_type == "auth_failure" else "info"
            events.append(
                {
                    "event_id": f"log_{uuid.uuid4().hex[:16]}",
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "source": f"log:{p.name}",
                    "event_type": event_type,
                    "severity": severity,
                    "category": "auth" if event_type == "auth_failure" else "log",
                    "target": socket.gethostname(),
                    "message": line[:2000],
                }
            )
    return events
