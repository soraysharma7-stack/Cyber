"""Periodic authenticated heartbeat reporter."""

from __future__ import annotations

import platform
from datetime import datetime, timezone
from typing import Any

from src import __version__
from src.authentication import AgentCredentials
from src.config import ConnectorConfig
from src.transport import TransportClient
from src.validation import validate_telemetry_policy


def send_heartbeat(
    config: ConnectorConfig,
    creds: AgentCredentials,
    queue_depth: int,
    collector_status: dict[str, str],
    last_event_delivery_at: str | None = None,
) -> dict[str, Any]:
    client = TransportClient(config)
    payload = {
        "server_id": creds.server_id,
        "connector_version": __version__,
        "os_info": f"{platform.system()} {platform.release()} ({platform.machine()})",
        "collector_status": collector_status,
        "queue_depth": queue_depth,
        "last_event_delivery_at": last_event_delivery_at,
        "service_health": {"status": "ok", "remote_shell_allowed": False},
        "reported_at": datetime.now(timezone.utc).isoformat(),
    }
    resp = client.post(f"/api/v1/agents/{creds.agent_id}/heartbeat", payload, creds=creds)
    # Validate any updated policy returned by the backend (never execute arbitrary payloads)
    if "telemetry_policy" in resp and isinstance(resp["telemetry_policy"], dict):
        resp["telemetry_policy"] = validate_telemetry_policy(resp["telemetry_policy"])
    return resp
