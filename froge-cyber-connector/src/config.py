"""Configuration loader and strict validator."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from src.validation import validate_backend_url, validate_telemetry_policy


@dataclass
class ConnectorConfig:
    backend_url: str
    organization_id: str
    verify_tls: bool = True
    ca_bundle_path: str = ""
    state_dir: str = "./connector-state"
    heartbeat_interval_seconds: int = 30
    flush_interval_seconds: int = 15
    max_buffer_events: int = 10_000
    telemetry_policy: dict[str, Any] = field(
        default_factory=lambda: {
            "collect_system_health": True,
            "collect_auth_logs": False,
            "collect_audit_events": False,
            "collect_app_security_logs": False,
            "log_paths": [],
        }
    )

    @property
    def state_path(self) -> Path:
        p = Path(self.state_dir)
        p.mkdir(parents=True, exist_ok=True)
        return p


def load_config(path: str | Path) -> ConnectorConfig:
    raw = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    backend_url = validate_backend_url(str(raw.get("backend_url", "")))
    org_id = str(raw.get("organization_id", "")).strip()
    if not org_id:
        raise ValueError("organization_id is required.")
    policy = validate_telemetry_policy(raw.get("telemetry_policy") or {})
    return ConnectorConfig(
        backend_url=backend_url,
        organization_id=org_id,
        verify_tls=bool(raw.get("verify_tls", True)),
        ca_bundle_path=str(raw.get("ca_bundle_path", "")).strip(),
        state_dir=str(raw.get("state_dir", "./connector-state")).strip(),
        heartbeat_interval_seconds=max(10, int(raw.get("heartbeat_interval_seconds", 30))),
        flush_interval_seconds=max(5, int(raw.get("flush_interval_seconds", 15))),
        max_buffer_events=max(100, int(raw.get("max_buffer_events", 10_000))),
        telemetry_policy=policy,
    )
