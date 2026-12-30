"""Strict validation ensuring connector never accepts executable commands or unsafe configs."""

from __future__ import annotations

from typing import Any
from urllib.parse import urlparse

ALLOWED_POLICY_KEYS = {
    "collect_system_health",
    "collect_auth_logs",
    "collect_audit_events",
    "collect_app_security_logs",
    "log_paths",
    "remote_shell_allowed",
}

FORBIDDEN_KEYS = {"command", "cmd", "exec", "shell", "script", "eval", "powershell", "bash", "payload_exec"}


def validate_backend_url(url: str) -> str:
    cleaned = url.strip().rstrip("/")
    parsed = urlparse(cleaned)
    if parsed.scheme not in {"https", "http"} or not parsed.hostname:
        raise ValueError(f"Invalid backend_url: '{url}'. Must be an absolute http(s) URL.")
    if parsed.username or parsed.password:
        raise ValueError("backend_url must not contain embedded credentials.")
    return cleaned


def validate_telemetry_policy(policy: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(policy, dict):
        raise ValueError("telemetry_policy must be a mapping.")
    for key in policy.keys():
        low = str(key).lower()
        if low in FORBIDDEN_KEYS:
            raise ValueError(f"Rejected forbidden executable policy key: '{key}'.")
        if key not in ALLOWED_POLICY_KEYS:
            raise ValueError(f"Unknown telemetry policy key: '{key}'.")
    if policy.get("remote_shell_allowed") is True:
        raise ValueError("remote_shell_allowed cannot be enabled; connector is read-only defensive telemetry.")
    log_paths = policy.get("log_paths", [])
    if not isinstance(log_paths, list) or not all(isinstance(p, str) for p in log_paths):
        raise ValueError("telemetry_policy.log_paths must be a list of file paths.")
    return {
        "collect_system_health": bool(policy.get("collect_system_health", True)),
        "collect_auth_logs": bool(policy.get("collect_auth_logs", False)),
        "collect_audit_events": bool(policy.get("collect_audit_events", False)),
        "collect_app_security_logs": bool(policy.get("collect_app_security_logs", False)),
        "log_paths": list(log_paths),
        "remote_shell_allowed": False,
    }
