"""Tests for FROGÉ Cyber Connector validation, encrypted offline queue, and telemetry."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

CONNECTOR_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(CONNECTOR_ROOT))

from src.event_queue import OfflineEventQueue
from src.telemetry import collect_system_health_event
from src.validation import validate_backend_url, validate_telemetry_policy


def test_rejects_executable_policy_keys():
    with pytest.raises(ValueError):
        validate_telemetry_policy({"command": "whoami"})
    with pytest.raises(ValueError):
        validate_telemetry_policy({"remote_shell_allowed": True})
    with pytest.raises(ValueError):
        validate_telemetry_policy({"shell": "/bin/sh"})


def test_accepts_safe_telemetry_policy():
    policy = validate_telemetry_policy({"collect_system_health": True, "collect_auth_logs": True})
    assert policy["remote_shell_allowed"] is False
    assert policy["collect_system_health"] is True


def test_rejects_credentials_in_backend_url():
    with pytest.raises(ValueError):
        validate_backend_url("https://user:pass@froge.example.com")
    assert validate_backend_url("https://froge.example.com/") == "https://froge.example.com"


def test_encrypted_offline_queue_deduplicates_and_persists(tmp_path: Path):
    q = OfflineEventQueue(tmp_path, max_events=50)
    evt = collect_system_health_event()
    assert q.enqueue(evt) is True
    assert q.enqueue(evt) is False  # Duplicate rejected
    assert q.size() == 1

    # Raw sqlite bytes must not contain plaintext event message
    raw_db = (tmp_path / "buffer.sqlite3").read_bytes()
    assert b"Host health snapshot" not in raw_db

    batch = q.peek_batch(10)
    assert len(batch) == 1
    assert batch[0][1]["event_type"] == "system_health"
    q.delete_ids([batch[0][0]])
    assert q.size() == 0
