"""Comprehensive backend integration & security test suite for FROGÉ CYBER."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import sys
from datetime import timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

BACKEND_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND_ROOT))

# Configure isolated temp test environment before importing app
os.environ["APP_ENV"] = "development"
os.environ["ENABLE_EMBEDDED_WORKER"] = "false"

from app.config import get_settings
from app.database import configure_database, get_session_factory, init_db
from app.main import create_app
from app.models import EnrollmentToken, Server, utcnow
from app.privacy import redact_text
from app.security import sha256_hex
from app.worker import evaluate_server_heartbeats


@pytest.fixture()
def client(tmp_path: Path):
    db_file = tmp_path / "test_froge.db"
    os.environ["DATABASE_URL"] = f"sqlite:///{db_file.as_posix()}"
    os.environ["BACKUP_DIR"] = str(tmp_path / "backups")
    os.environ["EVIDENCE_DIR"] = str(tmp_path / "evidence")
    get_settings.cache_clear()
    configure_database(os.environ["DATABASE_URL"])
    init_db()
    app = create_app()
    with TestClient(app) as c:
        yield c


def _bootstrap_owner(client: TestClient, org_name="Org Alpha", email="owner@alpha.test", password="StrongPassword!123"):
    r = client.post(
        "/api/v1/auth/bootstrap",
        json={"organization_name": org_name, "full_name": "Alpha Owner", "email": email, "password": password},
    )
    assert r.status_code == 201, r.text
    return r.json()


def _auth_headers(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def test_full_security_operations_lifecycle(client: TestClient):
    # 1. Bootstrap & Login
    boot = _bootstrap_owner(client)
    owner_token = boot["access_token"]
    org_id = boot["organization"]["id"]
    hdr = _auth_headers(owner_token)

    # Wrong password rejected
    bad_login = client.post("/api/v1/auth/login", json={"email": "owner@alpha.test", "password": "wrong"})
    assert bad_login.status_code == 401

    # Add a second authorized responder (for dual approval)
    resp_mem = client.post(
        f"/api/v1/organizations/{org_id}/members",
        headers=hdr,
        json={
            "email": "responder@alpha.test",
            "full_name": "Incident Responder",
            "role_id": "incident_responder",
            "temporary_password": "ResponderPassword!123",
        },
    )
    assert resp_mem.status_code == 201, resp_mem.text
    resp_login = client.post(
        "/api/v1/auth/login", json={"email": "responder@alpha.test", "password": "ResponderPassword!123"}
    )
    assert resp_login.status_code == 200
    responder_hdr = _auth_headers(resp_login.json()["access_token"])

    # 2. Create second org for tenant isolation check
    org_b = client.post("/api/v1/organizations", headers=hdr, json={"name": "Org Beta"}).json()
    cross_org = client.get(f"/api/v1/organizations/{org_b['id']}", headers=hdr)
    assert cross_org.status_code == 403

    # 3. Enrollment: server starts as Awaiting Enrollment (NEVER Connected!)
    enr_res = client.post(
        "/api/v1/enrollment/create",
        headers=hdr,
        json={"name": "prod-linux-01", "environment": "production", "operating_system": "linux"},
    )
    assert enr_res.status_code == 201, enr_res.text
    enr = enr_res.json()
    server_id = enr["server_id"]

    srv_before = client.get(f"/api/v1/servers/{server_id}", headers=hdr).json()
    assert srv_before["connection_status"] == "Awaiting Enrollment"

    # Cross-org enrollment rejected
    cross_enr = client.post(
        "/api/v1/enrollment/complete",
        json={"enrollment_token": enr["enrollment_token"], "organization_id": org_b["id"]},
    )
    assert cross_enr.status_code == 403

    # Complete valid enrollment
    comp = client.post(
        "/api/v1/enrollment/complete",
        json={
            "enrollment_token": enr["enrollment_token"],
            "organization_id": org_id,
            "hostname": "prod-linux-01.local",
            "os_version": "Ubuntu 24.04",
            "connector_version": "1.0.0",
        },
    )
    assert comp.status_code == 201, comp.text
    agent_data = comp.json()
    assert agent_data["status"] == "Connecting"
    assert "BEGIN CERTIFICATE" in agent_data["certificate_pem"]

    # Reuse of single-use enrollment token MUST fail
    reuse = client.post(
        "/api/v1/enrollment/complete",
        json={"enrollment_token": enr["enrollment_token"], "organization_id": org_id},
    )
    assert reuse.status_code == 409

    # 4. Authenticated heartbeat transitions server -> Connected
    agent_hdr = {
        "X-Froge-Agent-ID": agent_data["agent_id"],
        "X-Froge-Agent-Secret": agent_data["api_secret"],
        "X-Froge-Org-ID": org_id,
    }
    hb = client.post(
        f"/api/v1/agents/{agent_data['agent_id']}/heartbeat",
        headers=agent_hdr,
        json={"server_id": server_id, "connector_version": "1.0.0", "os_info": "Ubuntu 24.04", "queue_depth": 0},
    )
    assert hb.status_code == 200
    assert hb.json()["connection_status"] == "Connected"

    # 5. Event ingestion with deduplication, redaction & critical detection -> auto-incident
    evt_payload = {
        "events": [
            {
                "event_id": "evt-malware-001",
                "source": "crowdstrike",
                "event_type": "malware_detected",
                "severity": "critical",
                "actor": "alice@alpha.test",
                "source_ip": "203.0.113.10",
                "target": "prod-linux-01",
                "message": "Detected suspicious binary with api_key=sk-1234567890abcdef123456",
            }
        ],
        "process_immediately": True,
    }
    ing1 = client.post("/api/v1/events/ingest", headers=agent_hdr, json=evt_payload)
    assert ing1.status_code == 202, ing1.text
    assert ing1.json()["accepted"] == 1
    assert ing1.json()["alerts_created"] >= 1

    # Duplicate event prevented
    ing2 = client.post("/api/v1/events/ingest", headers=agent_hdr, json=evt_payload)
    assert ing2.json()["duplicates"] == 1

    # Confirm secret was redacted before storage
    evts = client.get("/api/v1/events", headers=hdr).json()["items"]
    assert len(evts) == 1
    assert "sk-1234567890abcdef123456" not in evts[0]["message"]
    assert "alice@alpha.test" not in evts[0]["message"]

    # Confirm alert & auto-correlated incident created
    alerts = client.get("/api/v1/alerts", headers=hdr).json()["items"]
    assert len(alerts) >= 1
    incidents = client.get("/api/v1/incidents", headers=hdr).json()["items"]
    assert len(incidents) >= 1
    inc_id = incidents[0]["id"]

    # 6. Human Approval Workflow: block self-approval, block unapproved execution, approve via responder, block replay
    ap_res = client.post(
        "/api/v1/approvals",
        headers=hdr,
        json={
            "action_type": "send_security_notification",
            "target": "prod-linux-01",
            "reason": "Escalate critical malware alert for containment review.",
            "incident_id": inc_id,
            "risk_level": "high",
        },
    )
    assert ap_res.status_code == 201
    ap_id = ap_res.json()["id"]

    # Cannot execute before approval
    unapproved = client.post("/api/v1/response/execute", headers=responder_hdr, json={"approval_id": ap_id})
    assert unapproved.status_code == 403

    # Self-approval blocked under dual approval
    self_ap = client.post(f"/api/v1/approvals/{ap_id}/decide", headers=hdr, json={"decision": "approve"})
    assert self_ap.status_code == 403

    # Second authorized human approves
    ok_ap = client.post(f"/api/v1/approvals/{ap_id}/decide", headers=responder_hdr, json={"decision": "approve"})
    assert ok_ap.status_code == 200
    assert ok_ap.json()["status"] == "approved"

    # Execute approved action
    exec_ok = client.post("/api/v1/response/execute", headers=responder_hdr, json={"approval_id": ap_id})
    assert exec_ok.status_code == 201
    assert exec_ok.json()["status"] == "confirmed"

    # Replay execution rejected
    replay = client.post("/api/v1/response/execute", headers=responder_hdr, json={"approval_id": ap_id})
    assert replay.status_code == 409

    # 7. AI Provider unconfigured returns honest failure (no fake AI response)
    ai_res = client.post(
        "/api/v1/ai/analyze",
        headers=hdr,
        json={"prompt": "Summarize alert", "provider": "openrouter", "alert_id": alerts[0]["id"]},
    )
    assert ai_res.status_code == 200
    assert ai_res.json()["status"] == "failed"

    # 8. Heartbeat expiry detection transitions server -> Disconnected
    with get_session_factory()() as db:
        srv_row = db.get(Server, server_id)
        srv_row.last_heartbeat_at = utcnow() - timedelta(minutes=10)
        db.commit()
        hb_eval = evaluate_server_heartbeats(db)
        assert hb_eval["offline_alerts"] >= 1
    srv_after = client.get(f"/api/v1/servers/{server_id}", headers=hdr).json()
    assert srv_after["connection_status"] == "Disconnected"

    # 9. Server revocation rejects further heartbeats
    rev = client.post(f"/api/v1/servers/{server_id}/revoke", headers=hdr)
    assert rev.status_code == 200
    hb_rev = client.post(
        f"/api/v1/agents/{agent_data['agent_id']}/heartbeat",
        headers=agent_hdr,
        json={"server_id": server_id},
    )
    assert hb_rev.status_code == 403

    # 10. Audit hash-chain integrity verified
    chain = client.get("/api/v1/audit/verify", headers=hdr).json()
    assert chain["valid"] is True
    assert chain["checked"] >= 5

    # 11. Backup creation & SHA-256 verification
    bkp = client.post("/api/v1/backups", headers=hdr)
    assert bkp.status_code == 201
    bkp_id = bkp.json()["id"]
    ver = client.post(f"/api/v1/backups/{bkp_id}/verify", headers=hdr).json()
    assert ver["ok"] is True


def test_expired_enrollment_token_rejected(client: TestClient):
    boot = _bootstrap_owner(client)
    hdr = _auth_headers(boot["access_token"])
    enr = client.post("/api/v1/enrollment/create", headers=hdr, json={"name": "exp-srv"}).json()
    with get_session_factory()() as db:
        tok = db.query(EnrollmentToken).filter(EnrollmentToken.token_hash == sha256_hex(enr["enrollment_token"])).first()
        tok.expires_at = utcnow() - timedelta(minutes=5)
        db.commit()
    res = client.post(
        "/api/v1/enrollment/complete",
        json={"enrollment_token": enr["enrollment_token"], "organization_id": boot["organization"]["id"]},
    )
    assert res.status_code == 401


def test_signed_webhook_verification(client: TestClient):
    boot = _bootstrap_owner(client)
    hdr = _auth_headers(boot["access_token"])
    secret = "super-webhook-secret-123"
    integ = client.post(
        "/api/v1/integrations",
        headers=hdr,
        json={"provider": "webhook", "name": "CI Hook", "api_secret": secret, "enabled": True},
    ).json()
    body = json.dumps({"event_type": "phishing_detected", "severity": "high", "message": "Blocked phishing email"}).encode()
    bad = client.post(
        f"/api/v1/integrations/webhooks/{integ['id']}/receive",
        content=body,
        headers={"Content-Type": "application/json", "X-Froge-Signature": "bad"},
    )
    assert bad.status_code == 401
    sig = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    good = client.post(
        f"/api/v1/integrations/webhooks/{integ['id']}/receive",
        content=body,
        headers={"Content-Type": "application/json", "X-Froge-Signature": sig},
    )
    assert good.status_code == 202
    assert good.json()["alerts_created"] >= 1


def test_redaction_engine_covers_sensitive_categories():
    sample = "email=bob@corp.org phone=555-123-4567 key=sk-abcdefghijkl123456 pwd=MySecret!99 card=4111-1111-1111-1111"
    cleaned, cats = redact_text(sample)
    assert "bob@corp.org" not in cleaned
    assert "sk-abcdefghijkl123456" not in cleaned
    assert "MySecret!99" not in cleaned
    assert "4111-1111-1111-1111" not in cleaned
    assert "EMAIL" in cats and "API_KEY" in cats and "PASSWORD" in cats and "CARD" in cats
