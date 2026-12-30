"""External security integration adapters (honest status, real HTTP tests, signed webhooks)."""

from __future__ import annotations

import hashlib
import hmac
from typing import Any

import httpx

from app.models import IntegrationConfig, utcnow

INTEGRATION_CATALOG: list[dict[str, Any]] = [
    {
        "provider": "sentinel",
        "name": "Microsoft Sentinel",
        "category": "SIEM",
        "description": "Import supported security alerts and incidents from Microsoft Sentinel via Azure Log Analytics / ARM API.",
        "functions": ["Import alerts", "Retrieve incidents", "Sync findings"],
        "required_fields": ["base_url", "tenant_id", "workspace_id", "api_secret"],
        "auth_type": "OAuth2 Client Credentials",
    },
    {
        "provider": "splunk",
        "name": "Splunk",
        "category": "SIEM",
        "description": "Receive events via HEC webhook and query authorized saved searches over the Splunk REST API.",
        "functions": ["Receive events", "Run permitted search", "Normalize records"],
        "required_fields": ["base_url", "api_secret"],
        "auth_type": "Bearer / Splunk Token",
    },
    {
        "provider": "crowdstrike",
        "name": "CrowdStrike Falcon",
        "category": "EDR",
        "description": "Import authorized endpoint detections and read host metadata using OAuth2 API clients.",
        "functions": ["Import detections", "Read host details", "Approval-gated isolation request"],
        "required_fields": ["base_url", "client_id", "api_secret"],
        "auth_type": "OAuth2 Client Credentials",
    },
    {
        "provider": "wiz",
        "name": "Wiz",
        "category": "Cloud Security",
        "description": "Import authorized cloud security findings and link cloud misconfigurations to assets.",
        "functions": ["Import cloud findings", "Link risks to assets"],
        "required_fields": ["base_url", "client_id", "api_secret"],
        "auth_type": "OAuth2 GraphQL API",
    },
    {
        "provider": "webhook",
        "name": "Custom Signed Webhook",
        "category": "Telemetry",
        "description": "Receive HMAC-SHA256 signed JSON event payloads from internal tools or approved alert sources.",
        "functions": ["Signed event ingestion", "Payload validation", "Delivery audit"],
        "required_fields": ["api_secret"],
        "auth_type": "HMAC-SHA256 Signature (X-Froge-Signature)",
    },
]


def verify_webhook_signature(secret: str, body: bytes, signature_header: str) -> bool:
    if not secret or not signature_header:
        return False
    expected = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    provided = signature_header.strip().removeprefix("sha256=")
    return hmac.compare_digest(expected, provided)


def test_integration_connection(integ: IntegrationConfig, secret: str | None) -> dict[str, Any]:
    """Perform a genuine connectivity check. Never pretends an unconfigured integration is connected."""
    if integ.provider == "webhook":
        if not secret:
            return {"ok": False, "connection_status": "Not Configured", "auth_status": "Missing Secret", "detail": "Configure a webhook signing secret."}
        return {"ok": True, "connection_status": "Connected", "auth_status": "HMAC Secret Active", "detail": "Webhook endpoint ready to accept signed payloads."}

    if not integ.base_url:
        return {"ok": False, "connection_status": "Not Configured", "auth_status": "Missing Endpoint", "detail": "Base URL is required."}

    if not secret and integ.provider != "ollama":
        return {"ok": False, "connection_status": "Auth Required", "auth_status": "Missing Credentials", "detail": "No API token or client secret configured."}

    try:
        headers: dict[str, str] = {}
        if integ.provider == "splunk" and secret:
            headers["Authorization"] = f"Splunk {secret}"
        elif integ.provider in {"openrouter", "groq", "openai_compatible", "froge_agent"} and secret:
            headers["Authorization"] = f"Bearer {secret}"

        probe_url = integ.base_url.rstrip("/")
        if integ.provider == "ollama":
            probe_url += "/api/tags"
        elif integ.provider in {"openrouter", "groq", "openai_compatible"}:
            probe_url += "/models"
        elif integ.provider == "froge_agent":
            probe_url += "/health"

        with httpx.Client(timeout=8.0) as client:
            resp = client.get(probe_url, headers=headers)
        if resp.status_code in {200, 204}:
            integ.last_sync_at = utcnow()
            return {"ok": True, "connection_status": "Connected", "auth_status": "Authenticated", "detail": f"HTTP {resp.status_code} from {probe_url}"}
        if resp.status_code in {401, 403}:
            return {"ok": False, "connection_status": "Auth Error", "auth_status": "Rejected", "detail": f"Provider returned HTTP {resp.status_code} (check credentials/permissions)."}
        return {"ok": False, "connection_status": "Degraded", "auth_status": "Unverified", "detail": f"Provider returned HTTP {resp.status_code}."}
    except httpx.HTTPError as exc:
        return {"ok": False, "connection_status": "Disconnected", "auth_status": "Unreachable", "detail": f"Connection failed: {str(exc)[:240]}"}
