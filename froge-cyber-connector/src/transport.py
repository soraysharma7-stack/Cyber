"""HTTPS/TLS outbound transport client with verification & bounded timeout."""

from __future__ import annotations

from typing import Any

import httpx

from src.authentication import AgentCredentials
from src.config import ConnectorConfig


class TransportClient:
    def __init__(self, config: ConnectorConfig) -> None:
        self.config = config
        self.verify: bool | str = config.ca_bundle_path if config.ca_bundle_path else config.verify_tls

    def post(self, path: str, payload: dict[str, Any], creds: AgentCredentials | None = None) -> dict[str, Any]:
        url = f"{self.config.backend_url}{path}"
        headers = {"Content-Type": "application/json"}
        if creds:
            headers.update(creds.auth_headers())
        with httpx.Client(timeout=15.0, verify=self.verify) as client:
            resp = client.post(url, json=payload, headers=headers)
            resp.raise_for_status()
            return resp.json()

    def get(self, path: str, creds: AgentCredentials | None = None) -> dict[str, Any]:
        url = f"{self.config.backend_url}{path}"
        headers = creds.auth_headers() if creds else {}
        with httpx.Client(timeout=10.0, verify=self.verify) as client:
            resp = client.get(url, headers=headers)
            resp.raise_for_status()
            return resp.json()
