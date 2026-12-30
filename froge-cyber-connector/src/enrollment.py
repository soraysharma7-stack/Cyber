"""Connector enrollment workflow (single-use token -> device identity & certificate)."""

from __future__ import annotations

import platform
import socket

from src import __version__
from src.authentication import AgentCredentials, save_credentials
from src.config import ConnectorConfig
from src.transport import TransportClient


def enroll(config: ConnectorConfig, enrollment_token: str) -> AgentCredentials:
    client = TransportClient(config)
    resp = client.post(
        "/api/v1/enrollment/complete",
        {
            "enrollment_token": enrollment_token.strip(),
            "organization_id": config.organization_id,
            "hostname": socket.gethostname(),
            "os_version": f"{platform.system()} {platform.release()}",
            "connector_version": __version__,
        },
    )
    creds = AgentCredentials(
        agent_id=resp["agent_id"],
        server_id=resp["server_id"],
        organization_id=resp["organization_id"],
        api_secret=resp["api_secret"],
        certificate_serial=resp.get("certificate_serial", ""),
        certificate_expires_at=resp.get("certificate_expires_at", ""),
    )
    save_credentials(
        config.state_path,
        creds,
        cert_pem=resp.get("certificate_pem", ""),
        key_pem=resp.get("private_key_pem", ""),
    )
    return creds
