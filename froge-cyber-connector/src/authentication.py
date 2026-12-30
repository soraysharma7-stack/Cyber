"""Secure local credential storage & header builder (mode 0600 on POSIX)."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path


@dataclass
class AgentCredentials:
    agent_id: str
    server_id: str
    organization_id: str
    api_secret: str
    certificate_serial: str = ""
    certificate_expires_at: str = ""

    def auth_headers(self) -> dict[str, str]:
        return {
            "X-Froge-Agent-ID": self.agent_id,
            "X-Froge-Agent-Secret": self.api_secret,
            "X-Froge-Org-ID": self.organization_id,
        }


def save_credentials(state_dir: Path, creds: AgentCredentials, cert_pem: str = "", key_pem: str = "") -> Path:
    state_dir.mkdir(parents=True, exist_ok=True)
    cred_path = state_dir / "credentials.json"
    cred_path.write_text(
        json.dumps(
            {
                "agent_id": creds.agent_id,
                "server_id": creds.server_id,
                "organization_id": creds.organization_id,
                "api_secret": creds.api_secret,
                "certificate_serial": creds.certificate_serial,
                "certificate_expires_at": creds.certificate_expires_at,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    _restrict_permissions(cred_path)
    if cert_pem:
        p = state_dir / "device.crt"
        p.write_text(cert_pem, encoding="utf-8")
        _restrict_permissions(p)
    if key_pem:
        p = state_dir / "device.key"
        p.write_text(key_pem, encoding="utf-8")
        _restrict_permissions(p)
    return cred_path


def load_credentials(state_dir: Path) -> AgentCredentials | None:
    cred_path = state_dir / "credentials.json"
    if not cred_path.exists():
        return None
    data = json.loads(cred_path.read_text(encoding="utf-8"))
    return AgentCredentials(
        agent_id=data["agent_id"],
        server_id=data["server_id"],
        organization_id=data["organization_id"],
        api_secret=data["api_secret"],
        certificate_serial=data.get("certificate_serial", ""),
        certificate_expires_at=data.get("certificate_expires_at", ""),
    )


def _restrict_permissions(path: Path) -> None:
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
