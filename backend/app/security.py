"""Authentication, password hashing, Fernet encryption, RBAC, MFA, and device certificates."""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import secrets
import struct
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from cryptography import x509
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from fastapi import Depends, Header, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import get_db
from app.models import ConnectorAgent, Membership, Organization, Role, SecretReference, User, utcnow

# ── RBAC Permission Catalog ──────────────────────────────────────────────────

ROLE_DEFINITIONS: dict[str, tuple[str, str, list[str]]] = {
    "owner": (
        "Owner",
        "Full organization ownership including security governance and billing/limits.",
        ["*"],
    ),
    "administrator": (
        "Administrator",
        "Manage users, servers, integrations, policies, approvals, and deployments.",
        [
            "org:read", "org:write", "team:read", "team:write",
            "servers:read", "servers:write", "servers:enroll", "servers:revoke",
            "events:read", "detections:read", "detections:write",
            "alerts:read", "alerts:write", "incidents:read", "incidents:write",
            "ai:use", "ai:admin", "approvals:read", "approvals:request", "approvals:decide",
            "response:execute", "integrations:read", "integrations:write",
            "privacy:read", "privacy:write", "audit:read", "reports:read", "reports:write",
            "backups:manage", "system:read",
        ],
    ),
    "security_analyst": (
        "Security Analyst",
        "Investigate alerts, incidents, events, and use AI Analyst (read-only response).",
        [
            "org:read", "servers:read", "events:read", "detections:read",
            "alerts:read", "alerts:write", "incidents:read", "incidents:write",
            "ai:use", "approvals:read", "approvals:request",
            "integrations:read", "privacy:read", "reports:read", "reports:write", "audit:read",
        ],
    ),
    "incident_responder": (
        "Incident Responder",
        "Lead incident response, decide approvals, and execute approved defensive actions.",
        [
            "org:read", "servers:read", "events:read", "detections:read",
            "alerts:read", "alerts:write", "incidents:read", "incidents:write",
            "ai:use", "approvals:read", "approvals:request", "approvals:decide",
            "response:execute", "integrations:read", "reports:read", "reports:write", "audit:read",
        ],
    ),
    "infrastructure_admin": (
        "Infrastructure Administrator",
        "Enroll, configure, diagnose, and manage customer servers and connectors.",
        [
            "org:read", "servers:read", "servers:write", "servers:enroll", "servers:revoke",
            "events:read", "integrations:read", "system:read", "backups:manage", "audit:read",
        ],
    ),
    "auditor": (
        "Auditor",
        "Read-only access to audit trails, compliance evidence, policies, and reports.",
        [
            "org:read", "team:read", "servers:read", "alerts:read", "incidents:read",
            "approvals:read", "privacy:read", "audit:read", "reports:read", "system:read",
        ],
    ),
    "viewer": (
        "Viewer",
        "Read-only visibility into dashboards, alerts, and reports.",
        ["org:read", "servers:read", "alerts:read", "incidents:read", "reports:read"],
    ),
}


def has_permission(role: Role, permission: str) -> bool:
    perms = role.permissions or []
    return "*" in perms or permission in perms


# ── Password Hashing (stdlib scrypt) ─────────────────────────────────────────


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    derived = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=16384, r=8, p=1, dklen=32)
    return f"scrypt$16384$8$1${base64.b64encode(salt).decode()}${base64.b64encode(derived).decode()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, n, r, p, salt_b64, hash_b64 = stored.split("$")
        if scheme != "scrypt":
            return False
        salt = base64.b64decode(salt_b64.encode())
        expected = base64.b64decode(hash_b64.encode())
        actual = hashlib.scrypt(
            password.encode("utf-8"), salt=salt, n=int(n), r=int(r), p=int(p), dklen=len(expected)
        )
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


# ── Encryption at Rest (Fernet) ──────────────────────────────────────────────


def _fernet() -> Fernet:
    return Fernet(get_settings().encryption_key.encode("utf-8"))


def encrypt_secret(plaintext: str) -> str:
    return _fernet().encrypt(plaintext.encode("utf-8")).decode("utf-8")


def decrypt_secret(ciphertext: str) -> str:
    return _fernet().decrypt(ciphertext.encode("utf-8")).decode("utf-8")


def store_secret(db: Session, org_id: str, label: str, purpose: str, plaintext: str) -> SecretReference:
    fingerprint = sha256_hex(plaintext)[:12]
    ref = SecretReference(
        organization_id=org_id,
        label=label,
        purpose=purpose,
        ciphertext=encrypt_secret(plaintext),
        fingerprint=fingerprint,
    )
    db.add(ref)
    db.flush()
    return ref


def read_secret(db: Session, secret_ref_id: str | None) -> str | None:
    if not secret_ref_id:
        return None
    ref = db.get(SecretReference, secret_ref_id)
    if not ref:
        return None
    return decrypt_secret(ref.ciphertext)


# ── Signed Access Tokens (HS256 JWT-compatible format) ───────────────────────


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    pad = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode((data + pad).encode("ascii"))


def create_access_token(user_id: str, org_id: str, role_id: str, extra: dict[str, Any] | None = None) -> str:
    settings = get_settings()
    now = int(time.time())
    exp = now + settings.access_token_expire_minutes * 60
    header = {"alg": "HS256", "typ": "JWT"}
    payload: dict[str, Any] = {
        "sub": user_id,
        "org": org_id,
        "role": role_id,
        "iat": now,
        "exp": exp,
        "jti": secrets.token_hex(8),
    }
    if extra:
        payload.update(extra)
    header_b64 = _b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    payload_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    sig = hmac.new(settings.secret_key.encode("utf-8"), signing_input, hashlib.sha256).digest()
    return f"{header_b64}.{payload_b64}.{_b64url_encode(sig)}"


def decode_access_token(token: str) -> dict[str, Any]:
    settings = get_settings()
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("Malformed token")
    header_b64, payload_b64, sig_b64 = parts
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    expected = hmac.new(settings.secret_key.encode("utf-8"), signing_input, hashlib.sha256).digest()
    if not hmac.compare_digest(expected, _b64url_decode(sig_b64)):
        raise ValueError("Invalid token signature")
    payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
    if int(payload.get("exp", 0)) < int(time.time()):
        raise ValueError("Token expired")
    return payload


# ── TOTP MFA (RFC 6238, stdlib) ──────────────────────────────────────────────


def generate_totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def totp_code(secret_b32: str, counter: int | None = None) -> str:
    if counter is None:
        counter = int(time.time()) // 30
    padded = secret_b32.upper() + "=" * (-len(secret_b32) % 8)
    key = base64.b32decode(padded.encode("ascii"))
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{code:06d}"


def verify_totp(secret_b32: str, code: str, window: int = 1) -> bool:
    code = code.strip()
    if not code.isdigit() or len(code) != 6:
        return False
    current = int(time.time()) // 30
    return any(hmac.compare_digest(totp_code(secret_b32, current + delta), code) for delta in range(-window, window + 1))


# ── X.509 Device Certificate Issuance (Enrollment) ───────────────────────────


def issue_device_certificate(common_name: str, organization_name: str, validity_days: int = 90) -> dict[str, Any]:
    """Generate a real X.509 device certificate & private key for an enrolled connector."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(timezone.utc)
    not_after = now + timedelta(days=validity_days)
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, organization_name[:64]),
            x509.NameAttribute(NameOID.COMMON_NAME, common_name[:64]),
        ]
    )
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=2))
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")
    key_pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")
    fingerprint = cert.fingerprint(hashes.SHA256()).hex()
    return {
        "serial_number": format(cert.serial_number, "x"),
        "fingerprint_sha256": fingerprint,
        "subject_cn": common_name,
        "not_before": now,
        "not_after": not_after,
        "certificate_pem": cert_pem,
        "private_key_pem": key_pem,
    }


def is_safe_public_url(url: str) -> bool:
    """Block obviously unsafe URLs for outbound webhooks when SSRF protection matters."""
    try:
        from urllib.parse import urlparse
        parsed = urlparse(url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            return False
        if parsed.username or parsed.password:
            return False
        try:
            ip = ipaddress.ip_address(parsed.hostname)
            return not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast)
        except ValueError:
            return True
    except Exception:
        return False


# ── FastAPI Auth Dependencies ────────────────────────────────────────────────


@dataclass
class AuthContext:
    user: User
    organization: Organization
    role: Role
    membership: Membership
    token_payload: dict[str, Any]

    def can(self, permission: str) -> bool:
        return has_permission(self.role, permission)


def get_auth_context(
    request: Request,
    authorization: str | None = Header(default=None),
    db: Session = Depends(get_db),
) -> AuthContext:
    token = ""
    if authorization and authorization.lower().startswith("bearer "):
        token = authorization[7:].strip()
    elif request.cookies.get("froge_access"):
        token = request.cookies.get("froge_access", "")
    if not token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required.")
    try:
        payload = decode_access_token(token)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc)) from exc

    user = db.get(User, payload.get("sub"))
    if not user or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User account inactive or missing.")
    org_id = payload.get("org")
    membership = (
        db.query(Membership)
        .filter(Membership.user_id == user.id, Membership.organization_id == org_id)
        .first()
    )
    if not membership:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Organization membership revoked.")
    return AuthContext(
        user=user,
        organization=membership.organization,
        role=membership.role,
        membership=membership,
        token_payload=payload,
    )


def require_permission(permission: str) -> Callable:
    def _checker(ctx: AuthContext = Depends(get_auth_context)) -> AuthContext:
        if not ctx.can(permission):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Missing required permission: {permission}",
            )
        return ctx
    return _checker


def verify_agent_auth(
    agent_id: str,
    x_froge_agent_secret: str | None = Header(default=None),
    x_froge_org_id: str | None = Header(default=None),
    db: Session = Depends(get_db),
) -> ConnectorAgent:
    agent = db.get(ConnectorAgent, agent_id)
    if not agent:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Connector agent not found.")
    if agent.revoked_at is not None:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Connector credentials have been revoked.")
    if x_froge_org_id and x_froge_org_id != agent.organization_id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Organization mismatch rejected.")
    if not x_froge_agent_secret:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing connector authentication secret.")
    provided_hash = sha256_hex(x_froge_agent_secret)
    if not hmac.compare_digest(provided_hash, agent.api_secret_hash):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid connector authentication secret.")
    return agent


def verify_token_expiry(expires_at: datetime) -> bool:
    exp = expires_at if expires_at.tzinfo else expires_at.replace(tzinfo=timezone.utc)
    return exp > utcnow()
