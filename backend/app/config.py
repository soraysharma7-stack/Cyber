"""Application configuration with strict production validation."""

from __future__ import annotations

import os
import secrets
from functools import lru_cache
from pathlib import Path
from typing import List

from cryptography.fernet import Fernet
from dotenv import load_dotenv
from pydantic import BaseModel, Field

BASE_DIR = Path(__file__).resolve().parent.parent.parent
load_dotenv(BASE_DIR / ".env")


def _split_csv(value: str | None, default: List[str]) -> List[str]:
    if not value:
        return default
    return [item.strip() for item in value.split(",") if item.strip()]


def _bool(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    return int(raw.strip())


def _resolve_dev_secret(name: str, generator) -> str:
    env_val = os.getenv(name, "").strip()
    if env_val:
        return env_val
    app_env = os.getenv("APP_ENV", "development").strip().lower()
    if app_env == "production":
        raise RuntimeError(
            f"Mandatory environment variable {name} is missing in production mode."
        )
    # Persist ephemeral dev key in local ignored file so restarts keep sessions valid
    data_dir = BASE_DIR / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    key_file = data_dir / f".dev_{name.lower()}"
    if key_file.exists():
        content = key_file.read_text(encoding="utf-8").strip()
        if content:
            return content
    generated = generator()
    key_file.write_text(generated, encoding="utf-8")
    try:
        os.chmod(key_file, 0o600)
    except OSError:
        pass
    return generated


class Settings(BaseModel):
    app_env: str = Field(default_factory=lambda: os.getenv("APP_ENV", "development").strip().lower())
    app_debug: bool = Field(default_factory=lambda: _bool("APP_DEBUG", False))
    app_name: str = Field(default_factory=lambda: os.getenv("APP_NAME", "FROGÉ Cyber"))
    app_version: str = Field(default_factory=lambda: os.getenv("APP_VERSION", "1.0.0"))
    app_base_url: str = Field(default_factory=lambda: os.getenv("APP_BASE_URL", "http://127.0.0.1:8000").rstrip("/"))
    frontend_url: str = Field(default_factory=lambda: os.getenv("FRONTEND_URL", "http://127.0.0.1:5173").rstrip("/"))
    backend_url: str = Field(default_factory=lambda: os.getenv("BACKEND_URL", "http://127.0.0.1:8000").rstrip("/"))
    host: str = Field(default_factory=lambda: os.getenv("HOST", "127.0.0.1"))
    port: int = Field(default_factory=lambda: _int("PORT", 8000))

    bootstrap_org_name: str = Field(default_factory=lambda: os.getenv("BOOTSTRAP_ORG_NAME", "Default Organization"))
    bootstrap_admin_email: str = Field(default_factory=lambda: os.getenv("BOOTSTRAP_ADMIN_EMAIL", "admin@froge.local"))
    bootstrap_admin_password: str = Field(default_factory=lambda: os.getenv("BOOTSTRAP_ADMIN_PASSWORD", ""))
    bootstrap_admin_name: str = Field(default_factory=lambda: os.getenv("BOOTSTRAP_ADMIN_NAME", "Platform Owner"))

    database_url: str = Field(
        default_factory=lambda: os.getenv(
            "DATABASE_URL", f"sqlite:///{(BASE_DIR / 'data' / 'froge_cyber.db').as_posix()}"
        )
    )
    redis_url: str = Field(default_factory=lambda: os.getenv("REDIS_URL", "").strip())

    secret_key: str = Field(
        default_factory=lambda: _resolve_dev_secret("SECRET_KEY", lambda: secrets.token_urlsafe(48))
    )
    encryption_key: str = Field(
        default_factory=lambda: _resolve_dev_secret("ENCRYPTION_KEY", lambda: Fernet.generate_key().decode("utf-8"))
    )

    cors_allowed_origins: List[str] = Field(
        default_factory=lambda: _split_csv(
            os.getenv("CORS_ALLOWED_ORIGINS"),
            [
                "http://127.0.0.1:5173",
                "http://localhost:5173",
                "http://127.0.0.1:1420",
                "http://localhost:1420",
                "http://127.0.0.1:8000",
                "http://localhost:8000",
            ],
        )
    )
    trusted_hosts: List[str] = Field(
        default_factory=lambda: _split_csv(os.getenv("TRUSTED_HOSTS"), ["127.0.0.1", "localhost", "testserver"])
    )
    access_token_expire_minutes: int = Field(default_factory=lambda: _int("ACCESS_TOKEN_EXPIRE_MINUTES", 30))
    refresh_token_expire_days: int = Field(default_factory=lambda: _int("REFRESH_TOKEN_EXPIRE_DAYS", 7))
    rate_limit_per_minute: int = Field(default_factory=lambda: _int("RATE_LIMIT_PER_MINUTE", 180))
    cookie_secure: bool = Field(default_factory=lambda: _bool("COOKIE_SECURE", False))

    tls_cert_file: str = Field(default_factory=lambda: os.getenv("TLS_CERT_FILE", "").strip())
    tls_key_file: str = Field(default_factory=lambda: os.getenv("TLS_KEY_FILE", "").strip())
    tls_ca_file: str = Field(default_factory=lambda: os.getenv("TLS_CA_FILE", "").strip())

    event_queue_backend: str = Field(default_factory=lambda: os.getenv("EVENT_QUEUE_BACKEND", "database").strip().lower())
    event_queue_max_retries: int = Field(default_factory=lambda: _int("EVENT_QUEUE_MAX_RETRIES", 5))
    event_queue_batch_size: int = Field(default_factory=lambda: _int("EVENT_QUEUE_BATCH_SIZE", 50))
    event_retention_days: int = Field(default_factory=lambda: _int("EVENT_RETENTION_DAYS", 90))
    audit_retention_days: int = Field(default_factory=lambda: _int("AUDIT_RETENTION_DAYS", 365))
    max_events_per_org_daily: int = Field(default_factory=lambda: _int("MAX_EVENTS_PER_ORG_DAILY", 500_000))
    backup_dir: str = Field(default_factory=lambda: os.getenv("BACKUP_DIR", str(BASE_DIR / "backups")))
    evidence_dir: str = Field(default_factory=lambda: os.getenv("EVIDENCE_DIR", str(BASE_DIR / "data" / "evidence")))

    connector_enrollment_expiry_minutes: int = Field(
        default_factory=lambda: _int("CONNECTOR_ENROLLMENT_EXPIRY_MINUTES", 15)
    )
    connector_heartbeat_interval_seconds: int = Field(
        default_factory=lambda: _int("CONNECTOR_HEARTBEAT_INTERVAL_SECONDS", 30)
    )
    connector_heartbeat_warning_seconds: int = Field(
        default_factory=lambda: _int("CONNECTOR_HEARTBEAT_WARNING_SECONDS", 75)
    )
    connector_heartbeat_timeout_seconds: int = Field(
        default_factory=lambda: _int("CONNECTOR_HEARTBEAT_TIMEOUT_SECONDS", 120)
    )
    connector_cert_validity_days: int = Field(default_factory=lambda: _int("CONNECTOR_CERT_VALIDITY_DAYS", 90))
    connector_min_version: str = Field(default_factory=lambda: os.getenv("CONNECTOR_MIN_VERSION", "1.0.0"))

    ai_provider: str = Field(default_factory=lambda: os.getenv("AI_PROVIDER", "none").strip().lower())
    ai_model: str = Field(default_factory=lambda: os.getenv("AI_MODEL", "").strip())
    ai_api_base_url: str = Field(default_factory=lambda: os.getenv("AI_API_BASE_URL", "").strip().rstrip("/"))
    ai_api_key: str = Field(default_factory=lambda: os.getenv("AI_API_KEY", "").strip())
    openrouter_api_key: str = Field(default_factory=lambda: os.getenv("OPENROUTER_API_KEY", "").strip())
    openrouter_base_url: str = Field(
        default_factory=lambda: os.getenv("OPENROUTER_BASE_URL", "https://openrouter.ai/api/v1").strip().rstrip("/")
    )
    groq_api_key: str = Field(default_factory=lambda: os.getenv("GROQ_API_KEY", "").strip())
    groq_base_url: str = Field(
        default_factory=lambda: os.getenv("GROQ_BASE_URL", "https://api.groq.com/openai/v1").strip().rstrip("/")
    )
    ollama_base_url: str = Field(
        default_factory=lambda: os.getenv("OLLAMA_BASE_URL", "http://127.0.0.1:11434").strip().rstrip("/")
    )

    froge_agent_base_url: str = Field(default_factory=lambda: os.getenv("FROGE_AGENT_BASE_URL", "").strip().rstrip("/"))
    froge_agent_auth_secret: str = Field(default_factory=lambda: os.getenv("FROGE_AGENT_AUTH_SECRET", "").strip())
    froge_agent_timeout_seconds: int = Field(default_factory=lambda: _int("FROGE_AGENT_TIMEOUT_SECONDS", 45))

    worker_poll_interval_seconds: int = Field(default_factory=lambda: _int("WORKER_POLL_INTERVAL_SECONDS", 5))
    heartbeat_monitor_interval_seconds: int = Field(
        default_factory=lambda: _int("HEARTBEAT_MONITOR_INTERVAL_SECONDS", 15)
    )
    enable_embedded_worker: bool = Field(default_factory=lambda: _bool("ENABLE_EMBEDDED_WORKER", True))

    def validate_startup(self) -> List[str]:
        warnings: List[str] = []
        if self.app_env == "production":
            if self.database_url.startswith("sqlite"):
                raise RuntimeError("Production requires PostgreSQL DATABASE_URL (sqlite is not allowed).")
            if not self.cookie_secure:
                warnings.append("COOKIE_SECURE=false in production; enable HTTPS and set COOKIE_SECURE=true.")
            if "*" in self.cors_allowed_origins:
                raise RuntimeError("Wildcard CORS_ALLOWED_ORIGINS is not permitted in production.")
            if not self.tls_cert_file:
                warnings.append("TLS_CERT_FILE not set on backend; ensure TLS is terminated at the reverse proxy.")
        try:
            Fernet(self.encryption_key.encode("utf-8"))
        except Exception as exc:
            raise RuntimeError(f"Invalid ENCRYPTION_KEY (must be a valid Fernet key): {exc}") from exc
        Path(self.backup_dir).mkdir(parents=True, exist_ok=True)
        Path(self.evidence_dir).mkdir(parents=True, exist_ok=True)
        if self.database_url.startswith("sqlite:///"):
            db_path = Path(self.database_url.removeprefix("sqlite:///"))
            db_path.parent.mkdir(parents=True, exist_ok=True)
        return warnings


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    settings = Settings()
    return settings
