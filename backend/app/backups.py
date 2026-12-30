"""Database and configuration backup, integrity verification, and restore helpers."""

from __future__ import annotations

import hashlib
import shutil
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy.orm import Session

from app.config import get_settings
from app.models import BackupRecord, utcnow


def _file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def create_database_backup(db: Session, *, org_id: str | None = None, user_id: str | None = None) -> BackupRecord:
    settings = get_settings()
    backup_dir = Path(settings.backup_dir)
    backup_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")

    if settings.database_url.startswith("sqlite:///"):
        src_path = Path(settings.database_url.removeprefix("sqlite:///"))
        dest_path = backup_dir / f"froge_cyber_{ts}.sqlite3"
        # Use SQLite online backup API for consistent snapshot
        src_conn = sqlite3.connect(str(src_path))
        dest_conn = sqlite3.connect(str(dest_path))
        try:
            src_conn.backup(dest_conn)
        finally:
            dest_conn.close()
            src_conn.close()
        digest = _file_sha256(dest_path)
        size = dest_path.stat().st_size
        rec = BackupRecord(
            organization_id=org_id,
            file_name=dest_path.name,
            file_path=str(dest_path),
            backup_type="sqlite_database",
            size_bytes=size,
            sha256=digest,
            status="verified",
            verified_at=utcnow(),
            created_by_user_id=user_id,
        )
        db.add(rec)
        db.commit()
        return rec

    # For PostgreSQL, record instructions/manifest (pg_dump executed via deploy/backup.sh in container)
    manifest = backup_dir / f"pg_backup_manifest_{ts}.txt"
    manifest.write_text(
        f"PostgreSQL backup requested at {ts} UTC.\nRun deploy/backup.sh or pg_dump against DATABASE_URL.\n",
        encoding="utf-8",
    )
    rec = BackupRecord(
        organization_id=org_id,
        file_name=manifest.name,
        file_path=str(manifest),
        backup_type="postgres_manifest",
        size_bytes=manifest.stat().st_size,
        sha256=_file_sha256(manifest),
        status="pending_external_dump",
        created_by_user_id=user_id,
    )
    db.add(rec)
    db.commit()
    return rec


def verify_backup(db: Session, backup_id: str) -> dict:
    rec = db.get(BackupRecord, backup_id)
    if not rec:
        return {"ok": False, "detail": "Backup record not found."}
    path = Path(rec.file_path)
    if not path.exists():
        rec.status = "missing"
        db.commit()
        return {"ok": False, "detail": "Backup file missing on disk."}
    actual = _file_sha256(path)
    valid = actual == rec.sha256
    rec.status = "verified" if valid else "corrupted"
    rec.verified_at = utcnow()
    db.commit()
    return {"ok": valid, "expected_sha256": rec.sha256, "actual_sha256": actual, "status": rec.status}


def restore_sqlite_backup(backup_path: Path, target_db_path: Path) -> None:
    if not backup_path.exists():
        raise FileNotFoundError(f"Backup file not found: {backup_path}")
    target_db_path.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(backup_path, target_db_path)
