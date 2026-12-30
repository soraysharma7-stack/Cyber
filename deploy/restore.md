# Disaster Recovery & Restore Guide

## SQLite (Development / Small Single-Server)
1. Stop the FROGÉ backend service.
2. Verify the backup checksum: `sha256sum -c backups/froge_sqlite_<TS>.db.sha256` (or via `/api/v1/backups/{id}/verify`).
3. Copy the verified backup over `data/froge_cyber.db`.
4. Start the backend and check `/api/v1/health` and `/api/v1/audit/verify`.

## PostgreSQL (Production)
1. Stop backend and worker containers: `docker compose stop backend worker`.
2. Verify checksum: `sha256sum -c backups/froge_pg_<TS>.sql.sha256`.
3. Restore: `psql "$DATABASE_URL" < backups/froge_pg_<TS>.sql`.
4. Run migrations: `alembic upgrade head`.
5. Start services: `docker compose up -d backend worker`.
6. Verify `/api/v1/diagnostics` and `/api/v1/audit/verify`.
