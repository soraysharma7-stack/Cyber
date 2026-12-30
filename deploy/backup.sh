#!/usr/bin/env bash
set -euo pipefail
TS="$(date -u +%Y%m%d_%H%M%S)"
mkdir -p backups
if [[ -n "${DATABASE_URL:-}" && "${DATABASE_URL}" == postgres* ]]; then
  pg_dump "${DATABASE_URL}" > "backups/froge_pg_${TS}.sql"
  sha256sum "backups/froge_pg_${TS}.sql" > "backups/froge_pg_${TS}.sql.sha256"
  echo "PostgreSQL backup saved: backups/froge_pg_${TS}.sql"
elif [[ -f "data/froge_cyber.db" ]]; then
  cp "data/froge_cyber.db" "backups/froge_sqlite_${TS}.db"
  sha256sum "backups/froge_sqlite_${TS}.db" > "backups/froge_sqlite_${TS}.db.sha256"
  echo "SQLite backup saved: backups/froge_sqlite_${TS}.db"
else
  echo "No database found to back up."
  exit 1
fi
