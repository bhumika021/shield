#!/usr/bin/env bash
set -euo pipefail
shield_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$shield_root"
if [[ ! -f .runtime/env ]]; then
  python3 scripts/init_env.py
fi
if [[ ! -x .venv/bin/python ]]; then
  python3 -m venv .venv
  .venv/bin/pip install -r backend/requirements.lock
fi
npm --prefix frontend ci
npm --prefix frontend run build
.venv/bin/python scripts/build_sw.py
set -a
source .runtime/env
set +a
docker compose -f infra/compose.yaml up -d --wait postgres
.venv/bin/python scripts/setup.py
DATABASE_URL="$WORKER_DATABASE_URL" .venv/bin/python -m backend.app.worker &
shield_worker_pid=$!
trap 'kill "$shield_worker_pid" 2>/dev/null || true' EXIT
.venv/bin/uvicorn backend.app.main:app --host 127.0.0.1 --port 4180 --no-access-log
