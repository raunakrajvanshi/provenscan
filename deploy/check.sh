#!/bin/bash
# Full check of the safety gateway in real containers, against the vulnerable practice app.
# It uses its own project name, so it never touches real consent records.
set -euo pipefail
cd "$(dirname "$0")/.."
export COMPOSE_PROGRESS=quiet COMPOSE_PROJECT_NAME=provenscan-check VARIANT=vulnerable-0
export ACCOUNTS_FILE="$PWD/evaluation_store/$VARIANT/accounts.yaml" TARGET_NETWORK=practice-app_target-net
practice() { COMPOSE_PROJECT_NAME=practice-app docker compose -f practice_app/compose.yaml "$@"; }
ours() { docker compose -f deploy/compose.yaml "$@"; }
finish() { ours --profile tools down -v; practice --profile tools down -v; }
trap finish EXIT

secret=(); [ -f "${SSL_CERT_FILE:-}" ] && secret=(--secret "id=ca,src=$SSL_CERT_FILE")
docker build -q ${secret[@]+"${secret[@]}"} -t provenscan:dev -f deploy/Dockerfile . >/dev/null &
uv run python -m practice_app.builder "$VARIANT" >/dev/null
wait $!
practice up -d --wait app keyhost
ours up -d --wait
echo "Isolation"
deploy/check-isolation.sh
echo "Live requests"
PYTHONPATH=. uv run python deploy/checks/live.py
