#!/bin/bash
# Prove that the tester's container can't reach a target, the internet or this computer.
# Both the practice app and deploy/compose.yaml must be running.
set -euo pipefail
cd "$(dirname "$0")/.."
target() { COMPOSE_PROJECT_NAME=practice-app docker compose -f practice_app/compose.yaml ps -q "$1" | xargs docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}'; }
ours() { docker compose -f deploy/compose.yaml "$@"; }
app=$(target app); db=$(target db); keyhost=$(target keyhost)
gateway_target_side=$(ours exec -T gateway python -c 'import socket; s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.connect(("'"$app"'", 1)); print(s.getsockname()[0])')
# The addresses are right: the gateway, which is on both networks, can reach them.
ours exec -T gateway python - "$app" "$db" "$keyhost" <<'PY'
import socket, sys
for host, port in zip(sys.argv[1:], (8080, 5432, 8081), strict=True):
    socket.create_connection((host, port), 3).close()
PY
# The target can't use the gateway either: it listens on the tester's side only.
COMPOSE_PROJECT_NAME=practice-app docker compose -f practice_app/compose.yaml exec -T app python - "$gateway_target_side" <<'PY'
import socket, sys
try:
    socket.create_connection((sys.argv[1], 8090), 2)
except ConnectionRefusedError:
    sys.exit()
sys.exit("the target can reach the gateway's door")
PY
ours exec -T agent python - gateway-tester-side:8090 "$app:8080" "$db:5432" "$keyhost:8081" "$gateway_target_side:8090" <deploy/checks/isolation.py
