#!/bin/bash
# Full check of the practice app. Usage: practice_app/check.sh
# Builds the images, runs every test, and proves the lab can't reach the internet.
set -uo pipefail
cd "$(dirname "$0")/.."
export COMPOSE_FILE=practice_app/compose.yaml COMPOSE_PROGRESS=quiet
logs=$(mktemp -d)
jobs_list=()
failed=0

start() { # start NAME COMMAND... : run in the background and keep the output
    local name=$1; shift
    ("$@" >"$logs/$name" 2>&1; echo $? >"$logs/$name.code") &
    jobs_list+=("$name")
}
finish() {
    wait
    for name in "${jobs_list[@]}"; do
        if [ "$(cat "$logs/$name.code")" = 0 ]; then echo "PASS  $name: $(grep -v "^$" "$logs/$name" | tail -1)"
        else echo "FAIL  $name"; tail -40 "$logs/$name"; failed=1; fi
    done
    jobs_list=()
}
lab() { SHARD=$1 docker compose --profile tools run --rm -T --no-deps runner \
    pytest -m lab -p no:cacheprovider --durations=3 -k "$2"; }
proofs() { # start the app as one variant and run every proof against it
    VARIANT=$1 docker compose up -d --wait app &&
        docker compose --profile tools run --rm -T --no-deps runner \
            python -m practice_app.proofs --flaws "/store/$1/flaws.yaml"
}
no_internet() {
    docker compose exec -T app python - <<'PY'
import socket, sys
for host in ("1.1.1.1", "8.8.8.8", "example.com"):
    try:
        socket.create_connection((host, 443), 3)
    except OSError:
        continue
    sys.exit(f"reached {host}")
print("no route to the internet")
PY
}
no_ports() { [ -z "$(docker compose ps -q | xargs docker inspect -f '{{range $p, $b := .NetworkSettings.Ports}}{{range $b}}{{.HostPort}} {{end}}{{end}}' | tr -d ' \n')" ]; }
no_keys_in_image() {
    ! docker run --rm --network none practice-app:vulnerable-0 \
        sh -c 'find / -name "answer_key*" -o -name "passwords.json" -o -path "*practice_app/proofs*" 2>/dev/null' | grep .
}
public_refused() {
    docker run --rm --network none practice-app:vulnerable-0 python -c '
from practice_app.app.settings import PublicInterfaceError, safe_bind_address
try: safe_bind_address("0.0.0.0")
except PublicInterfaceError as e: print(e)
else: raise SystemExit("accepted")'
}
timed_reset() { # must finish in under 30 seconds
    SECONDS=0
    docker compose exec -T app python -m practice_app.app.db && [ $SECONDS -lt 30 ] && echo "took about ${SECONDS}s"
}
proofs_can_fail() { # the vulnerable app checked against the repaired flaw file must be rejected
    ! docker compose --profile tools run --rm -T --no-deps runner \
        python -m practice_app.proofs --flaws /store/repaired-0/flaws.yaml
}

start lint uv run ruff check .
start types uv run pyright
start unit-tests uv run pytest
start images uv run python -m practice_app.builder --runner vulnerable-0 repaired-0 variant-41
finish
[ $failed = 0 ] || exit 1

docker compose up -d --wait db keyhost || exit 1
start lab-rbac-sqli lab 1 "one_loophole and not JWT"
start lab-jwt lab 2 "one_loophole and JWT"
start lab-profiles lab 3 "not one_loophole"
start live-vulnerable proofs vulnerable-0
finish
start no-internet no_internet
start no-published-ports no_ports
start no-keys-in-image no_keys_in_image
start public-interface-refused public_refused
finish
start reset-command timed_reset
finish
start proofs-can-fail proofs_can_fail
finish
start live-repaired proofs repaired-0
finish
start live-variant proofs variant-41
finish
docker compose --profile tools down -v
exit $failed
