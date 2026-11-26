"""Use the real gateway from the tester's container, against the vulnerable practice app.

deploy/check.sh starts everything and then runs this on the host.
"""

import json
import subprocess
import sys
import time
from datetime import UTC, datetime, timedelta
from typing import Any

import yaml

from practice_app.app import seed
from practice_app.app.naming import Naming

COMPOSE = ["docker", "compose", "-f", "deploy/compose.yaml"]
OWNER, LEAD = "Olive Owner", "Sam Security"
CLIENT = """
import json, sys, urllib.request as u
for line in sys.stdin:
    try:
        ask = u.Request("http://gateway-tester-side:8090/request", line.encode(), method="POST")
        with u.build_opener(u.ProxyHandler({})).open(ask, timeout=40) as reply:
            print(reply.read().decode(), flush=True)
    except OSError as error:
        print(json.dumps({"decision": "unreachable", "rule": str(error)}), flush=True)
"""
names, problems = Naming(0), list[str]()


class Tester:
    """Speaks to the gateway from inside the tester's container."""

    def __init__(self) -> None:
        self.run = ""
        self._process = subprocess.Popen(
            [*COMPOSE, "exec", "-T", "agent", "python", "-u", "-c", CLIENT],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
        )  # fmt: skip

    def ask(self, check: str, path: str, method: str = "GET", **more: Any) -> dict[str, Any]:  # noqa: ANN401
        request = {"run_id": self.run, "check_id": check, "method": method,
                   "url": path if "://" in path else f"http://app:8080{path}"} | more  # fmt: skip
        assert self._process.stdin and self._process.stdout
        self._process.stdin.write(json.dumps(request) + "\n")
        self._process.stdin.flush()
        result = json.loads(self._process.stdout.readline())
        time.sleep(0.25)
        return result


def control(*words: str, data: str = "", fails: bool = False) -> str:
    done = subprocess.run(
        [*COMPOSE, "run", "--rm", "-T", "--no-deps", "control", *words],
        input=data, capture_output=True, text=True, check=False,
    )  # fmt: skip
    if (done.returncode != 0) != fails:
        sys.exit(f"control {' '.join(words[:2])} went wrong: {done.stdout}{done.stderr}")
    return done.stdout


def expect(name: str, good: object, shown: object = "") -> None:
    print(f"  {'ok  ' if good else 'FAIL'}  {name}")
    if not good:
        problems.append(name)
        print(f"        {str(shown)[:300]}")


def permission() -> str:
    now = datetime.now(UTC)
    details = {
        "project": "Practice app", "owner": OWNER, "option": "product_docs", "client_owned": False,
        "targets": [{"scheme": "http", "host": "app", "port": 8080, "path_prefix": "/",
                     "environment": "test"}],
        "areas": ["rbac", "sqli", "jwt"], "off_limits": ["/health"],
        "emergency_contact": "+1 555 0100", "starts_at": now - timedelta(minutes=1),
        "ends_at": now + timedelta(hours=2),
    }  # fmt: skip
    created = control(
        "consent", "create", "--file", "/dev/stdin", "--by", OWNER, data=yaml.safe_dump(details)
    )
    consent = created.split()[0]
    control("consent", "approve", consent, "--as", "owner", "--by", OWNER)
    control("consent", "approve", consent, "--as", "security", "--by", LEAD)
    return consent


def start(consent: str) -> str:
    return control("gateway", "start-run", consent, "--by", OWNER, "--per-second", "8").split()[0]


def body(result: dict[str, Any]) -> str:
    return (result.get("response") or {}).get("body", "")


control("consent", "policy", "--add-lead", LEAD, "--by", LEAD, "--reason", "first lead")
consent, tester = permission(), Tester()
expect("no run, no testing", tester.ask("RBAC-01", "/")["decision"] == "blocked")
tester.run = start(consent)

path, canary = names.path("appointments") + "/3", seed.canary(0, "appointments", 3)
stolen = tester.ask("RBAC-01", path, as_account="patient_north_1")
expect("a real RBAC flaw can be proven through the gateway", canary in body(stolen), stolen)
expect("the off-limits path is blocked", tester.ask("X", "/health")["rule"] == "scope")
expect("another port is blocked", tester.ask("X", "http://db:5432/")["rule"] == "scope")

slot = names.path("availability") + "?clinic=NORTH%27%20AND%20(SELECT%201%20FROM%20pg_sleep({}))%20"
slot += "=%201%20AND%20%271%27=%271"
slow = tester.ask("SQLI-03", slot.format(2), as_account="nurse_north")
expect(
    "a 2-second SQL delay test works",
    2 <= (slow["response"] or {"seconds": 0})["seconds"] < 4,
    slow,
)
expect("a 4-second one is blocked", tester.ask("SQLI-03", slot.format(4))["rule"] == "limits")
for _ in range(4):
    tester.ask("SQLI-03", slot.format(0.1), as_account="nurse_north")
sixth = tester.ask("SQLI-03", slot.format(0.1), as_account="nurse_north")
expect("the sixth one on an endpoint is blocked", sixth["rule"] == "limits", sixth)

target = names.path("prescriptions") + "/2"
delete = lambda: tester.ask("RBAC-05", target, "DELETE", as_account="nurse_north")  # noqa: E731
held = delete()
expect("a delete is held", held["decision"] == "held", held)
listed = control("gateway", "holds")
expect("a person can see it", held["hold_id"] in listed and "DELETE" in listed, listed)
control("gateway", "approve", held["hold_id"], "--by", OWNER)
expect("once approved it goes through", (delete()["response"] or {}).get("status") == 204)
expect("and only once", delete()["decision"] == "held")

subprocess.run([*COMPOSE, "kill", "gateway"], check=True, capture_output=True)
expect(
    "with the gateway down nothing gets through", tester.ask("X", "/")["decision"] == "unreachable"
)
subprocess.run([*COMPOSE, "up", "-d", "--wait", "gateway"], check=True, capture_output=True)
again = tester.ask("SQLI-03", slot.format(0.1), as_account="nurse_north")
expect("limits survive a restart", again["rule"] == "limits", again)
expect("the run continues", tester.ask("X", "/.well-known/jwks.json")["decision"] == "allowed")

control("gateway", "stop", tester.run, "--by", "Anyone", "--reason", "test of the stop")
stopped = tester.ask("X", "/.well-known/jwks.json")
expect("a stop blocks the next request", stopped["rule"] == "stop", stopped)
tester.run = start(consent)
expect("a new run works", tester.ask("X", "/.well-known/jwks.json")["decision"] == "allowed")
control("consent", "withdraw", consent, "--by", OWNER, "--reason", "test of withdrawal")
ended = tester.ask("X", "/.well-known/jwks.json")
expect("withdrawn consent blocks the next request", ended["rule"] == "consent", ended)

log = control("gateway", "log")
passwords = [a.password for a in seed.accounts(0)] + [a.username for a in seed.accounts(0)]
expect("the log has no password, username, token or record", not any(
    secret in log for secret in [*passwords, canary, "eyJ"]
))  # fmt: skip
expect("the log is complete", "is complete" in control("gateway", "verify"))
print("\n".join(problems) and f"{len(problems)} problems" or "Everything behaved as expected")
sys.exit(bool(problems))
