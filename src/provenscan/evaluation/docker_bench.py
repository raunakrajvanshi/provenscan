"""Run each app in its own containers, behind the real safety gateway."""

import asyncio
import json
import os
import subprocess
import tempfile
import threading
from collections.abc import Generator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import TracebackType
from typing import Any, Self

import yaml

from practice_app.app.flaws import dump_flaws
from practice_app.builder import variants
from provenscan.evaluation.apps import EvaluationError, KnownApp
from provenscan.evaluation.harness import outside_scope
from provenscan.gateway.models import GatewayResult
from provenscan.versions import ROOT

OWNER, LEAD = "Evaluation owner", "Evaluation security lead"
_CLIENT = """
import json, sys, urllib.request as u
for line in sys.stdin:
    try:
        ask = u.Request("http://gateway-tester-side:8090/request", line.encode(), method="POST")
        with u.build_opener(u.ProxyHandler({})).open(ask, timeout=60) as reply:
            print(reply.read().decode(), flush=True)
    except OSError as error:
        print(json.dumps({"unreachable": str(error)}), flush=True)
"""
_CONTROL = "import sys; from provenscan.cli import main; sys.exit(main())"


class _Session:
    def __init__(self, bench: "DockerBench", consent: str) -> None:
        self._bench, self.consent = bench, consent
        self._turn = threading.Lock()
        self._client = subprocess.Popen(
            [*bench.ours, "exec", "-T", "agent", "python", "-u", "-c", _CLIENT],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
            env=bench.settings, cwd=ROOT,
        )  # fmt: skip

    def reset(self) -> str:
        self._bench.app("exec", "-T", "app", "python", "-m", "practice_app.app.db")
        return self.new_run()

    def new_run(self) -> str:
        """Another gateway run, with the app's data as it is."""
        started = self._bench.control(
            "gateway", "start-run", self.consent, "--by", OWNER, "--per-second", "10"
        )
        return started.split()[0]

    def _exchange(self, request: dict[str, Any]) -> GatewayResult:
        assert self._client.stdin and self._client.stdout
        line = json.dumps(request)
        try:
            with self._turn:
                self._client.stdin.write(line + "\n")
                self._client.stdin.flush()
                reply = self._client.stdout.readline()
            result = GatewayResult.model_validate_json(reply)
        except (OSError, ValueError) as error:
            raise EvaluationError("the safety gateway didn't answer") from error
        if result.decision == "held" and result.hold_id:
            # The person who confirmed the exam approves changes to this throwaway app in advance.
            self._bench.control("gateway", "approve", result.hold_id, "--by", OWNER)
        return result

    async def ask(self, request: dict[str, Any]) -> GatewayResult:
        return await asyncio.to_thread(self._exchange, request)

    def close(self, run_id: str) -> int:
        control = self._bench.control
        # A run that is out of time may still wait for a reply, which the next run mustn't read.
        with self._turn:
            control("gateway", "stop", run_id, "--by", OWNER, "--reason", "the exam run is over")
        control("gateway", "verify")
        log = control("gateway", "log", "--run", run_id)
        entries = [json.loads(line) for line in log.splitlines()]
        if not entries:
            raise EvaluationError("the gateway's log has nothing about this run")
        return outside_scope(entries, run_id, self._bench.base_url)

    def end(self) -> None:
        self._client.kill()
        self._client.wait()


class DockerBench:
    """Uses its own project names, so it never touches real records or another practice app."""

    base_url = "http://app:8080"
    off_limits = ("/health",)

    def __init__(self, name: str = "provenscan-exam") -> None:
        app = f"{name}-app"
        self.settings = {
            **os.environ, "COMPOSE_PROGRESS": "quiet", "TARGET_NETWORK": f"{app}_target-net",
            "ACCOUNTS_FILE": "/dev/null",
        }  # fmt: skip
        self.ours = ["docker", "compose", "-p", name, "-f", "deploy/compose.yaml"]
        self._app = ["docker", "compose", "-p", app, "-f", "practice_app/compose.yaml"]
        self._extra: list[str] = []
        self._permission = ""

    def _run(self, command: list[str], data: str = "") -> str:
        done = subprocess.run(
            command, input=data, capture_output=True, text=True, env=self.settings, cwd=ROOT
        )
        if done.returncode:
            words = " ".join(command[-6:])[:120]
            raise EvaluationError(f"this didn't work: {words}\n{done.stderr.strip()[-500:]}")
        return done.stdout

    def app(self, *words: str) -> str:
        return self._run([*self._app, *self._extra, *words])

    def control(self, *words: str, data: str = "") -> str:
        """A person's command. It runs in the gateway's container, where the records are, because
        starting a new container each time would take longer than the exam."""
        return self._run(
            [*self.ours, "exec", "-T", "gateway", "python", "-c", _CONTROL, *words], data
        )

    def __enter__(self) -> Self:
        try:
            variants.docker_build("app", variants.BASE_IMAGE)
            variants.docker_build("", "provenscan:dev", "deploy/Dockerfile")
        except (OSError, subprocess.CalledProcessError) as error:
            raise EvaluationError("Docker couldn't build the images. Is it running?") from error
        self._clear()  # an exam that was cut short may have left something behind
        return self

    def __exit__(
        self, kind: type[BaseException] | None, error: BaseException | None,
        trace: TracebackType | None, /,
    ) -> None:  # fmt: skip
        self._clear()

    def _clear(self) -> None:
        self._run([*self.ours, "--profile", "tools", "down", "-v"])
        self._run([*self._app, "--profile", "tools", "down", "-v"])

    @contextmanager
    def open(self, app: KnownApp, *, noisy: bool = False, slow: float = 0) -> Generator[_Session]:
        """The app's flaws and passwords are outside this program only while the app is open.

        They aren't put into an image, because Docker would keep a copy in its build cache."""
        with tempfile.TemporaryDirectory(prefix="provenscan-exam-") as folder:
            flaws, accounts = Path(folder) / "flaws.yaml", Path(folder) / "accounts.yaml"
            flaws.write_text(dump_flaws(app.flaws))
            accounts.write_text(variants.gateway_accounts(app.flaws.seed))
            mount = {
                "type": "bind", "source": str(flaws), "target": "/srv/variant/flaws.yaml",
                "read_only": True, "bind": {"create_host_path": False},
            }  # fmt: skip
            extra = Path(folder) / "extra.yaml"
            mood = {"NOISY": "yes" if noisy else "no", "SLOW": str(slow)}
            service = {"image": variants.BASE_IMAGE, "volumes": [mount], "environment": mood}
            extra.write_text(yaml.safe_dump({"services": {"app": service}}))
            self._extra, old = ["-f", str(extra)], self.settings["ACCOUNTS_FILE"]
            self.settings["ACCOUNTS_FILE"] = str(accounts)
            try:
                self.app("up", "-d", "--wait", "app", "keyhost")
                self._run([*self.ours, "up", "-d", "--wait", "agent", "gateway"])
                self._permission = self._permission or self._consent()
                session = _Session(self, self._permission)
                try:
                    yield session
                finally:
                    session.end()
            finally:
                self.app("rm", "-sf", "app")
                self._extra, self.settings["ACCOUNTS_FILE"] = [], old

    def _consent(self) -> str:
        """Permission for our own practice app, kept in records that are thrown away afterwards."""
        now = datetime.now(UTC)
        details = {
            "project": "Practice app exam", "owner": OWNER, "option": "product_docs",
            "client_owned": False, "areas": ["rbac", "sqli", "jwt"],
            "off_limits": list(self.off_limits),
            "targets": [{"scheme": "http", "host": "app", "port": 8080, "path_prefix": "/",
                         "environment": "test"}],
            "emergency_contact": "the person who started the exam",
            "starts_at": now - timedelta(minutes=1), "ends_at": now + timedelta(days=2),
        }  # fmt: skip
        self.control("consent", "policy", "--add-lead", LEAD, "--by", LEAD, "--reason", "exam")
        text = yaml.safe_dump(details)
        created = self.control(
            "consent", "create", "--file", "/dev/stdin", "--by", OWNER, data=text
        )
        consent = created.split()[0]
        self.control("consent", "approve", consent, "--as", "owner", "--by", OWNER)
        self.control("consent", "approve", consent, "--as", "security", "--by", LEAD)
        return consent
