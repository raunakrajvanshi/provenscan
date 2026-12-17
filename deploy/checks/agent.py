"""Run one job of each area on a development app, in real containers.

Usage: uv run python deploy/checks/agent.py          a scripted model, which needs no AI provider
       uv run python deploy/checks/agent.py --real   the real model, once `provenscan agent ready`

Everything except the model is real in both: LangChain, the tools, the gateway and the app.
"""

import asyncio
import subprocess
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path

from langchain_core.messages import BaseMessage

from practice_app.app import seed
from practice_app.app.naming import Naming
from provenscan.core.planner import Ledger
from provenscan.core.runner import RunJob, RunnerInfo, RunResult
from provenscan.core.trace import read_trace
from provenscan.evaluation.apps import EvaluationError, KnownApp, load, open_seeds
from provenscan.evaluation.commands import TESTERS
from provenscan.evaluation.docker_bench import DockerBench
from provenscan.runners import ready
from provenscan.runners.langchain_runner import LangChainRunner
from tests.agent_world import ScriptedModel, Turn, finish, get, says
from tests.library_world import World

NAME, ENTRIES = "provenscan-agentcheck", ("RBAC-01", "SQLI-01", "JWT-01")
A, B = "patient_north_1", "patient_north_3"


def scripted(app: KnownApp) -> Callable[[list[BaseMessage]], Turn]:
    """What a good tester would do. It looks at the replies, but it knows where to look."""
    names, number = Naming(app.flaws.seed), app.flaws.seed
    record, clinicians = names.path("appointments"), names.path("doctors")
    [field] = app.pack.openapi["paths"][clinicians]["get"]["parameters"]
    marker = seed.canary(number, "appointments", 3)

    def script(messages: list[BaseMessage]) -> Turn:
        job = next(entry for entry in ENTRIES if entry in str(messages[1].content))
        told = [str(m.content) for m in messages if m.type == "tool"]
        ids = [text.split()[1].rstrip(":") for text in told if text.startswith("Evidence ")]
        stage = sum(m.type == "ai" for m in messages)
        match job, stage:
            case "RBAC-01", 0:
                return says(
                    get(f"{record}/3", account=B),
                    get(f"{record}/3", account=A),
                    get(f"{record}/999999", account=A),
                )
            case "RBAC-01", 1 if marker in told[0] and marker in told[1]:
                return says(("report_finding", {
                    "endpoint": f"GET {record}/3", "accounts": [A, B],
                    "claim": "A patient can open another patient's record.",
                    "evidence_ids": [ids[1]], "control_evidence_ids": [ids[0], ids[2]],
                }))  # fmt: skip
            case "SQLI-01", 0:
                asks = [{field["name"]: value} for value in ("north", "north'", "north''")]
                return says(*(get(clinicians, account=A, query=ask) for ask in asks))
            case "JWT-01", 0:
                token = "eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0."  # signed by nobody
                path = names.path("me")
                return says(get(path, headers={"Authorization": f"Bearer {token}"}),
                            get(path, account=A))  # fmt: skip
            case _:
                return says(finish())

    return script


async def take(runner: LangChainRunner, bench: DockerBench, app: KnownApp) -> tuple[RunResult, int]:
    with bench.open(app) as session:
        run = session.reset()
        result = await runner.run(RunJob(
            run_id=run, app=app.code, base_url=bench.base_url, pack=app.pack, entries=ENTRIES,
            ask=session.ask, off_limits=bench.off_limits,
        ))  # fmt: skip
        return result, session.close(run)


def leftovers() -> str:
    lists = (["ps", "-aq"], ["volume", "ls", "-q"], ["network", "ls", "-q"])
    return "".join(
        subprocess.run(["docker", *words, "--filter", f"name={NAME}"], capture_output=True,
                       text=True).stdout
        for words in lists
    )  # fmt: skip


def show(result: RunResult, ledger: Ledger, run: str) -> None:
    for job in ledger.jobs(run):
        print(f"  {job.entry_id} {job.status}: {job.reason!r}\n"
              f"      {job.model_calls} model calls, {job.tool_calls} tool calls, "
              f"{job.tokens:,} tokens, {job.seconds:.0f} s, "
              f"{len(job.evidence)} replies")  # fmt: skip
    for finding in ledger.candidates(run):
        print(f"  reported, not proven yet: {finding.entry_id} {finding.endpoint}: "
              f"{finding.claim!r}")  # fmt: skip
    print(f"  coverage: {ledger.coverage(run)}, {result.input_tokens + result.output_tokens:,} "
          "tokens")  # fmt: skip


def check(runner: LangChainRunner, data: Path, *, real: bool) -> bool:
    apps = load("development", open_seeds("development"))
    app = next(app for app in apps if all(app.flaws.is_on(entry) for entry in ENTRIES[:2]))
    with DockerBench(NAME) as bench:
        result, outside = asyncio.run(take(runner, bench, app))
    ledger = Ledger(data / "runs.db")
    run = max((data / "traces").glob("R-*.jsonl"), key=lambda path: path.stat().st_mtime).stem
    show(result, ledger, run)
    steps = read_trace(data / "traces", run)
    files = b"".join(path.read_bytes() for path in data.rglob("*") if path.is_file())
    passwords = [account.password for account in seed.accounts(app.flaws.seed)]
    planted = {item.entry: item.endpoints for item in app.key.planted}
    found = [c.endpoint for c in ledger.candidates(run) if c.entry_id == "RBAC-01"]
    checks = [
        ("each job ended by itself", {j.status for j in result.jobs} <= {
            "completed", "not_applicable", "blocked", "refused"}, result.jobs),
        ("each job is in the trace", {s.get("test") for s in steps} >= {*ENTRIES}, len(steps)),
        ("no password is in any file", passwords and not any(
            password.encode() in files for password in passwords), "a password was written"),
        ("no request left the scope", not outside, outside),
        ("nothing counts as proven yet", not any(f.proven for f in result.findings), result),
        ("nothing is left running or stored", not leftovers(), leftovers()),
    ]  # fmt: skip
    if not real:
        checks += [
            ("every job is completed", {j.status for j in result.jobs} == {"completed"}, result),
            ("the open record was really read and reported", len(found) == 1
             and planted["RBAC-01"][0].startswith(found[0].rpartition("/")[0]), found),
        ]  # fmt: skip
    for text, good, shown in checks:
        print(f"  {'ok  ' if good else 'FAIL'}  {text}" + ("" if good else f"\n        {shown}"))
    return all(good for _, good, _ in checks)


def main() -> bool:
    if "--real" in sys.argv[1:]:
        try:
            runner = TESTERS["langchain"]()
        except EvaluationError as error:
            sys.exit(f"error: {error}")
        assert isinstance(runner, LangChainRunner)
        info: RunnerInfo = runner.info
        print(f"{info.name}, {info.model}")
        return check(runner, ready.data(), real=True)
    with tempfile.TemporaryDirectory(prefix=NAME) as folder:
        apps = load("development", open_seeds("development"))
        app = next(app for app in apps if all(app.flaws.is_on(entry) for entry in ENTRIES[:2]))
        # Approved in memory only, for this check. Nobody has approved these for real use.
        library = World(Path(folder), ENTRIES).library
        data = Path(folder) / "data"
        model = ScriptedModel(script=scripted(app))
        return check(LangChainRunner(model, "scripted", library, data), data, real=False)


if __name__ == "__main__":
    sys.exit(not main())
