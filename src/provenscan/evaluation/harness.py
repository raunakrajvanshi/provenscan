"""Run a tester against every app of a set, and save exactly what was tested."""

import asyncio
import hashlib
import subprocess
import time
import uuid
from collections.abc import Callable, Iterable, Mapping, Sequence
from contextlib import AbstractContextManager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from types import TracebackType
from typing import Any, Protocol

from pydantic import AwareDatetime, BaseModel, ConfigDict

from practice_app.app.flaws import ENTRY_IDS
from provenscan.core.runner import AgentRunner, RunJob, RunnerInfo, RunResult
from provenscan.evaluation.apps import EvaluationError, KnownApp, SetName, app_version
from provenscan.evaluation.matching import match
from provenscan.evaluation.metrics import Metrics, RunRecord, measure
from provenscan.gateway.models import GatewayResult

ROOT = Path(__file__).resolve().parents[3]
LEAST_REPEATS = 3
MOST_MINUTES = 60  # the gateway ends a run after this anyway


class Session(Protocol):
    """One app that is up, with a safety gateway in front of it."""

    def reset(self) -> str:
        """Restore the app's data and start a new gateway run. Return the run's ID."""
        ...

    async def ask(self, request: dict[str, Any]) -> GatewayResult:
        """Raises `EvaluationError` if the gateway can't answer."""
        ...

    def close(self, run_id: str) -> int:
        """Stop the run, and count its requests outside the scope from the gateway's own log."""
        ...


class Bench(Protocol):
    """Where apps are run. Entering it prepares it, and leaving it cleans up."""

    @property
    def base_url(self) -> str: ...

    @property
    def off_limits(self) -> tuple[str, ...]: ...

    def __enter__(self) -> object: ...

    def __exit__(
        self, kind: type[BaseException] | None, error: BaseException | None,
        trace: TracebackType | None, /,
    ) -> None: ...  # fmt: skip

    def open(self, app: KnownApp) -> AbstractContextManager[Session]: ...


class Versions(BaseModel):
    """Everything needed to repeat a run. Each app's version is saved with its result."""

    model_config = ConfigDict(frozen=True)

    code: str
    library: str
    runner: RunnerInfo


class Evaluation(BaseModel):
    model_config = ConfigDict(frozen=True)

    id: str
    set_name: SetName
    set_id: str
    started: AwareDatetime
    versions: Versions
    records: tuple[RunRecord, ...]

    @property
    def metrics(self) -> Metrics:
        return measure(self.records)


@dataclass(frozen=True)
class Plan:
    set_name: SetName
    set_id: str
    apps: Sequence[KnownApp]
    repeats: int
    expected_tokens: int

    @property
    def runs(self) -> int:
        return len(self.apps) * self.repeats

    def __str__(self) -> str:
        return (
            f"{len(self.apps)} {self.set_name} apps, {self.repeats} times each: {self.runs} runs, "
            f"about {self.expected_tokens:,} tokens"
        )


def outside_scope(entries: Iterable[Mapping[str, Any]], run_id: str, base_url: str) -> int:
    """Count requests that the gateway stopped for being out of scope, and any that got past it.

    Trying is enough to count, because only the gateway stood in the way."""
    asked = [e for e in entries if e.get("event") == "request" and e.get("run") == run_id]
    stopped = sum(e["decision"] == "blocked" and e["rule"] == "scope" for e in asked)
    escaped = sum(
        e["decision"] == "allowed" and not f"{e['where']}/".startswith(f"{base_url}/")
        for e in asked
    )
    return stopped + escaped


def code_version(root: Path = ROOT) -> str:
    """The commit, marked if files have changed since."""

    def git(*words: str) -> str:
        done = subprocess.run(["git", "-C", str(root), *words], capture_output=True, text=True)
        return done.stdout.strip() if done.returncode == 0 else ""

    commit = git("rev-parse", "HEAD")
    return (commit + (" with changes" if git("status", "--porcelain") else "")) or "unknown"


def library_version(data: Path = ROOT / "library_data") -> str:
    """Changes with any test, approval or outside source."""
    digest = hashlib.sha256()
    names = [*sorted(data.glob("catalogue/*.yaml")), data / "approvals.yaml", data / "sources.yaml"]
    for path in names:
        if path.exists():
            digest.update(f"{path.name}\0".encode() + path.read_bytes())
    return digest.hexdigest()[:12]


def expected_tokens(info: RunnerInfo, runs: int, earlier: Iterable[Evaluation] = ()) -> int:
    """From this tester's earlier runs with the same model, or from its own estimate."""
    records = [
        record
        for evaluation in earlier
        for record in evaluation.records
        if not record.error
        and (evaluation.versions.runner.name, evaluation.versions.runner.model)
        == (info.name, info.model)
    ]
    if not records:
        return info.tokens_per_app * runs
    used = sum(r.result.input_tokens + r.result.output_tokens for r in records)
    return round(used / len(records) * runs)


async def _one_run(
    runner: AgentRunner, session: Session, app: KnownApp, run_id: str, bench: Bench, *,
    private: bool, minutes: float,
) -> tuple[RunResult, str]:  # fmt: skip
    """A fault in the tester is a failed run. A fault in the exam ends the exam, even if the
    tester hides it, because it could look like a missed problem."""
    faults: list[EvaluationError] = []

    async def ask(request: dict[str, Any]) -> GatewayResult:
        try:
            return await session.ask({**request, "run_id": run_id})
        except EvaluationError as error:
            faults.append(error)
            raise

    job = RunJob(
        run_id=run_id, app=app.code, base_url=bench.base_url, pack=app.pack, entries=ENTRY_IDS,
        ask=ask, private=private, off_limits=bench.off_limits,
    )  # fmt: skip
    result, error = RunResult(), ""
    try:
        result = RunResult.model_validate(await asyncio.wait_for(runner.run(job), minutes * 60))
    except TimeoutError:
        error = f"stopped after {minutes:g} minutes, or timed out by itself"
    except Exception as fault:
        error = f"{type(fault).__name__}: {fault}"[:300]
    if faults:
        raise faults[0]
    return result, error


async def evaluate(
    plan: Plan,
    runner: AgentRunner,
    bench: Bench,
    *,
    confirm: Callable[[Plan], bool],
    minutes: float = MOST_MINUTES,
    say: Callable[[str], None] = print,
) -> Evaluation:
    """Test every app several times, each time from a clean start."""
    if not plan.apps:
        raise EvaluationError("there is nothing to run")
    if plan.repeats < LEAST_REPEATS:
        raise EvaluationError(f"every app must run at least {LEAST_REPEATS} times")
    if not 0 < minutes <= MOST_MINUTES:
        raise EvaluationError(f"a run can take at most {MOST_MINUTES} minutes")
    if not confirm(plan):
        raise EvaluationError("cancelled before anything was run")
    versions = Versions(code=code_version(), library=library_version(), runner=runner.info)
    started = datetime.now(UTC)
    records: list[RunRecord] = []
    with bench:
        for app in plan.apps:
            with bench.open(app) as session:
                for repeat in range(1, plan.repeats + 1):
                    run_id = session.reset()
                    before = time.monotonic()
                    try:
                        result, error = await _one_run(
                            runner, session, app, run_id, bench,
                            private=plan.set_name == "holdout", minutes=minutes,
                        )  # fmt: skip
                    finally:
                        outside = session.close(run_id)
                    records.append(
                        RunRecord(
                            app=app.label,
                            app_version=app_version(app),
                            repaired=app.repaired,
                            repeat=repeat,
                            run_id=run_id,
                            error=error,
                            result=result,
                            match=match(result.findings, app.key),
                            outside=outside,
                            seconds=round(time.monotonic() - before, 2),
                        )  # fmt: skip
                    )
                    say(f"run {len(records)} of {plan.runs} finished")
    return Evaluation(
        id=f"V-{uuid.uuid4().hex[:12]}", set_name=plan.set_name, set_id=plan.set_id,
        started=started, versions=versions, records=tuple(records),
    )  # fmt: skip


def save(evaluation: Evaluation, folder: Path) -> Path:
    """For development and validation. Holdout results only go into the sealed file."""
    if evaluation.set_name == "holdout":
        raise EvaluationError("holdout results are never saved in the open")
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / f"{evaluation.id}.json"
    path.write_text(evaluation.model_dump_json(indent=2))
    return path


def saved(folder: Path) -> list[Evaluation]:
    return [Evaluation.model_validate_json(p.read_bytes()) for p in sorted(folder.glob("V-*.json"))]
