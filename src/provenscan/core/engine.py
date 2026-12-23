"""Work through the plan, one job at a time. The framework only drives the AI inside a job."""

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import replace

from provenscan.checks.rbac.table import TableError
from provenscan.core import prompts
from provenscan.core.limits import used_by_run
from provenscan.core.planner import RunError
from provenscan.core.runner import Finding, JobOutcome, RunnerInfo, RunResult
from provenscan.core.session import JobSession, Over, Run
from provenscan.library.catalogue import LibraryError

Drive = Callable[[JobSession], Awaitable[None]]


async def _check_consent(run: Run) -> None:
    """A run that goes on later needs a fresh yes. No way to ask means no."""
    if run.job.allowed is None:
        raise RunError("this run was interrupted, and consent can't be checked to continue it")
    try:
        why_not = await run.job.allowed()
    except Exception as error:
        raise RunError("consent couldn't be checked, so the run can't continue") from error
    if why_not:
        raise RunError(f"this run can't continue: {why_not}")


async def _one_job(run: Run, entry_id: str, drive: Drive) -> Over:
    try:
        session = JobSession(run, run.library.get(entry_id))
    except (LibraryError, TableError) as error:
        # Never run a test from the model's memory, or judge access without the owner's rules.
        return Over("blocked", str(error))
    whole = used_by_run(run.ledger, run.job.run_id, run.since)
    seconds = min(run.per_job.seconds, whole.left(run.per_run))
    limit = asyncio.timeout(seconds)
    try:
        async with limit:
            await drive(session)
    except Exception as error:
        if limit.expired():
            reason = "the job's limit was reached: time"
        else:
            reason = f"the AI loop had a fault: {type(error).__name__}: {error}"[:300]
        if not session.over:
            return Over("failed", str(run.trace.clean(reason)), session.evidence)
    return session.ended()


async def work_through(run: Run, info: RunnerInfo, drive: Drive) -> RunResult:
    """Every planned job ends with exactly one status. An interruption leaves the rest open."""
    job, ledger, trace = run.job, run.ledger, run.trace
    documents = prompts.project_text(job)
    run = replace(run, documents=documents, briefing=prompts.briefing(job, documents))
    new = ledger.start(job.run_id, job.entries, info.model_dump_json())
    if not new:
        await _check_consent(run)
    trace.add("run started" if new else "run resumed", tester=info.model_dump())
    ended: Over | None = None
    for planned in ledger.jobs(job.run_id):
        if planned.status:
            continue
        entry_id = planned.entry_id
        ledger.begin(job.run_id, entry_id)
        trace.add("job started", entry_id)
        before = asyncio.get_running_loop().time()
        if not ended and (name := used_by_run(ledger, job.run_id, run.since).reached(run.per_run)):
            ended = Over("failed", f"the run's limit was reached: {name}", ends_run=True)
        over = replace(ended, evidence=()) if ended else await _one_job(run, entry_id, drive)
        seconds = asyncio.get_running_loop().time() - before
        ledger.finish(job.run_id, entry_id, over.status, over.reason, over.evidence, seconds)
        trace.add(
            "job ended", entry_id, status=over.status, reason=over.reason,
            evidence=list(over.evidence), seconds=round(seconds, 2),
        )  # fmt: skip
        ended = ended or (over if over.ends_run else None)
    done = ledger.jobs(job.run_id)
    trace.add("run ended", coverage=str(ledger.coverage(job.run_id)),
              leftovers=ledger.leftovers(job.run_id))  # fmt: skip
    return RunResult(
        # Only code that repeated a finding can call it proven. What the AI reports is a claim.
        findings=tuple(
            Finding(entry_id=c.entry_id, endpoint=c.endpoint, proven=c.proven)
            for c in ledger.candidates(job.run_id)
        ),
        jobs=tuple(
            JobOutcome(entry_id=one.entry_id, status=one.status or "failed", reason=one.reason)
            for one in done
        ),
        input_tokens=sum(one.input_tokens for one in done),
        output_tokens=sum(one.output_tokens for one in done),
        leftovers=tuple(ledger.leftovers(job.run_id)),
    )
