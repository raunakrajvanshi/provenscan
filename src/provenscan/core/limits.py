"""How much one job and one run may use. The AI can't raise these."""

from dataclasses import dataclass, field
from time import monotonic

from provenscan.core.planner import Ledger


@dataclass(frozen=True)
class Limits:
    model_calls: int
    tool_calls: int
    tokens: int
    """Checked before each call to the model, so the last call can go a little over."""
    seconds: float


PER_JOB = Limits(model_calls=25, tool_calls=60, tokens=600_000, seconds=600)
# The gateway ends a run after 60 minutes, so stop a little earlier and keep the results.
PER_RUN = Limits(model_calls=400, tool_calls=1000, tokens=6_000_000, seconds=55 * 60)


@dataclass
class Used:
    model_calls: int = 0
    tool_calls: int = 0
    tokens: int = 0
    since: float = field(default_factory=monotonic)

    def reached(self, limits: Limits, *, thinking: bool = True) -> str:
        """Name the first limit that is used up, or return an empty string.

        What the model's last allowed reply asks for still counts, or its ending would be lost.
        So before a tool call (`thinking=False`), only tool calls and time matter."""
        for name, used, most in (
            ("model calls", self.model_calls, limits.model_calls),
            ("tool calls", self.tool_calls, limits.tool_calls),
            ("tokens", self.tokens, limits.tokens),
        ):
            if used >= most and (thinking or name == "tool calls"):
                return name
        return "time" if self.left(limits) <= 0 else ""

    def left(self, limits: Limits) -> float:
        return limits.seconds - (monotonic() - self.since)


def used_by_run(ledger: Ledger, run_id: str, since: float) -> Used:
    """Counted from the ledger, so it includes what was used before an interruption."""
    jobs = ledger.jobs(run_id)
    return Used(
        sum(job.model_calls for job in jobs), sum(job.tool_calls for job in jobs),
        sum(job.tokens for job in jobs), since,
    )  # fmt: skip
