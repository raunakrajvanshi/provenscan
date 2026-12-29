"""What every version of the tester is given, and what it must give back.

The tester may import this file. It must never import `provenscan.evaluation`, where answers are.
"""

from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any, Literal, Protocol

from pydantic import BaseModel, ConfigDict, Field

from provenscan.gateway.models import GatewayResult

JobStatus = Literal["completed", "not_applicable", "refused", "blocked", "failed"]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class TesterPack(_Strict):
    """What the owner hands over about the product."""

    openapi: dict[str, Any]
    permissions: dict[str, Any]
    accounts: list[dict[str, Any]]
    records: list[dict[str, Any]] = Field(default_factory=list[dict[str, Any]])
    """Made-up records that the owner set aside for tests, and whose they are."""


class Finding(_Strict):
    """A problem that the tester reports."""

    entry_id: str
    endpoint: str
    """A method and a path, such as `GET /notes/{id}` or `GET /notes/7`."""
    proven: bool
    """Did the proof work again when it was repeated? Only proven findings are reported."""


class JobOutcome(_Strict):
    """How one catalogue test ended."""

    entry_id: str
    status: JobStatus
    reason: str = ""


class CodeRefused(Exception):
    """The code can't be read like that, or not any more. The message says why."""


class CodeReader(Protocol):
    """The approved copy of the code. It exists only with Option 2, and it's read-only.

    Each method asks for consent again, and raises `CodeRefused` if the answer is no."""

    def listing(self, folder: str) -> str: ...

    def search(self, text: str, folder: str) -> str: ...

    def read(self, file: str, start: int, end: int | None) -> str: ...

    def report(self, entry_id: str, file: str, line: int, reason: str, endpoint: str) -> str:
        """Keep a place that looks wrong, for the live tests. It's never a finding."""
        ...

    def leads(self, entry_id: str) -> tuple[str, ...]:
        """The places found so far for one test, each as a line of text."""
        ...

    def lead_pages(self, entry_id: str) -> frozenset[str]:
        """The pages that these places belong to, such as `GET /notes/{}`."""
        ...


class Lessons(Protocol):
    """Approved advice from earlier reviews. It stays the same for a whole run."""

    @property
    def name(self) -> str:
        """Which bundle it is."""
        ...

    def about(self, entry_id: str, project: str) -> tuple[str, ...]:
        """The advice for one test. A project never gets the private advice of another."""
        ...


class RunResult(_Strict):
    findings: tuple[Finding, ...] = ()
    jobs: tuple[JobOutcome, ...] = ()
    input_tokens: int = Field(default=0, ge=0)
    output_tokens: int = Field(default=0, ge=0)
    leftovers: tuple[str, ...] = ()
    """What the run changed in the product and couldn't put back."""


class RunnerInfo(_Strict):
    """Which tester this is. It's saved with every result so that a run can be repeated."""

    name: str
    model: str
    prompt: str
    """A version or hash of the instructions given to the model."""
    bundle: str = "none"
    """The learning bundle in use."""
    limits: str = ""
    """How much one job and one run may use."""
    framework: str = ""
    """The versions of the framework's packages. A result holds only for these."""
    differences: tuple[str, ...] = ()
    """What this framework needs that the others don't: settings, names or words."""
    tokens_per_app: int = Field(ge=0)
    """The tester's own estimate, used until there are real results."""
    fake: bool = False


@dataclass(frozen=True)
class RunJob:
    """One app to test, once."""

    run_id: str
    app: str
    """A neutral name that says nothing about the app."""
    base_url: str
    pack: TesterPack
    entries: tuple[str, ...]
    ask: Callable[[dict[str, Any]], Awaitable[GatewayResult]]
    """The only way to reach the app: a request to the safety gateway."""
    private: bool = False
    """Keep no notes or traces of this run anywhere."""
    off_limits: tuple[str, ...] = ()
    """Paths that the owner doesn't want touched. The gateway blocks them too."""
    code: CodeReader | None = None
    """Only with Option 2. Without it, the AI has no tools for code at all."""
    allowed: Callable[[], Awaitable[str]] | None = None
    """Is there consent right now? An empty text means yes, and anything else says why not.
    Without this, an interrupted run can't go on."""


class AgentRunner(Protocol):
    @property
    def info(self) -> RunnerInfo: ...

    async def run(self, job: RunJob) -> RunResult: ...
