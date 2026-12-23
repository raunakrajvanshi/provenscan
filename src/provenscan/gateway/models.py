"""What the tester may send, and what it gets back."""

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

Name = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")]
MAX_DELAY_SECONDS = 3
MAX_DELAY_TESTS = 5


class Blocked(Exception):
    """A rule said no. The tester sees both the rule and the reason."""

    def __init__(self, rule: str, reason: str) -> None:
        super().__init__(reason)
        self.rule, self.reason = rule, reason


class GatewayRequest(BaseModel):
    """One request, by account alias. The gateway adds the credential."""

    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    run_id: Name
    check_id: Name
    as_account: Name | None = None
    new_session: bool = False
    """Sign in again just for this request. The account's kept session stays as it is."""
    method: Annotated[str, StringConstraints(pattern=r"^[A-Z]{1,16}$")]
    url: str = Field(max_length=8000)
    headers: dict[str, str] = Field(default_factory=dict, max_length=50)
    body: str | None = None


class SafeResponse(BaseModel):
    """A target's reply, without passwords or tokens. It's still untrusted text."""

    model_config = ConfigDict(frozen=True)

    status: int
    headers: dict[str, str]
    body: str
    truncated: bool
    seconds: float


class GatewayResult(BaseModel):
    model_config = ConfigDict(frozen=True)

    decision: Literal["allowed", "blocked", "held"]
    rule: str
    reason: str
    evidence_id: str | None = None
    hold_id: str | None = None
    session: str | None = None
    """A name for the session that was used, so that two requests can be compared. No secret."""
    response: SafeResponse | None = None


class Limits(BaseModel):
    """Defaults are gentle. The upper bounds can't be raised, only lowered."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    per_second: int = Field(default=2, ge=1, le=10)
    total: int = Field(default=2000, ge=1, le=10_000)
    request_bytes: int = Field(default=64_000, ge=1, le=1_000_000)
    response_bytes: int = Field(default=1_000_000, ge=1, le=5_000_000)
    run_minutes: int = Field(default=60, ge=1, le=480)
    timeout_seconds: float = Field(default=15, gt=0, le=30)
    slow_seconds: float = Field(default=2, gt=0, le=10)
