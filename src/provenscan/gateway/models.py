"""What the tester may send, and what it gets back."""

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

Name = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")]
MAX_DELAY_SECONDS = 3
MAX_DELAY_TESTS = 5


class Blocked(Exception):
    """A rule said no. The tester sees both the rule and the reason."""

    def __init__(self, rule: str, reason: str) -> None:
        super().__init__(reason)
        self.rule, self.reason = rule, reason


class SignInAttempt(BaseModel):
    """Try a sign-in form as a test account. The gateway fills in the name and the password, so the
    tester never learns either. If it works, the session gets a name, and the token stays here."""

    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    account: Name
    password: Literal["right", "wrong"]
    ending: str = Field(default="", max_length=100)
    """Text to add after the account's username."""
    username_field: str = Field(default="username", max_length=100)
    password_field: str = Field(default="password", max_length=100)


class Forge(BaseModel):
    """Change a kept token before it's sent. The gateway does it, and never shows the result."""

    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    kind: Literal[
        "not-a-token", "random-signature", "no-signature", "public-key", "edited", "weak-secret",
        "own-key",
    ]  # fmt: skip
    spelling: Literal["none", "None", "NONE", "nOnE"] = "none"
    """no-signature: how the header writes it."""
    key: str = Field(default="", max_length=10_000)
    """public-key: the exact text of the product's own public key. Everybody may know it."""
    identity: Name | None = None
    """edited: a session of the test account that the token should name instead."""
    digest: str = Field(default="", max_length=64)
    """weak-secret: the exact list that a reviewer approved."""
    via: Literal["nothing", "jwk", "jku", "x5u", "kid"] = "nothing"
    """own-key: how the header points to our key."""


class TokenInfo(BaseModel):
    """What the tester may know about a token. No part of the token, and no secret."""

    model_config = ConfigDict(frozen=True)

    alg: str
    header: tuple[str, ...]
    claims: tuple[str, ...]
    """Names only."""
    key_id: str = ""
    issuer: str = ""
    audience: tuple[str, ...] = ()
    lasts: float | None = None
    """Seconds from its issue to its end."""
    weak_secret: bool = False
    """Its secret is on the list of weak ones. Which one it is stays in the gateway."""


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
    attempt: SignInAttempt | None = None
    session: Name | None = None
    """Use a session that this run opened, by its name."""
    keep_token: bool = False
    """The reply holds a new token. Keep it, and give it a name like any other session."""
    forge: Forge | None = None
    """Send a changed copy of the session's token."""

    @model_validator(mode="after")
    def _one_identity(self) -> "GatewayRequest":
        if sum(map(bool, (self.as_account, self.attempt, self.session))) > 1:
            raise ValueError("use an account, an attempt or a session, not several")
        if self.attempt and (self.method != "POST" or self.body is not None):
            raise ValueError("an attempt is a POST, and the gateway writes its body")
        if self.new_session and not self.as_account:
            raise ValueError("only an account can sign in again")
        if (self.keep_token or self.forge) and not self.session:
            raise ValueError("this needs a session")
        if self.forge and self.method not in ("GET", "HEAD"):
            raise ValueError("a changed token is only sent with a request that reads")
        if self.keep_token and self.forge:
            raise ValueError("a changed token can't be used to get a new one")
        return self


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
    """A name for the session that was used or opened. It's harmless, and works in this run only."""
    token: TokenInfo | None = None
    """About that session's token, if it's a JSON Web Token."""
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
