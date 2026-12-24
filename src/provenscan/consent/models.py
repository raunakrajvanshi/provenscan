"""What an owner agrees to: the product, the option, the limits and the people."""

import re
from collections.abc import Mapping
from datetime import timedelta
from typing import Any, Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, ValidationError, model_validator

Option = Literal["product_docs", "product_docs_code"]
Area = Literal["rbac", "sqli", "jwt"]
MAX_DAYS = 30
KEEP_DAYS = 30
_HOST = re.compile(r"[a-z0-9]([a-z0-9.-]*[a-z0-9])?|\[[0-9a-f:]+\]")
_ODD_PATH = re.compile(r"[*?#%;\\\s]|//|(^|/)\.{1,2}(/|$)")
_COMMIT = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")


def _is_exact_path(text: str) -> bool:
    return text.startswith("/") and not _ODD_PATH.search(text)


class ConsentError(Exception):
    """The request isn't allowed. The message says why, in plain words."""


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)


class Target(_Strict):
    """One exact address. Wildcards aren't possible."""

    scheme: Literal["http", "https"]
    host: str
    port: int = Field(ge=1, le=65535)
    path_prefix: str
    environment: Literal["test", "live"]

    @model_validator(mode="after")
    def _exact_test_address(self) -> "Target":
        if self.environment == "live":
            raise ValueError("live systems can't be tested, use a test copy")
        if not _HOST.fullmatch(self.host):
            raise ValueError("host must be one exact lower-case name or address")
        if not _is_exact_path(self.path_prefix):
            raise ValueError("path_prefix must start with / and be exact")
        return self


class CodeScope(_Strict):
    """The code that Option 2 may read: one repository at one commit."""

    repository: str = Field(min_length=1)
    commit: str
    folders: tuple[str, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def _exact_commit(self) -> "CodeScope":
        if not _COMMIT.fullmatch(self.commit):
            raise ValueError("commit must be a full commit ID, not a branch or short ID")
        if any(f.startswith("/") or ".." in f.split("/") for f in self.folders):
            raise ValueError("folders must stay inside the repository")
        return self


class ConsentDetails(_Strict):
    """Every field must be stated, except `code_scope` and `keep_details_days`.

    `off_limits` may be an empty list, but not left out."""

    project: str = Field(min_length=1)
    owner: str = Field(min_length=1)
    option: Option
    client_owned: bool
    targets: tuple[Target, ...] = Field(min_length=1)
    areas: frozenset[Area] = Field(min_length=1)
    off_limits: tuple[str, ...]
    emergency_contact: str = Field(min_length=1)
    starts_at: AwareDatetime
    ends_at: AwareDatetime
    code_scope: CodeScope | None = None
    keep_details_days: int = Field(default=KEEP_DAYS, ge=1, le=365)
    """After the end or a withdrawal, evidence is kept for this long. Then it's deleted."""

    @model_validator(mode="after")
    def _consistent(self) -> "ConsentDetails":
        if self.ends_at <= self.starts_at:
            raise ValueError("ends_at must be after starts_at")
        if not all(map(_is_exact_path, self.off_limits)):
            raise ValueError("off_limits must be exact paths that start with /")
        if self.option == "product_docs_code" and self.code_scope is None:
            raise ValueError("Option 2 needs code_scope")
        if self.option == "product_docs" and self.code_scope is not None:
            raise ValueError("Option 1 can't include code_scope")
        return self


def check_duration(details: ConsentDetails, max_days: int = MAX_DAYS) -> None:
    """Permissions last 30 days at most, or less if the security lead has said so."""
    allowed = min(max_days, MAX_DAYS)
    if details.ends_at - details.starts_at > timedelta(days=allowed):
        raise ConsentError(f"permission can last {allowed} days at most")


def parse_details(data: Mapping[str, Any], max_days: int = MAX_DAYS) -> ConsentDetails:
    """Check a request, and name every field that is missing or wrong."""
    try:
        details = ConsentDetails.model_validate(data)
    except ValidationError as error:
        problems: list[str] = []
        for item in error.errors():
            field = ".".join(str(part) for part in item["loc"])
            message = "missing" if item["type"] == "missing" else item["msg"]
            problems.append(f"{field}: {message}" if field else message)
        raise ConsentError("; ".join(problems)) from error
    check_duration(details, max_days)
    return details
