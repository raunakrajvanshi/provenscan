"""The only tools that the AI has. No shell, no open internet, and no files of this computer.

Every framework offers exactly these, by name, with the same checks behind them.
"""

from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Annotated, Any, Literal
from urllib.parse import quote, urlencode

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from provenscan.consent.models import Target
from provenscan.gateway.models import Blocked
from provenscan.gateway.scope import check_scope, parse_url

Ending = Literal["completed", "not_applicable", "blocked", "refused"]
Reason = Annotated[str, StringConstraints(strip_whitespace=True, min_length=20, max_length=2000)]
LONGEST_RESULT = 1000  # in the trace. The gateway keeps the full reply as evidence
_PATH = "/~!$&'()*+,=:@-._%"  # everything else is encoded. An existing % is kept


class ToolFault(Exception):
    """The AI asked for something it can't have. It's told why, once."""


class NotSent(ToolFault):
    """The gateway kept the request back, so it can't have changed anything."""


class _Arguments(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class LookUpTest(_Arguments):
    entry_id: str = Field(description="Such as JWT-02")


class SearchLibrary(_Arguments):
    query: str = Field(max_length=300)
    kind: Literal["guide", "project"] = Field(
        default="guide", description="guide: security guidance. project: the owner's documents"
    )


class SendRequest(_Arguments):
    method: Literal["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"]
    path: str = Field(description="Starts with /. Never a host", max_length=4000)
    query: dict[str, str] = Field(
        default_factory=dict, description="Query values as plain text. They are encoded for you"
    )
    account: str | None = Field(
        default=None, description="Alias to sign in as. Leave out for a signed-out visitor"
    )
    headers: dict[str, str] = Field(default_factory=dict)
    body: str | None = Field(default=None, description="Usually JSON text", max_length=50_000)


class ReadEvidence(_Arguments):
    evidence_id: str
    start: int = Field(default=0, ge=0, description="First character of the body to show")


class CompareReplies(_Arguments):
    first: str = Field(description="Evidence ID")
    second: str = Field(description="Evidence ID")
    marker: str = Field(default="", description="Text to look for in both bodies", max_length=500)


class ListCases(_Arguments):
    pass


class CheckCases(_Arguments):
    cases: list[str] = Field(min_length=1, max_length=20, description="Case IDs from the list")
    query: dict[str, str] = Field(
        default_factory=dict, description="RBAC: better values for the page's required query fields"
    )
    body: str | None = Field(
        default=None, max_length=5000,
        description="RBAC: JSON fields for the test record, if the simple ones were refused",
    )  # fmt: skip
    value: str | None = Field(
        default=None, max_length=60,
        description="SQLI: an ordinary value that finds something, such as a name or a code",
    )  # fmt: skip
    quote: str | None = Field(
        default=None, min_length=20, max_length=300,
        description="JWT-07: exact words from the project's documents that say sign-out doesn't"
        " cancel tokens, if there are any",
    )  # fmt: skip


class PlaceRoute(_Arguments):
    route: str = Field(pattern=r"^[A-Z]+ /\S*$", description="As in the API document: GET /x/{id}")
    resource: str = Field(description="A resource of the permission table")
    action: str = Field(description="One of its actions in the permission table")


class ReportFinding(_Arguments):
    endpoint: str = Field(
        pattern=r"^[A-Z]+ /\S*$", description="Method and path, such as GET /notes/{id}"
    )
    accounts: list[str] = Field(description="Aliases that were used. May be empty")
    claim: Reason = Field(description="What is wrong, and how the replies show it")
    evidence_ids: list[str] = Field(min_length=1, description="Replies that show the problem")
    control_evidence_ids: list[str] = Field(
        min_length=1, description="Replies that show the control"
    )


class FinishTest(_Arguments):
    status: Ending
    reason: Reason
    evidence: list[str] = Field(
        default_factory=list[str],
        description="Evidence IDs, or exact quotes from the project's documents",
    )


class CodeList(_Arguments):
    path: str = Field(default="", max_length=500, description="A folder. Empty means everything")


class CodeSearch(_Arguments):
    text: str = Field(min_length=2, max_length=200, description="Plain text, not a pattern")
    path: str = Field(default="", max_length=500, description="A folder or file to look in")


class CodeRead(_Arguments):
    path: str = Field(max_length=500, description="A file, as in the list")
    start: int = Field(default=1, ge=1, description="First line")
    end: int | None = Field(default=None, ge=1, description="Last line")


class ReportLead(_Arguments):
    path: str = Field(max_length=500, description="The file, as in the list")
    line: int = Field(ge=1)
    reason: Reason = Field(description="What looks wrong there. Never copy a secret")
    endpoint: str = Field(
        default="", pattern=r"^([A-Z]+ /\S*)?$", max_length=500,
        description="The page that uses this code, such as GET /notes/{id}, if you know it",
    )  # fmt: skip


@dataclass(frozen=True)
class Tool:
    name: str
    description: str
    arguments: type[BaseModel]
    call: Callable[[Any], Awaitable[str]]

    @property
    def schema(self) -> dict[str, Any]:
        return self.arguments.model_json_schema()


# Adding a tool here is a safety decision. tests/test_core_tools.py fails until it's changed too.
OFFERED: dict[str, tuple[type[BaseModel], str]] = {
    "look_up_test": (LookUpTest, "Read the approved text of a test by its exact ID."),
    "search_library": (SearchLibrary, "Search security guidance or the project's documents."),
    "send_request": (
        SendRequest,
        "Send one request to the product through the safety gateway. The reply is saved, and you"
        " get its evidence ID.",
    ),
    "read_evidence": (ReadEvidence, "Read a reply from this test again, or more of a long one."),
    "compare_replies": (
        CompareReplies,
        "Compare two replies exactly: status, body, length, time, and whether each has a marker.",
    ),
    "list_cases": (
        ListCases,
        "List the cases that code worked out for this test from the owner's documents, and what it"
        " can't test.",
    ),
    "check_cases": (
        CheckCases,
        "Let code carry out cases, judge them and clean up. It also records any finding.",
    ),
    "place_route": (
        PlaceRoute,
        "For an RBAC test: say which rule of the permission table a route belongs to, if code"
        " couldn't tell. This may add cases. The owner must confirm it later.",
    ),
    "report_finding": (
        ReportFinding,
        "Report one problem with its evidence and control. Code repeats it later to prove it.",
    ),
    "finish_test": (FinishTest, "End this test with a status and a reason. Always the last step."),
}

# Offered as well, but only with Option 2. They read a copy, and nothing can change or run it.
CODE_TOOLS: dict[str, tuple[type[BaseModel], str]] = {
    "code_list": (CodeList, "List the files of the approved copy of the project's code."),
    "code_search": (CodeSearch, "Find a text in the code. You get files, line numbers and lines."),
    "code_read": (CodeRead, "Read some lines of a file. Secrets were replaced before."),
    "report_lead": (
        ReportLead,
        "Note a place in the code that looks wrong for this test. It isn't a finding. Test it on"
        " the product next.",
    ),
}


def address(base_url: str, path: str, query: dict[str, str], off_limits: tuple[str, ...]) -> str:
    """Build the full address, and refuse one that the gateway would.

    Only code writes the host, so the AI can't name another one."""
    if not path.startswith("/"):
        raise ToolFault("the path must start with / and can't name a host")
    plain, mark, tail = path.partition("?")
    url = base_url + quote(plain, safe=_PATH)
    # Brackets stay as they are, so the gateway can read how long a database is asked to wait.
    pairs = urlencode(query, quote_via=quote, safe="()")
    encoded = "&".join(part for part in (quote(tail, safe=_PATH + "?"), pairs) if part)
    url += f"?{encoded}" if encoded else mark
    try:
        base = parse_url(base_url)
        target = Target.model_validate(
            {"scheme": base.scheme, "host": base.host, "port": base.port, "path_prefix": base.path,
             "environment": "test"}
        )  # fmt: skip
        check_scope(parse_url(url), [target], off_limits)
    except Blocked as no:
        raise ToolFault(f"this wasn't sent: {no.reason}") from None
    return url
