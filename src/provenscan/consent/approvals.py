"""Who has to say yes, and who may."""

import unicodedata
from typing import Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict

from provenscan.consent.models import ConsentDetails, ConsentError

ApprovalKind = Literal["owner", "security", "code_sharing", "client"]


class Approval(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    kind: ApprovalKind
    by: str
    at: AwareDatetime
    reference: str | None = None


def plain_name(name: str) -> str:
    """The same text for every way of writing a name: capitals, spacing, look-alike encodings."""
    return " ".join(unicodedata.normalize("NFKC", name).casefold().split())


def same_person(first: str, second: str) -> bool:
    return plain_name(first) == plain_name(second)


def required(details: ConsentDetails) -> set[ApprovalKind]:
    kinds: set[ApprovalKind] = {"owner", "security"}
    if details.option == "product_docs_code":
        kinds.add("code_sharing")
    if details.client_owned:
        kinds.add("client")
    return kinds


def missing(details: ConsentDetails, given: tuple[Approval, ...]) -> set[ApprovalKind]:
    return required(details) - {approval.kind for approval in given}


def check(
    details: ConsentDetails,
    given: tuple[Approval, ...],
    new: Approval,
    security_leads: tuple[str, ...],
) -> None:
    """Refuse an approval that isn't needed, isn't from the right person or lacks a reference."""
    if new.kind not in required(details):
        raise ConsentError(f"this permission doesn't need the {new.kind} approval")
    if new.kind not in missing(details, given):
        raise ConsentError(f"the {new.kind} approval was already given")
    if new.kind == "owner" and not same_person(new.by, details.owner):
        raise ConsentError(f"only the owner, {details.owner}, can give the owner approval")
    if new.kind in ("security", "code_sharing") and not any(
        same_person(new.by, lead) for lead in security_leads
    ):
        raise ConsentError(f"only a security lead can give the {new.kind} approval")
    if new.kind == "client" and not (new.reference or "").strip():
        raise ConsentError("the client approval needs a reference to the client's written approval")
    pair = {"owner": "security", "security": "owner"}
    if any(a.kind == pair.get(new.kind) and same_person(a.by, new.by) for a in given):
        raise ConsentError("the owner and security approvals must come from different people")
