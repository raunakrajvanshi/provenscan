"""One read-only route per token verifier. The JWT loopholes sit behind these."""

from collections.abc import Callable
from typing import Any, cast

from fastapi import FastAPI

from practice_app.app.lab import Lab, User
from practice_app.app.verifiers import Claims

SUMMARIES = {
    "reports": "Clinic reports",
    "billing": "Clinic billing summary",
    "messages": "Clinic messages",
    "devices": "Paired devices. Uses a device token",
    "documents": "Clinic documents",
    "checkin": "Check-in desk. Uses a check-in token",
    "timeline": "Clinic timeline",
    "lab_results": "Lab results",
}


def add(app: FastAPI, lab: Lab) -> None:
    n = lab.names
    Item = n.model("ServiceItem", id=int, title=str, reference=str)
    Page = n.model("ServicePage", viewer=str, items=list[cast(Any, Item)])

    def route(kind: str, summary: str) -> None:
        verify: Callable[[str], Claims] = getattr(lab.tokens, kind)
        signed_in = lab.signed_in(verify)

        def read_items(me: User = signed_in) -> Any:  # noqa: ANN401
            lab.allow(me, kind)
            items = lab.all(
                "SELECT id, title, reference FROM service_records"
                " WHERE kind = %s AND clinic_id = %s", kind, me.clinic_id,
            )  # fmt: skip
            return lab.show({"viewer": me.username, "items": items})

        app.get(n.path(kind), tags=[n.tag(kind)], summary=summary, responses=lab.docs(Page),
                name=n.tag(kind))(read_items)  # fmt: skip

    for kind, summary in SUMMARIES.items():
        route(kind, summary)
