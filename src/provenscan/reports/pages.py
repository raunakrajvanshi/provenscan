"""Turn report data into pages. Whatever comes from outside is escaped and shown as text."""

from collections.abc import Collection, Sequence
from datetime import UTC, datetime
from functools import cache
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, StrictUndefined

from provenscan.reports.data import ProjectSummary, ReportData
from provenscan.scoring.score import ScoreResult

FOLDER = Path(__file__).parent
STYLE = (FOLDER / "style.css").read_text()
OPTIONS = {
    "product_docs": "Option 1: the product and its documents",
    "product_docs_code": "Option 2: the product, its documents and its code",
}
MEANING = {
    "critical": "Fix it now. While it's open, the score stays very low.",
    "high": "Fix it soon. While it's open, the score is limited.",
    "medium": "Plan the fix.",
    "low": "Fix it when you work on this part anyway.",
}
COMPARE = {
    "first": "This is the first check",
    "no number": "Not available, because one of the two has no score",
    "other rules": "Not directly comparable, because the rules changed",
    "other tests": "Not directly comparable, because the tests changed",
    "": "Not available",
}


def shown(value: object) -> str:
    """Control characters and marks that turn the text around are written out."""
    return "".join(
        one if one.isprintable() or one == "\n" else f"\\x{ord(one):02x}" for one in str(value)
    )


def _first_up(text: str) -> str:
    """Unlike `capitalize`, this leaves names in the text as they are."""
    return text[:1].upper() + text[1:]


def _day(at: datetime) -> str:
    return f"{at.astimezone(UTC).day} {at.astimezone(UTC):%B %Y}"


def _moment(at: datetime) -> str:
    return f"{at.astimezone(UTC):%Y-%m-%d %H:%M} UTC"


def _option(name: str | None) -> str:
    return OPTIONS.get(name or "", "Not available")


def _change(one: ProjectSummary) -> str:
    if one.change is None:
        return COMPARE[one.compare]
    points = "point" if abs(one.change) == 1 else "points"
    direction = "up" if one.change > 0 else "down"
    return f"{abs(one.change)} {points} {direction}" if one.change else "No change"


def _share(result: ScoreResult) -> str:
    """Rounded down, so that 79.96% never looks like 80%."""
    tenths = 1000 * result.completed // result.counted
    return f"{tenths // 10}.{tenths % 10}"


@cache
def _environment() -> Environment:
    made = Environment(
        loader=FileSystemLoader(FOLDER / "templates"), autoescape=True, undefined=StrictUndefined,
        trim_blocks=True, lstrip_blocks=True,
    )  # fmt: skip
    made.filters.update(
        shown=shown, day=_day, change=_change, share=_share, meaning=MEANING.__getitem__,
        moment=_moment, option=_option, first_up=_first_up,
    )  # fmt: skip
    return made


def _page(name: str, viewer: str = "", *, download: bool = False, **values: Any) -> str:  # noqa: ANN401
    """A download carries its own style and has no links to the site."""
    style = STYLE if download else ""
    return _environment().get_template(name).render(viewer=viewer, inline_style=style, **values)


def sign_in(problem: str = "") -> str:
    return _page("sign_in.html", problem=problem)


def message(heading: str, text: str, viewer: str = "") -> str:
    return _page("message.html", viewer, heading=heading, text=text)


def projects(found: Sequence[ProjectSummary], open_to_viewer: Collection[str], viewer: str) -> str:
    made_with = {(one.rules_version, one.tests_version) for one in found if one.total is not None}
    return _page("projects.html", viewer, projects=found, open_to_viewer=open_to_viewer,
                 mixed=len(made_with) > 1)  # fmt: skip


def report(data: ReportData, viewer: str = "", *, download: bool = False) -> str:
    return _page("report.html", viewer, download=download, data=data)


def technical(data: ReportData, viewer: str = "", *, download: bool = False) -> str:
    return _page("technical.html", viewer, download=download, data=data)
