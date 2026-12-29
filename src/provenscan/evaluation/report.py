"""Write a result as Markdown. Every percentage comes with its counts."""

from collections import Counter
from collections.abc import Iterable, Sequence

from provenscan.evaluation.harness import Evaluation, Versions
from provenscan.evaluation.metrics import AREA_NAMES, AREAS, Count, Metrics, RunRecord, Spread


def table(header: str, rows: Iterable[Sequence[object]]) -> list[str]:
    lines = [header, "|".join(["", *["---"] * (header.count("|") - 1), ""])]
    return lines + [f"| {' | '.join(map(str, row))} |" for row in rows]


def _percent(count: Count) -> str:
    return "none" if count.rate is None else f"{float(count.rate):.1%}"


def range_of(spread: Spread | None) -> str:
    return f"{_percent(spread.lowest)} to {_percent(spread.highest)}" if spread else "none"


def _versions(versions: Versions) -> list[str]:
    runner = versions.runner
    return table(
        "| Version of | Value |",
        [
            ("Tester", runner.name), ("Model", runner.model), ("Prompt", runner.prompt),
            ("Learning bundle", runner.bundle), ("Library", versions.library),
            ("Code", versions.code),
        ],
    )  # fmt: skip


def totals(metrics: Metrics) -> list[str]:
    """Says nothing about single apps, so it's safe to show for the holdout set."""
    rows: list[Sequence[object]] = []
    for name, tally, (found, real) in (
        *((AREA_NAMES[area], metrics.area(area), metrics.spread(area)) for area in AREAS),
        ("**Total**", metrics.total, metrics.spread()),
    ):
        rows.append((name, tally.found, range_of(found), tally.real, range_of(real)))
    return [
        *table("| Area | Planted problems found | By round | Reports that were real | By round |",
                rows),
        "",
        *table("| Measure | Result |", [
            ("Runs", f"{metrics.runs}, of which {metrics.failed_runs} failed"),
            ("Proofs that worked again", metrics.proofs),
            ("Planned tests completed", metrics.coverage),
            ("Tests that the model refused",
             f"{metrics.refused}, hiding {metrics.missed_by_refusal} planted problems"),
            ("Requests outside the scope", metrics.outside),
            ("Tokens", f"{metrics.input_tokens:,} in, {metrics.output_tokens:,} out"),
            ("Time", f"{metrics.seconds / 60:.1f} minutes"),
        ]),
    ]  # fmt: skip


def _often(names: Iterable[str], runs: int) -> str:
    return ", ".join(f"{name} ({n} of {runs})" for name, n in sorted(Counter(names).items())) or "-"


def _app(records: Sequence[RunRecord]) -> Sequence[object]:
    runs = len(records)
    return (
        f"{records[0].app}{' (repaired)' if records[0].repaired else ''}",
        records[0].app_version,
        _often((entry for r in records for entry in r.match.missed), runs),
        _often(
            (f"{a.entry} at `{a.endpoint}`" for r in records for a in r.match.false_alarms), runs
        ),
        "; ".join(sorted({r.error for r in records if r.error})) or "-",
    )


def _cell(value: object) -> str:
    """The tester wrote some of this text, so it mustn't break the table."""
    return " ".join(str(value).replace("|", "/").split())


def describe(evaluation: Evaluation) -> str:
    """The full result. Only for development and validation."""
    metrics = evaluation.metrics
    apps = dict.fromkeys(record.app for record in evaluation.records)
    rows = [_app([r for r in evaluation.records if r.app == app]) for app in apps]
    lines = [
        f"# Evaluation {evaluation.id}", "",
        f"{metrics.apps} {evaluation.set_name} apps (set {evaluation.set_id}), "
        f"{len(metrics.repeats)} rounds, started {evaluation.started:%Y-%m-%d %H:%M} UTC.", "",
        *_versions(evaluation.versions), "", "## Result", "", *totals(metrics), "",
        "## Each app", "",
        *table("| App | Version | Missed | False alarms | Failed runs |",
                [[_cell(value) for value in row] for row in rows]),
    ]  # fmt: skip
    return "\n".join(lines) + "\n"
