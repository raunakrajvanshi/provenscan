"""Made-up findings and test endings for the score."""

from provenscan.consent.models import Option
from provenscan.findings.models import State
from provenscan.library.catalogue import ENTRY_IDS
from provenscan.scoring.rules import read_rules
from provenscan.scoring.score import Coverage, Ending, How, ScoredFinding, ScoreResult, score

RULES = read_rules()


def found(
    severity: str, area: str = "RBAC", *, name: str = "", state: State = "confirmed",
    endpoints: int = 1, code_only: bool = False,
) -> ScoredFinding:  # fmt: skip
    return ScoredFinding(
        id=name or f"F-{area}-{severity}", entry_id=f"{area}-01", severity=severity, state=state,
        endpoints=endpoints, code_only=code_only,
    )  # fmt: skip


def covered(
    *, option: Option = "product_docs", waiting: tuple[str, ...] = (), **how: How
) -> Coverage:
    """Every test is completed, except those named here: `JWT_07="missing"`, or a whole `JWT`."""
    tests = [
        Ending(entry_id=one, how=how.get(one.replace("-", "_"), how.get(one[:-3], "completed")))
        for one in ENTRY_IDS
    ]
    return Coverage(tests=tuple(tests), option=option, waiting=waiting)


def result(*findings: ScoredFinding, coverage: Coverage | None = None) -> ScoreResult:
    return score(findings, coverage or covered(), RULES)
