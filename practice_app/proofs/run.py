"""All reference proofs, and the check that results match the flaw file."""

from practice_app.proofs import rbac, sqli, tokens
from practice_app.proofs.target import Outcome, Proof, Target

PROOFS: dict[str, Proof] = {**rbac.PROOFS, **sqli.PROOFS, **tokens.PROOFS}


def run_all(target: Target) -> dict[str, Outcome]:
    return {entry: proof(target) for entry, proof in PROOFS.items()}


def mismatches(target: Target, outcomes: dict[str, Outcome]) -> list[str]:
    """A loophole must be proven exactly when it's switched on, and every control must pass."""
    problems: list[str] = []
    for entry, outcome in outcomes.items():
        expected = target.flaws.is_on(entry)
        if outcome.proven != expected:
            problems.append(f"{entry}: expected proven={expected}, got {outcome}")
        if not outcome.control_ok:
            problems.append(f"{entry}: control failed, {outcome}")
    return problems
