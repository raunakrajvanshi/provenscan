# Design: Findings and review

## Overview
A replay engine and a small review queue. A proof is stored as a recipe that names one exact case, so code can repeat it without asking the AI.

## Architecture
```
candidate ─replay twice─> proven ─review─> confirmed ─retest─> fixed
     └─> unproven            └─> rejected      ^────reopened─────┘
```

A finding goes back to `proven`, and so to the reviewer, if it turns out to affect an endpoint that the reviewer hasn't seen.

## Components and interfaces
```python
class ProofRecipe(BaseModel):      # core/recipe.py, made by each check module
    test: str                      # the test that ran
    finds: str                     # the catalogue entry that it reported
    endpoint: str
    case: str                      # request, input, accounts and roles, in the check's own words
    hints: Hints                   # the AI's input that code accepted, such as a search word
    seen: SeenInput | None         # an input that isn't in the API document


class Replayer:                    # findings/replay.py
    async def prove(job: RunJob, recipe: ProofRecipe, worked: int = 0) -> Replay: ...
    async def retest(job: RunJob, recipe: ProofRecipe) -> Replay: ...


class FindingsService:             # findings/service.py
    def collect(ledger, run_id, project, versions) -> list[Finding]: ...
    async def prove(job, replayer) -> list[Finding]: ...
    async def retest(finding_id, job, replayer, versions) -> Finding: ...
    def confirm / reject / set_severity / merge / split(finding_id, ..., by, reason) -> Finding: ...
    def decide_test(ledger, run_id, entry_id, accept, by, reason) -> Job: ...
    def waiting(project, ledger, run_id) -> list[str]: ...     # empty means no longer a draft
```

## Decisions
- **A recipe names a case. It isn't a list of requests.** A saved request can't be sent again: its token has expired, its test record was removed, and its mark is known by now. So the check module builds the case again with new values. The requests that were really sent are kept as evidence.
- **Each replay starts from nothing:** a new check, new sessions and new controls. It shares only the recipe with the first run and with the other replay.
- **Twice means two whole replays.** Inside each, the check already repeats its proof. If the second one is held back, the first still counts, and the next run does the rest. SQLI-03 always needs two runs, because the gateway allows 5 delays for each page and run, and one replay takes 3.
- **Hiding a database error isn't a repair.** So a retest of SQLI-01 to 04 also tries the other three on the same input.
- **A clear result needs a control that got an ordinary reply.** This is checked again outside the check modules, both for "it works" and for "it's gone".
- **What rests on the AI's word stays unproven,** even if a request can be repeated. Examples are a claim that no check covers, and a route that the AI matched to a permission rule.
- **Root cause:** the entry plus the path, without the method. JWT findings and RBAC-08 have one cause per entry, because products check tokens and sessions in one place. A finding counts as fixed only if every one of its endpoints is, so a group that is too large hides nothing.
- **Fixed needs a clear "no" twice for every proof, in the same retest.** No answer, a changed page or a missing request is never a fix.
- **An algorithm that rules the flaw out counts as a clear "no".** For example, a product may replace a weak shared secret (JWT-04) with a key pair.
- **Findings belong to the project, not to one run.** A later run adds to them. If it proves a fixed one again, that one is reopened. A rejected one stays rejected.
- **Claims that nobody took in keep the report a draft.** Otherwise a run full of problems would look clean.
- **Design risks** need a severity from the reviewer before they can be confirmed.

## Data models
`Finding` holds ID, project, entry, causes, severity, state, proofs, versions, reviewer and reason. Each `Proof` holds an endpoint, accounts, the claim, its recipe, its outcome and the ID of its evidence. Evidence is a record of its own with the redacted requests and replies, accounts, versions and time.

Every change is a new entry in a sealed, append-only history, the same kind that keeps permissions.

## Correctness properties
- **P1:** No finding becomes proven without two successful replays and a valid control. Validates: 1.2
- **P2:** No finding becomes confirmed without a named reviewer. Validates: 3.1
- **P3:** An offline app never makes a finding fixed. Validates: 4.2

## Error handling
Replays blocked by consent, limits or missing approval stay pending. They are never counted as unproven. If someone changes a finding while it's being replayed, the result isn't saved, and the replay has to start again.

## Testing strategy
State tests, flaky-response simulations, and a retest against an app that is switched off, repaired or partly repaired. In real containers, every finding of a mixed app is proven, retested on a repaired copy with the same names, and reopened on the first one.
