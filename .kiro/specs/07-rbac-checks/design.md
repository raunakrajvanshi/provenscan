# Design: RBAC and access control checks

## Overview
Code works out who should try what, sends it, judges the replies and cleans up. The AI helps where the owner's documents leave gaps.

## Check table
| ID | Tries to | Proof | Approval |
|---|---|---|---|
| RBAC-01 | Open another user's record by ID | Other user's canary returned | No |
| RBAC-02 | Use a higher role's feature | Restricted canary or result returned | Only if it writes |
| RBAC-03 | Give itself a higher role | Role read back as changed | Yes |
| RBAC-04 | Call an action hidden on screen | Action works for the wrong role | Only if it writes |
| RBAC-05 | Change or delete with view-only access | Change read back | Yes |
| RBAC-06 | See another clinic's data | Other clinic's canary returned | No |
| RBAC-07 | Receive private fields | Field present but not allowed by the table | No |
| RBAC-08 | Keep access after role removal | Old session still returns the canary | Yes |

## Components and interfaces
```python
def load_access(permissions, accounts, records) -> Access: ...
def read_api(openapi, access: Access) -> list[Route]: ...
def build_grid(access: Access, routes: Sequence[Route]) -> Grid: ...
def compare(allowed, denied, marker: str, visitor=None) -> AccessVerdict: ...


class Checker:
    async def prepare(self, entry: str) -> list[AccessCase]: ...
    async def run(self, case: AccessCase, *, query=None, body=None) -> CheckResult: ...
```

## Data models
```yaml
- {role: nurse, action: read, resource: appointment, scope: own_clinic, allow: true}
- {role: nurse, action: read, resource: audit_log, scope: any, allow: false}
```

## Correctness properties
- **P1:** A case that the table allows is never reported as a flaw. Validates: 1.1
- **P2:** A reply without the canary or a read-back change is never proof. Validates: 3.1, 3.2

## Error handling
If the allowed user's request fails, the case is inconclusive because there is no valid comparison.

## Testing strategy
Unit tests for `compare` with login pages, empty lists and generic success replies. Then vulnerable and repaired app runs for all eight entries.

## When there are no canaries
Code looks for unique text in the allowed user's reply. If a record has none, the owner names some as its `marker`, or adds it during setup.

## Decisions made while building
- **Code carries out the cases, not the AI.** The table, the API document, the accounts and the test records are enough to work out who should try what. The AI lists the cases, runs them, places routes that code couldn't, and suggests input that the product accepts. A test can't be completed while a case is untried.
- **A flaw must work twice,** with the allowed user's request working each time. If it works only once, it's inconclusive.
- **A placement by the AI can't lead to a proven finding,** because the rule for that route didn't come from the owner.
- **Data that signed-out visitors get goes to the owner.** The table says nothing about visitors, so the rule itself may be wrong.
- **Visitors are asked only when reading.** They show whether a page is public. For a change they would show nothing new, and every change costs a person's approval. Requirement 2.1 says so now.
- **RBAC-02 or RBAC-04?** Code reads the pages that show an account its own menu. If the allowed user's menu has the page and the other's doesn't, it's RBAC-04.
- **The practice app changed for this.** Its menu listed both the audit log and the exports, so the planted RBAC-02 also fitted RBAC-04. The audit log is no longer on the menu.
- **Old and new sessions are told apart by the gateway.** `new_session` signs in for one request and keeps the usual session. The reply has a harmless name for the session, never the token.
- **Leftovers are written down before the change,** so they survive a crash.
- **`checks-only` is a tester without an AI.** It shows what the code finds by itself, so an AI's part can be measured later.

| File | What it does |
|---|---|
| `checks/rbac/table.py` | Reads and checks the owner's table, accounts and records |
| `checks/rbac/api.py` | Places the API's routes under the table's resources and actions |
| `checks/rbac/grid.py` | Works out the cases |
| `checks/rbac/compare.py` | Judges the replies |
| `checks/rbac/run.py` | Sends, repeats and cleans up |
| `runners/checks_only.py` | The tester without an AI |
