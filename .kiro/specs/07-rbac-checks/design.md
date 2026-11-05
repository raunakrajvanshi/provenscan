# Design: RBAC and access control checks

## Overview
Code builds the role-by-action grid. The AI maps API routes to actions, chooses useful cases and explains results.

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
def build_grid(rules: PermissionTable, api: ApiMap) -> list[AccessCase]: ...
def compare(allowed: SafeResponse, denied: SafeResponse, canary: str) -> AccessVerdict: ...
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
Real test copies may not have markers. The project team adds unique text to a few test records during setup.
