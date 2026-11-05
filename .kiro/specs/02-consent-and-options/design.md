# Design: Consent and options

## Overview
A small state machine over a consent record. Other modules never read the table directly. They call `check(consent_id)`.

## Architecture
```
draft ──owner + security approve──> approved ──start time──> active ──> expired
  ^                                     │                      │
  └────────── any detail edited ────────┴──────────────────────┴──> withdrawn
```

## Components and interfaces
```python
class ConsentService:
    def create(self, draft: ConsentDraft) -> ConsentRecord: ...
    def approve(self, id: str, kind: ApprovalKind, by: str) -> ConsentRecord: ...
    def withdraw(self, id: str, by: str, reason: str) -> None: ...
    def check(self, id: str) -> ConsentDecision: ...  # state, option, scope
```

## Data models
| Field | Notes |
|---|---|
| `option` | `product_docs` or `product_docs_code` |
| `targets` | Exact host, port and path prefix. No wildcards |
| `areas` | Any of `rbac`, `sqli`, `jwt` |
| `code_scope` | Repository and commit. Option 2 only |
| `approvals` | Kind, person, time |
| `digest` | Hash over the approved fields |

## Correctness properties
- **P1:** No sequence of calls reaches `active` without every required approval. Validates: 2.1, 2.2, 2.3
- **P2:** Editing any approved field always leaves the record in `draft`. Validates: 3.3
- **P3:** An expired or withdrawn record never becomes active again. Validates: 3.1, 3.2

## Error handling
If the service can't be reached, callers treat consent as absent. A digest mismatch blocks the record and alerts the security lead.

## Testing strategy
Unit tests for each transition, property tests that run random call sequences for P1 to P3, and a timed withdrawal test with the gateway.

## Open question
The first version records approvals by name through a command line. A real rollout needs company sign-in so approvals are tied to a verified person.
