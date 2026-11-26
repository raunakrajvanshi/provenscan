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
    def set_policy(self, by, reason, *, add_lead=None, max_days=None) -> Policy: ...
    def create(self, data, by, reason="new request") -> ConsentRecord: ...
    def approve(self, consent_id, kind, by, reference=None) -> ConsentRecord: ...
    def edit(self, consent_id, changes, by, reason) -> ConsentRecord: ...
    def withdraw(self, consent_id, by, reason) -> ConsentRecord: ...
    def history(self, consent_id) -> list[Entry]: ...
    def check(self, consent_id) -> ConsentDecision: ...  # allowed, reason, state, option, scope
    def watch(self, consent_id, on_stop, finished, every=0.5) -> None: ...  # for the gateway
```

## Data models
| Field | Notes |
|---|---|
| `option` | `product_docs` or `product_docs_code` |
| `targets` | Exact host, port and path prefix. No wildcards |
| `off_limits` | Exact paths, so that the gateway can enforce them |
| `areas` | Any of `rbac`, `sqli`, `jwt` |
| `code_scope` | Repository and commit. Option 2 only |
| `approvals` | Kind, person, time |

### History
The history is the only copy of a record, in one SQLite table. The current state is the newest entry, so the two can't disagree.

- Every entry holds the person, time, action, reason and the full record after the change.
- Each entry is sealed with a secret key (HMAC-SHA256) over its own content and the seal before it. A separate sealed count shows if the newest entries were removed.
- The database refuses updates and deletions. The seals catch anyone who gets around that without the key.
- The security leads and the time limit are kept in the same history.

## Correctness properties
- **P1:** No sequence of calls reaches `active` without every required approval. Validates: 2.1, 2.2, 2.3
- **P2:** Editing any approved field always leaves the record in `draft`. Validates: 3.3
- **P3:** An expired or withdrawn record never becomes active again. Validates: 3.1, 3.2

## Error handling
If the service can't be reached, callers treat consent as absent. A broken seal blocks every record, because the history can no longer be trusted, and alerts the security lead. For now the alert is a critical log message.

## Testing strategy
Unit tests for each transition, property tests that run random call sequences for P1 to P3, and a timed withdrawal test. Until the gateway exists, a watcher in a separate process stands in for it.

## Open question
The first version records approvals by name through a command line. A real rollout needs company sign-in so approvals are tied to a verified person.
