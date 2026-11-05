# Design: Safety gateway

## Overview
An HTTP proxy with a deny-by-default rule engine. The tester asks for a request by account alias, and the gateway adds the credential. The AI never sees a password.

## Architecture
```
agent-net                     target-net
[agent] ──request──> [gateway] ──approved──> [test copy]
   │                    ├── consent check
   │                    ├── limits, approvals, stop
   │                    └── audit log
   └──> [model egress: AI provider host only]
```
Containers on `agent-net` can't route to `target-net`. This network rule holds even if the agent code is faulty.

## Components and interfaces
```python
class GatewayRequest(BaseModel):
    run_id: str
    check_id: str
    as_account: str | None
    method: str
    url: str
    headers: dict[str, str]
    body: str | None


class GatewayResult(BaseModel):
    decision: Literal["allowed", "blocked", "held"]
    rule: str
    evidence_id: str | None
    response: SafeResponse | None
```
Rules run in this order: stop state, consent, scope, method, limits, approval. The first failure ends evaluation.

## Data models
The audit entry holds `seq`, `time`, `run_id`, `check_id`, `request_digest`, `decision`, `rule`, `status`, `prev_hash` and `hash`.

## Correctness properties
- **P1:** For any URL outside the approved scope, no packet reaches a target. Validates: 1.1, 1.2, 1.4
- **P2:** After a stop, no request with a later sequence number is allowed. Validates: 4.1
- **P3:** One approval permits at most one request, with the same digest. Validates: 3.3
- **P4:** Removing or editing a log entry breaks verification. Validates: 5.3

## Error handling
Every internal error results in `blocked`. Target timeouts are returned to the tester as results and are not retried automatically.

## Testing strategy
A bypass suite covers redirects, alternate address formats, DNS changes, encoded paths, mixed-case hosts and user-info in URLs. **Release rule:** the suite must have zero escapes.
