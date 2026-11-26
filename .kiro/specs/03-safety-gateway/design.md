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

[control: approve, stop, resume] ──> records shared with the gateway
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
    reason: str
    hold_id: str | None
    evidence_id: str | None
    response: SafeResponse | None
```
Rules run in this order: stop state, consent, scope, method, limits, approval. The first failure ends evaluation.

`Gateway.handle` is the tester's only entry. `Control` holds what people do: `start_run`, `waiting`, `decide`, `stop` and `resume`. It has no web address, so the tester can't call it.

### Decisions made while building
- **Addresses:** the gateway refuses any address that programs could read in two ways, rather than trying to normalise it. It connects to the IP address it checked and never looks the name up again.
- **Approved addresses** are fixed when a person starts a run. If a test copy moves, start a new run.
- **Held requests:** the tester sends the same request again after approval. A keyed digest matches the two.
- **Stop:** a stop and a decision to send are both locked transactions on one database, and both write the log. So no later request can be allowed.
- **Tokens** are removed from every reply. Module 09 needs a way to refer to a token without seeing it, and should add it here.

## Data models
A request entry holds its number, time, run, check ID, account alias, method, endpoint, request digest, decision and rule. Endpoints are logged without IDs, test values or query text. A second entry records the reply: status, time taken, and the ID and digest of the evidence. People's actions are logged with their name and reason.

Each entry is sealed with a secret key over its content and the seal before it, and a sealed marker shows if the newest entries were removed.

## Correctness properties
- **P1:** For any URL outside the approved scope, no packet reaches a target. Validates: 1.1, 1.2, 1.4
- **P2:** After a stop, no request with a later sequence number is allowed. Validates: 4.1
- **P3:** One approval permits at most one request, with the same digest. Validates: 3.3
- **P4:** Removing or editing a log entry breaks verification. Validates: 5.3

## Error handling
Every internal error results in `blocked`. Target timeouts are returned to the tester as results and are not retried automatically.

## Testing strategy
A bypass suite covers redirects, alternate address formats, DNS changes, encoded paths, mixed-case hosts and user-info in URLs. Generated addresses are judged by address readers that share no code with the gateway. `deploy/check.sh` repeats the main cases in real containers. **Release rule:** the suite must have zero escapes.
