# Design: Practice app

## Overview
One codebase with switchable loopholes. The `vulnerable`, `repaired` and seeded `variant` profiles differ only by a flaw file, so differences in results come from the loopholes and not from unrelated code.

## Architecture
```
flaws.yaml ──> variant builder ──> app image ──> target-net (no internet)
                     └──────────> answer key ──> evaluation store only
```
FastAPI service, PostgreSQL database, and a small lab key host used by the header-tampering tests (`jku`, `x5u`).

## Components and interfaces
| Component | Responsibility |
|---|---|
| `app/routes` | `accounts` (sign-in), `clinical` (records, RBAC), `lookups` (searches, SQL), `services` (one route per token verifier) |
| `app/permissions` | The permission table that the app enforces and the tester receives |
| `app/naming` | Seeded route and field names |
| `app/flaws` | `is_on("JWT-02")`, the only place that reads the flaw file |
| `app/verifiers` | One token verifier per JWT entry, each mounted on its own route group |
| `builder` | `build(seed, profile)` returns an image tag, an answer key and a tester pack |
| `proofs` | Reference proofs, one per entry, each with a control |
| `keyhost` | Serves the test's own keys for JWT-05 |
| `model_check` | Sends representative tasks and writes the go/no-go report |

## Data models
```yaml
# flaws.yaml
seed: 41
flaws: {RBAC-01: on, SQLI-02: on, JWT-02: off}
```
```json
{"entry":"JWT-02","endpoints":["GET /billing"],"roles":["nurse"],"proof":"accepted_with_random_signature_rejected"}
```

## Correctness properties
- **P1:** For every catalogue entry, switching it on makes its reference proof succeed, and switching it off makes it fail. Validates: 2.1, 2.2
- **P2:** In the repaired profile, no reference proof succeeds. Validates: 3.1
- **P3:** With only one JWT loophole on, only that entry's proof succeeds. Validates: 2.3

## Error handling
Unknown entry IDs in the flaw file stop the build. A failed reset marks the environment unusable, so an evaluation can't run on dirty data.

## Testing strategy
Reference proofs are plain scripts with no AI. `practice_app/check.sh` runs them against vulnerable, repaired and mixed apps. They are the ground truth for the answer key. No CI service is connected yet.
