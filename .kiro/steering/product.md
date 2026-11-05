# Product

ProvenScan is an AI security checker that tests a project with its owner's consent, proves what it finds and gives a score out of 100.

## Two options
| | AI can use | Extra approval |
|---|---|---|
| **Option 1** | Running test copy and product docs | None beyond owner and security lead |
| **Option 2** | Option 1 plus the codebase, read-only | Sharing code with the AI provider, and the client if they own the code |

## Rules that no spec may break
1. No active consent record means no testing.
2. Test copies with made-up data only. Never live systems.
3. Every target request goes through the safety gateway.
4. Only proven problems affect the score.
5. A person reviews findings before the owner gets a final report.
6. The score comes from fixed rules, not the AI.
7. What the system learns can't remove tests or loosen safety limits.

## Out of scope
Denial of service, malware, guessing people's passwords, hiding activity, moving between systems, and testing anything without permission.
