# The AI tester

Works through the 23 tests on one product, one at a time, and reports what it finds. Code owns the plan, the limits and the tools. The AI only decides what to try within one test.

```
plan (code) ──> one job for each test ──> AI with 10 tools ─> safety gateway ──> product
     │                                          │
     └── every job ends with one status         └── reports with evidence. Code makes the cases and proves problems
```

`core/` knows no AI framework. [runners/](../runners/README.md) connects it to LangChain, Deep Agents or the Claude Agent SDK.

## What works today
| | |
|---|---|
| The whole loop with a scripted model, also in real containers | Yes |
| A run with the real model | Not tried yet. It needs approved tests and access to the AI provider |
| Proving a finding | Yes, for all 23 tests, with the [access](../checks/rbac/README.md), [database](../checks/sqli/README.md) and [token checks](../checks/jwt/README.md). Then [module 10](../findings/README.md) repeats each proof from the start |

## Use it
```bash
uv run provenscan agent ready                          # what a real run still needs
uv run provenscan evaluation run --runner langchain    # take the exam. It shows the tokens and asks first
uv run provenscan agent jobs RUN                       # each test, its ending and the coverage
uv run provenscan agent review RUN JWT-02 --accept --by "Your Name" --reason "..."
```
A real run needs:

1. All 23 tests, the database templates (`SQL-TEMPLATES`) and the weak secrets (`WEAK-SECRETS`) approved: `provenscan library show`, then `provenscan library approve`.
2. The search: `provenscan library build`.
3. Access to the AI provider: `ant auth login   # or set ANTHROPIC_API_KEY, ant CLI: https://platform.claude.com/docs/en/cli-sdks-libraries/cli/quickstart`

The model is Claude Opus 5.6. Its provider keeps the data for 30 days, so get agreement on that before testing a real product.

## How a job ends
| Status | Meaning | Checked by code |
|---|---|---|
| Completed | The steps were carried out | Every case was tried |
| Not applicable | The test can't apply here | Has evidence or an exact quote. **A person accepts or rejects it**, and [the findings desk](../findings/README.md) keeps the decision |
| Refused | The model said no | Never asked again, in other words or with another model |
| Blocked | A rule, a missing approval or an unapproved test | Something really was blocked |
| Failed | A limit, a fault, or the AI just stopped | Its evidence is kept |

**Coverage** is completed jobs divided by all jobs, leaving out only those that a person accepted as not applicable.

## Limits
| | One job | One run |
|---|---|---|
| Calls to the model | 25 | 400 |
| Tool calls | 60 | 1,000 |
| Tokens | 600,000 | 6,000,000 |
| Time | 10 minutes | 55 minutes |

These are first guesses. Change them in [limits.py](limits.py) once there are real results. The same mistake twice also ends a job.

## Lessons
The AI gets the approved advice for its own test from the [learning bundle](../learning/README.md) that is live. It stands below the rules and can't replace them. A project never gets the private advice of another. The bundle's number is saved with the run.

## If a run is interrupted
Start it again with the same run ID. Finished jobs are kept, and the interrupted one starts again. Consent is asked for first, and without a clear yes nothing continues. The gateway ends a run after 60 minutes, so this helps only within that time.

## What the AI can't do
- Use a shell, files or the internet. It has ten tools, and with Option 2 four more that read a copy of the code. If a framework offers it any other tool, the run ends before anything is done.
- Name a host. It gives a path, and code writes the address.
- See a password or a login token, or send a token of its own in a JWT test.
- Write a database test. Code fills in approved templates, and the AI may only suggest a plain word.
- Call its own report proven, or finish a test while a case is untried.
- Take orders from the product. Replies and documents are marked as untrusted, with a mark that can't be guessed. Even if the AI believed such an order, the tools and the gateway would still refuse.

## Records
`data/runs.db` holds the plans, endings and reports. `data/traces/RUN.jsonl` has one line for each step, with tokens and time. Passwords, tokens, keys and personal data are removed before anything is written. The full replies stay with the gateway. The holdout exam writes nothing here.

## Checks
```bash
uv run pytest tests/test_core_*.py tests/test_runner*.py tests/test_agent_*.py     # most of them with each framework
uv run python deploy/checks/agent.py          # one job per area in real containers, scripted model
uv run python deploy/checks/agent.py --real   # the same with the real model
```
