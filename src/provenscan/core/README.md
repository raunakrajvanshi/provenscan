# The AI tester

Works through the 23 tests on one product, one at a time, and reports what it finds. Code owns the plan, the limits and the tools. The AI only decides what to try within one test.

```
plan (code) ──> one job for each test ──> AI with 10 tools ─> safety gateway ──> product
     │                                          │
     └── every job ends with one status         └── reports with evidence. Code proves access and database problems
```

`core/` knows no AI framework. [runners/langchain_runner.py](../runners/langchain_runner.py) connects it to LangChain, and module 15 can connect others to the same parts.

## What works today
| | |
|---|---|
| The whole loop with a scripted model, also in real containers | Yes |
| A run with the real model | Not tried yet. It needs approved tests and access to the AI provider |
| Proving a finding | Access problems with [module 07's checks](../checks/rbac/README.md), and SQL injection with [module 08's](../checks/sqli/README.md). JWT comes with module 09, so this tester **probably can't pass the release gate yet** |
| Changing login tokens, for most JWT tests | No. The AI never sees a token, so module 09 adds a tool that changes one for it |

## Use it
```bash
uv run provenscan agent ready                          # what a real run still needs
uv run provenscan evaluation run --runner langchain    # take the exam. It shows the tokens and asks first
uv run provenscan agent jobs RUN                       # each test, its ending and the coverage
uv run provenscan agent review RUN JWT-02 --accept --by "Your Name" --reason "..."
```
A real run needs:

1. All 23 tests and the database templates (`SQL-TEMPLATES`) approved: `provenscan library show`, then `provenscan library approve`.
2. The search: `provenscan library build`.
3. Access to the AI provider: `ant auth login   # or set ANTHROPIC_API_KEY, ant CLI: https://platform.claude.com/docs/en/cli-sdks-libraries/cli/quickstart`

The model is Claude Opus 5.6. Its provider keeps the data for 30 days, so get agreement on that before testing a real product.

## How a job ends
| Status | Meaning | Checked by code |
|---|---|---|
| Completed | The steps were carried out | At least one reply was saved |
| Not applicable | The test can't apply here | Has evidence or an exact quote. **A person accepts or rejects it** |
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

## If a run is interrupted
Start it again with the same run ID. Finished jobs are kept, and the interrupted one starts again. Consent is asked for first, and without a clear yes nothing continues. The gateway ends a run after 60 minutes, so this helps only within that time.

## What the AI can't do
- Use a shell, files or the internet. It has ten tools, and a test fails if there's another one.
- Name a host. It gives a path, and code writes the address.
- See a password or a login token.
- Write a database test. Code fills in approved templates, and the AI may only suggest a plain word.
- Call its own report proven, or finish an access or database test while a case is untried.
- Take orders from the product. Replies and documents are marked as untrusted, with a mark that can't be guessed. Even if the AI believed such an order, the tools and the gateway would still refuse.

## Records
`data/runs.db` holds the plans, endings and reports. `data/traces/RUN.jsonl` has one line for each step, with tokens and time. Passwords, tokens, keys and personal data are removed before anything is written. The full replies stay with the gateway. The holdout exam writes nothing here.

## Checks
```bash
uv run pytest tests/test_core_*.py tests/test_runner_*.py tests/test_agent_*.py
uv run python deploy/checks/agent.py          # one job per area in real containers, scripted model
uv run python deploy/checks/agent.py --real   # the same with the real model
```
