# Code inspection (Option 2)

Reads a copy of the project's code to find causes and to say what to test first. Code alone proves nothing here: a place counts only once a live test has shown the problem on the product.

## Use it
```bash
uv sync --group code                                # Semgrep, included by default
uv run provenscan code install-scanner              # Gitleaks 8.30.1 into data/, once
uv run provenscan code ready                        # what is still missing

uv run provenscan code inspect CONSENT RUN          # copy, hide secrets, scan, delete
uv run provenscan code compare RUN                  # link places to proven findings
uv run provenscan code show RUN
uv run provenscan code history RUN
uv run provenscan code cleanup                      # copies that a program left behind
```
`RUN` is the ID of the gateway run that the live tests use. `provenscan score make RUN` compares by itself.

## What it needs
A [permission](../consent/README.md) for Option 2 with three approvals: the owner's, a security lead's, and one for sharing the code with the AI provider. If a client owns the code, theirs too. It's asked for again before every look, and watched in between. When it ends, the copy is deleted at once.

## What happens to the code
1. **Copy.** Only the approved commit and folders, without the history. Nothing is checked out, built, installed or run. Links and other repositories inside it aren't followed.
2. **Leave out.** Environment files, keys, data dumps, packed files, other settings of scanners, and everything that isn't text. The report says how many, and why.
3. **Hide secrets.** Gitleaks and our own patterns look at every file. Each value becomes `[SECRET-REMOVED:kind]`, everywhere, and line numbers stay the same. Then both look again. **If one of them fails or still finds something, the inspection stops.**
4. **Look.** Semgrep applies [our rules](rules/). The project's settings and "skip this" comments have no effect. Nothing is sent anywhere.
5. **Read.** With Option 2, the AI gets four more tools: list, search and read the copy, and note a place. What it reads is marked as untrusted.
6. **Delete.** At the end, on withdrawal, or by the next start if a program was cut off. The record says when.

## What comes out
| Thing | Has | Counts? |
|---|---|---|
| Lead | Test, file, line, reason, the pages that use this code, the test to carry out | No |
| Confirmed lead | The same, linked to a proven finding on that page | The finding does |
| Needs review | A lead that no live test confirmed | No. The report lists it separately |
| Secret | Kind, file and line. **Never the value** | No. The owner is asked to replace it |
| Not inspected | Other languages, and files that couldn't be read completely | It's never called clean |

Leads also change the order of the live tests: cases on the pages that they name come first.

## Does it help?
[The measurement](../../../reports/code-inspection.md) compares both options on the same practice apps, without an AI.

## Limits of this version
- **No scanner finds every secret.** Replace secrets that are stored in code, whether or not they were found.
- **The rules cover Python only.** The AI can read other languages, but no rule looks at them.
- **The rules were written with the practice apps in view.** Expect fewer places and more wrong leads on a real product.
- Which pages use a line is worked out by name. It can name a page too many, or none.
- The AI's part has been tested with a scripted model only.
- The repository must be reachable with the rights of the person who runs this. Nothing asks for a password.

## Checks
```bash
uv run pytest tests/test_code_*.py tests/test_practice_source.py tests/test_evaluation_options.py
uv run pytest -m secret_scanner                     # with the real Gitleaks
uv run python deploy/checks/options.py --all        # both options in containers, run it alone
```
