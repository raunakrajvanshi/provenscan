# Knowledge library

Tells the AI how to run each test safely, and finds guidance and project facts for it.

```
23 test entries ──> named reviewer approves ──> get("JWT-02")    exact, never a similar one
30 pinned guides ─┐
project documents ┼─> split by heading ──> words + meaning ──> top 5 with their sources
past findings ────┘                                              or nothing, if all are weak
```

`get` decides how a test is run. `search` only adds background. If an entry is missing, changed or not approved, its test doesn't run, and the AI never fills the gap from memory.

## Use it
```bash
uv run provenscan library check                    # which tests can't be used, and why
uv run provenscan library show JWT-02              # read a test
uv run provenscan library approve JWT-02 --by "Your Name"

uv run provenscan library fetch-model              # once, 133 MB
uv run provenscan library build                    # again after approving or changing anything
uv run provenscan library add --project clinic --file notes.md
uv run provenscan library search "who can cancel a booking" --project clinic --kind project
uv run provenscan library forget --project clinic
```
Project documents can be Markdown, text, JSON or YAML. An OpenAPI document is split by operation.

## Approving a test
An approval belongs to the exact words that were read. Changing even one word cancels it, and `check` lists the test again. Approvals are kept in `library_data/approvals.yaml` and belong in git. **No test is approved yet.**

The database tests also need their [templates](../../../library_data/sql_templates.yaml), which are the only database text that may be sent. They are approved together, as `SQL-TEMPLATES`, in the same way. [The database checks](../checks/sqli/README.md) say more. JWT-04 needs the [list of weak secrets](../gateway/weak_secrets.yaml), which is approved as `WEAK-SECRETS`. The gateway uses exactly the approved list, or refuses. The [rules of the score](../scoring/README.md) are approved here as `SCORE-RULES`. No test needs them, but without that approval every score is a draft. The [plain texts of the reports](../reports/plain.yaml) are approved as `PLAIN-TEXTS`. Without that, the reports say that nobody has checked them.

## For other modules
```python
library = open_library(Path("library_data"), Path("data/library.db"))
entry = library.get("JWT-02")  # raises MissingEntry with the reason
found = library.search("sort order", project_id="clinic", kinds=["project"])
prompt = for_model(found)  # marks project text as untrusted
```
Ask for project facts with `kinds=["project"]`. In a search of everything, the long guides can crowd out a short project note.

## How it keeps projects apart
- Every search names a project. The filter is part of the database query, so other projects' text is never read, ranked or counted.
- Project documents and findings are marked as untrusted. `for_model` puts them between markers that change each time, so text inside can't fake the end marker.
- `forget` overwrites the project's text and vectors, then rebuilds the file. Search results are never stored.
- The search model runs on this computer. Only `fetch-model` uses the network, and the model's hash is checked each time it loads.

## How well it works
See the [measured results](../../../reports/retrieval.md). Repeat them with `uv run provenscan library measure --report reports/retrieval.md`. Run it after changing the entries, guides, search model or questions. The questions are in [questions.yaml](../../../library_data/questions.yaml).

## Outside sources
[sources.yaml](../../../library_data/sources.yaml) records the version, licence, address and hash of each one, and [NOTICE.md](../../../library_data/guides/NOTICE.md) gives credit. `uv run python library_data/fetch.py` downloads them again and checks them. A guide that doesn't match its hash stops the build.

## Limits of this version
- **Names are typed, not verified,** as in the consent module.
- **Markers help but don't make project text safe.** The gateway's rules are what stop a misled AI.
- **A topic close to security can still get a weak match,** such as cross-site scripting, which the library doesn't cover.
- **`forget` cleans the library's file.** Backups and copies need deleting separately, and a disk may keep old blocks for a while.
- **English only.**
