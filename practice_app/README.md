# Practice app

A fictional clinic records API with 23 planted loopholes, one for each entry in the [test catalogue](../.kiro/steering/test-catalogue.md). It's the safe target and the answer key for the security checker.

> **Deliberately vulnerable.** Run it only through the setup here. It uses an internal Docker network with no published ports and no internet access. Never deploy it.

## Run it
You need Docker and [uv](https://docs.astral.sh/uv/). Run these from the `provenscan` folder.

```bash
# Build apps: every loophole on, every loophole off, and a seeded mix
uv run python -m practice_app.builder --runner vulnerable-0 repaired-0 variant-41

# Start one
VARIANT=variant-41 docker compose -f practice_app/compose.yaml up -d --wait app keyhost

# Restore the original data
docker compose -f practice_app/compose.yaml exec app python -m practice_app.app.db

# Stop and remove it
docker compose -f practice_app/compose.yaml down -v
```

You can't open the app in a browser, because it has no published port. Reach it from a container on the same network, as the proofs do.

## Check everything
```bash
practice_app/check.sh
```
This takes a little over a minute. It runs the tests, tries all 23 proofs against three live apps, and confirms that the app can't reach the internet.

## Where things go
| Folder | Contents | May the AI tester see it? |
|---|---|---|
| `tester_packs/app-*/` | API file, permission table, account names, test records | Yes |
| `evaluation_store/<name>/` | Answer key, flaw file, passwords | **Never** |

Both are generated and ignored by git. Rebuild them with the builder.

## Early model check
```bash
uv run python -m practice_app.model_check --provider api           # needs Claude API access
uv run python -m practice_app.model_check --provider claude-code   # uses a signed-in Claude Code
```
The result is in [reports/model-check.md](../reports/model-check.md).
