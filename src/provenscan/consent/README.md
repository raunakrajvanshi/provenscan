# Consent

Records who allowed a check, on what, for how long, and with which option. Nothing else in ProvenScan may start unless `check` says yes.

- **Option 1** (`product_docs`): the product and its documents.
- **Option 2** (`product_docs_code`): the product, its documents and its code.

## Try it
```bash
# Once: name the first security lead. After that, only a security lead can change the policy.
uv run provenscan consent policy --add-lead "Sam Security" --by "Sam Security" --reason "first lead"

# Copy a sample from examples/, change its values, then:
uv run provenscan consent create --file my-request.yaml --by "Olive Owner"    # prints the ID
uv run provenscan consent approve C-... --as owner --by "Olive Owner"
uv run provenscan consent approve C-... --as security --by "Sam Security"
uv run provenscan consent check C-...      # exits with 0 only if testing is allowed now
uv run provenscan consent withdraw C-... --by "Olive Owner" --reason "pausing the project"
uv run provenscan consent history C-...
```

There are also `show` and `edit`. An edit sends the request back to draft, and every approval is needed again.

## Who must approve
| Approval | When | Who |
|---|---|---|
| `owner` | Always | The owner named in the request |
| `security` | Always | A security lead, who can't be the same person as the owner |
| `code_sharing` | Option 2 | A security lead |
| `client` | A client owns the product or code | Anyone, with `--reference` to the client's written approval |

## How long details are kept
`keep_details_days` in the request says for how many days evidence is kept after the permission ends or is withdrawn: 30 unless stated otherwise, 365 at most. Then [it's deleted](../reports/README.md), and only the score summary stays.

## For other modules
```python
decision = ConsentService(Store(path)).check(consent_id)
if not decision.allowed:
    ...  # decision.reason says why
```
`check` never raises. An unknown ID, an altered record or an unreadable file all mean no. `watch` calls back within a second of permission ending, for any reason.

## Where records are kept
In `data/consent.db`, with the sealing key beside it in `data/consent.key`. Git ignores both. Use `--db` or `PROVENSCAN_CONSENT_DB` to keep them elsewhere. Back up both, because records can't be trusted without their key.

## Limits of this version
- **Names are typed, not verified.** Anyone who can run the command can type any name. Connect company sign-in before real use.
- **The seal stops people who don't have the key.** Someone with both files could rewrite history, or put back an older copy of the database. For real use, keep the key away from the database.
- **Alerts go to the log.** An altered record is logged as critical for the security lead, but no message is sent yet.
