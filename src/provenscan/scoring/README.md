# Security score

Turns reviewed findings into a score out of 100 with fixed, published rules. The AI has no part in it.

## Use it
```bash
uv run provenscan score make RUN            # calculate the score of a run and keep it
uv run provenscan score show PROJECT        # the newest score, as it was calculated
uv run provenscan score history PROJECT
uv run provenscan library show SCORE-RULES  # the rules, and whether they are approved
uv run provenscan library approve SCORE-RULES --by "Your Name"
```
Only the run is named. The project and the option come from the permission behind it, so they can't be mixed up.

**No real project has a score yet.** Real runs still wait for approvals and access to the AI provider ([what is missing](../core/README.md)). Findings must be kept under the project's name in its permission. The tests do that, and whoever builds the command for real runs must too.

## How it's calculated
1. Access control starts with 40 points, SQL injection with 30 and login tokens with 30.
2. Each open problem takes points from its area, which never goes below 0. A problem counts once, however many endpoints it affects.
3. The sum is limited while a serious problem is open, so that a good average can't hide it.

| Severity | Takes | Limits the total to |
|---|---|---|
| Critical | 25 | 39 |
| High | 12 | 69 |
| Medium | 6 | |
| Low | 2 | |

| Total | Label |
|---|---|
| 0 to 39 | Stop and fix |
| 40 to 69 | Fix soon |
| 70 to 89 | Good |
| 90 to 100 | Strong |

**Example:** one high access problem and one medium token problem leave 28 + 30 + 24 = 82. The high problem limits that to **69, "Fix soon"**.

**100 doesn't mean that the product can't be hacked.** It means that these 23 tests found no problem.

## Which findings count
| State | Counts? |
|---|---|
| Confirmed | Yes |
| Proven, but not reviewed | Yes, and the score is a draft |
| Unproven, rejected, fixed | No |
| Seen only in the code | No. It's listed separately. None exist before module 13 |

## Draft, final or no score
| Result | When |
|---|---|
| **Final** | Nothing waits any more, and a security reviewer has approved the rules |
| **Draft** | A finding needs a review or a replay, someone must decide about "not applicable", a claim of the run wasn't taken in, or the rules aren't approved |
| **Incomplete, no number** | Fewer than 80% of the tests were completed, or an area has no completed test at all |

All 23 tests are expected. If the owner allowed only one area, the other tests are missing and there is no score, because 100 for a third of the tests would mislead. An area is left out, and the rest scaled to 100, only if a person has accepted "not applicable" for every one of its tests. If there is an open finding in such an area, one of the two must be wrong, so there is an error instead of a score.

## Changing the rules
The rules are in [rules.yaml](rules.yaml). Raise `version` with every change. The old approval then no longer counts. Without a new version, no score is kept.

Earlier scores are never calculated again. Each one keeps its points, its limit and its rules version in `data/scores.db`, a sealed, append-only history like the one for findings. When [the agreed time is over](../reports/README.md), only the numbers stay, without what was found.

## Limits of this version
- **The rules are a proposal.** The security team hasn't reviewed the weights, deductions and limits. Until then every score is a draft.
- Scores made with other rules or other tests can't be compared directly. Each one keeps both versions.
- A kept score doesn't change when a finding does. Run `score make` again, and both stay in the history.
- The run's own list of finished tests isn't sealed, unlike the findings, the decisions and the scores.

## Checks
```bash
uv run pytest tests/test_scoring_*.py
```
