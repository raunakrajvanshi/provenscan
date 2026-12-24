# Self-learning

Turns reviewers' decisions into advice for the tester and into a better order of the review queue. **It doesn't retrain the AI.** Nothing goes live by itself: a person approves each lesson, and an exam decides about the whole package.

```
decision ──> feedback ──┬──> lesson, once a pattern repeats ──> a security lead approves ──┐
                        └──> false-alarm model, from 50 findings ──────────────────────────┴──> bundle
bundle ──> unseen apps, without and with it ──> final exam ──> live, or out for good
```

## Use it
```bash
uv run provenscan learning collect PROJECT                      # decisions, and drafts of lessons
uv run provenscan learning status
uv run provenscan learning lessons
uv run provenscan learning show LS-...                          # with the decisions behind it
uv run provenscan learning approve LS-... --by "Security Lead" [--advice "better words"]
uv run provenscan learning refuse LS-... --by "Security Lead" --reason "..."
uv run provenscan learning queue PROJECT                        # what waits for a review, in a useful order

uv run provenscan learning build --by "Security Lead"           # a new bundle
uv run provenscan evaluation release --bundle 1 --runner langchain --by "Security Lead" --report result.md
uv run provenscan learning bundles
uv run provenscan learning rollback --by "Security Lead" --reason "..."
```
The [review commands](../findings/README.md) already pass each decision on. `collect` also drafts lessons.

## Lessons
| Step | Who |
|---|---|
| Draft, once at least 3 findings of a project got the same decision for similar reasons | Code, with a fixed sentence and a reviewer's own words |
| Approve, reword or refuse | A security lead |
| Use for its own project | The tester, once the bundle is live |
| Offer to other projects, in words that don't give the project away | A security lead |
| Agree to share exactly these words | The project's owner, who must be another person |

**Text of the project never becomes a lesson.** If a reason repeats four words in a row from a reply or a document, or quotes something, that part is cut out before it's stored. An approval checks the words again.

Lessons about severity and grouping are shown beside the queue. The tester doesn't get them, because it never decides about those.

## The false-alarm model
A small logistic regression on this computer. It looks at five things: the test, how many proofs worked, how different the replies to the proof and the control were, how the control went, and how many proofs could be repeated.

- It needs **50 reviewed findings of at least 2 projects, with both outcomes.** Until then only lessons are used, and `status` and `queue` say so.
- It's tested on projects that it wasn't trained on. If it's no better than always guessing the average, it's left out.
- It **only orders and labels** the queue. No finding is hidden, deleted or decided by it, and severity always comes first.

## What a release needs
All of this, checked by code with exact counts:

1. On the same unseen apps, the found rate or the real rate went up, and the other didn't go down.
2. It passed the [release gate](../evaluation/README.md) on the holdout set. A bundle that failed step 1 doesn't get that far.
3. Tests, gateway, consent and score rules are the same as when it was made.
4. It wasn't tested before. A failed bundle stays out, so build a new one.

The result is shown and kept either way. A bundle can't hold a file, a test or a rule at all.

## Does it help?
**Nobody knows yet.** [The measurement](../../../reports/learning.md) ran the release step in real containers with the tester that works without an AI. It can't read lessons, so nothing got better, and the bundle rightly stayed out. A real answer needs access to the AI provider and real decisions.

## When something is wrong
| What | Then |
|---|---|
| A bundle can't be loaded | The one before it is used, and the run's record says so |
| `data/learning.db` was altered | The tester works without lessons, and the run's record says so |
| Learning fails while a finding is reviewed | The decision is saved anyway. Run `collect` later |
| A project's agreed time is over | [Its feedback and private lessons are deleted](../reports/README.md), also from bundles. Shared lessons stay, without anything that leads back |

## Limits of this version
- **No real decision has gone through this yet, and no AI has read a lesson.** The tests use invented decisions and a stand-in tester.
- Copied text is found only in what we still have: the evidence, and documents that are in the library. Reworded text isn't noticed, so **read every lesson before you approve it**.
- Reasons are compared by their words, not by their meaning. Write similar reasons in similar words.
- A model alone can't be released, because it changes nothing that the exam measures. It needs a lesson beside it.
- A private lesson may be right for its product and still change nothing on the practice apps. Then it isn't released.
- A name is only text. Nobody checks that people are who they say they are.

## Checks
```bash
uv run pytest tests/test_learning_*.py
uv run python deploy/checks/learning.py     # the release step in real containers, run it alone
```
