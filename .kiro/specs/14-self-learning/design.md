# Design: Self-learning

## Overview
Learning happens between runs, not during them. Each run uses one fixed bundle, so results can be reproduced.

## Architecture
```
sealed findings history ─> feedback ─┬─> draft lessons ─> a security lead approves ─┐
   (copied project text cut out)     └─> false-alarm model, tested by project ──────┴─> bundle vN
bundle vN ─> validation set, without and with it ─> holdout gate ─> live   (or it stays out for good)
                                                                      └─> rollback: vN-1 in one step
```

## Components and interfaces
```python
def propose_lessons(feedback: Iterable[Feedback]) -> list[LessonDraft]: ...
def train_filter(feedback: Iterable[Feedback]) -> FilterModel | NotEnoughData: ...
def queue(findings, features, model) -> list[Queued]: ...  # every finding, exactly once


class Learning:  # one sealed history, data/learning.db
    def collect(self, project) -> int: ...
    def approve(self, lesson_id, by, advice="") -> Lesson: ...
    def offer(self, lesson_id, by, advice) -> Lesson: ...  # a reviewer: no identifying details
    def agree(self, lesson_id, by) -> Lesson: ...  # the owner, to exactly that text
    def build(self, by) -> Bundle: ...
    def settle(self, verdict, by) -> list[str]: ...  # release it, or keep it out for good
    def rollback(self, by, reason) -> Active: ...
    def forget(self, projects) -> int: ...


# In evaluation/release.py, because learning may never reach any answers
async def release(learning, version, holdout, make, bench, *, by, ...) -> Release: ...
```
| File | Does |
|---|---|
| `feedback.py` | Turns each decision into feedback, cuts out copied project text, and works out the model's four numbers |
| `lessons.py` | Finds patterns, drafts lessons, and checks the words of an approval or an offer |
| `false_alarms.py` | Trains, tests and explains the model, and orders the queue |
| `bundle.py` | What a bundle is, the protected files, and every rule for a release |
| `service.py` | The sealed history: who approved, offered, agreed, released and took back |

`core/` knows only the protocol `Lessons`. A lesson reaches the AI in the task of its own test, below the rules, which it can't replace.

## Decisions
- **Feedback comes from the sealed history of the findings.** So nothing is lost if learning was off, and collecting twice changes nothing. The review commands collect at once. If that fails, the decision still stands.
- **Copied text is cut out, not judged.** Four words in a row that stand in a reply, a request or a document of the project were copied. So was anything longer in quotation marks. Only the number of cuts is kept. An approval checks the words again.
- **A pattern is three findings.** The same project, test and decision, with reasons that share enough words. The newest answer about a finding counts.
- **The advice is a fixed sentence with a reviewer's reason in it.** No AI writes it. The security lead who approves it may use better words.
- **Lessons about severity and grouping are shown to reviewers only.** The tester never decides those.
- **Private lessons are tried on the practice apps too.** Otherwise nobody could measure them. For real projects they stay private.
- **Sharing takes two people, in this order.** A security lead writes a text and confirms that no identifying details are left. Then the owner agrees to exactly that text. Code refuses names, addresses, paths, IDs and long numbers, and the person looks for the rest.
- **The model is saved as plain numbers.** Loading it runs no code. scikit-learn is needed only for training.
- **A model that is no better than always guessing the average isn't used.**
- **The queue sorts by severity first.** So a doubt can't push a critical finding below a minor one.
- **A bundle has fixed fields.** There is no place for a file, a test or a rule, and unknown parts are refused. A fingerprint of the protected files is taken when it's made. If they change before the release, it must be made and tested again.
- **The final exam comes last, and only for a better bundle.** Each use makes the holdout set less fair.
- **A bundle that failed can't be tried again.** Repeating until it passes would be luck. Its result is kept.
- **The live version is compared, not only "nothing".** Without a live bundle, both are the same thing.

## Data models
```yaml
lesson: LS-1f0c9a3e
entry: RBAC-07
action: reject
advice: "Before you report RBAC-07, check this. Reviewers rejected such reports: ..."
evidence: [F-201, F-219, F-230]
project: Clinic booking app
scope: project      # or shared, after both people agreed
state: draft        # approved or refused
approved_by: ""
```
The model is a logistic regression. Its inputs are entry ID, proof strength (how many proofs worked), response difference (proof against control), control result (share of ordinary replies) and replay consistency (share of proofs that worked again). It's simple enough to explain why a finding was marked.

## Avoiding misleading results
- Split training data by project, so findings from one project never appear in both training and testing. With only one project, there is no fair test, and so no model.
- Only decisions of named reviewers train the model. Decisions made from an answer key would be allowed for development apps, but aren't used at all: these apps have given no false alarms, so they would teach nothing.
- Report the number of findings beside every percentage.

## Correctness properties
- **P1:** The number of findings before and after the false-alarm model is the same. Validates: 2.2
- **P2:** A bundle that fails the gate is never live. Validates: 3.2
- **P3:** No bundle contains a changed catalogue, gateway, consent or score file. Validates: 4.1

## Error handling
- If a bundle can't load, the tester uses the previous one, and the name of the bundle in the run's record says so.
- If the whole history was altered, the tester works without lessons, and records that.
- If the evaluation is cut off, nothing is decided, and the bundle can be tried again.

## When the agreed time is over
A project's feedback and private lessons are deleted, also from every bundle. A shared lesson stays, without its project, its evidence and the owner's name. A trained model stays: it holds a few numbers and no text.

## Testing strategy
Deliberately bad lessons that must fail the gate, mislabelled feedback, rollback tests, private-lesson leak tests, and a with-and-without comparison. The comparison uses a stand-in tester that obeys its lessons, and in real containers the tester without an AI, which can't read them and so must not be released.

## Remaining risk
- No real reviewer's decision has gone through this yet, and no AI has read a lesson.
- A lead can approve bad advice. The comparison finds it only if it matters on the practice apps, and most private lessons are about one product. So read every lesson.
- The practice apps give no false alarms, so an improvement of the real rate can't show there until a real tester makes such mistakes.
- After a rollback, the final exam still compares with the newer version. That's stricter, never looser.
