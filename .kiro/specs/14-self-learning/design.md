# Design: Self-learning

## Overview
Learning happens between runs, not during them. Each run uses one fixed bundle, so results can be reproduced.

## Architecture
```
reviewer decisions ─> feedback store ─┬─> draft lessons ─> reviewer approval ─┐
                                      └─> false-alarm model ──────────────────┴─> bundle vN
bundle vN ─> validation set ─> holdout gate ─> live   (or keep vN-1)
```

## Components and interfaces
```python
def propose_lessons(feedback: list[Feedback]) -> list[LessonDraft]: ...
def train_filter(feedback: list[Feedback]) -> FilterModel | NotEnoughData: ...
def promote(candidate: Bundle, current: Bundle) -> PromotionResult: ...
```

## Data models
```yaml
lesson: L-014
entry: RBAC-07
advice: Check the permission table's field list before reporting extra fields
evidence: [F-201, F-219, F-230]
scope: project      # or shared, after approval
approved_by: null
```
The model is a scikit-learn logistic regression. Its inputs are entry ID, proof strength, response difference, control result and replay consistency. It's simple enough to explain why a finding was marked.

## Avoiding misleading results
- Split training data by app, so findings from one app never appear in both training and testing.
- Evaluation decisions made from an answer key may train the model only for development apps.
- Report the number of findings beside every percentage.

## Correctness properties
- **P1:** The number of findings before and after the false-alarm model is the same. Validates: 2.2
- **P2:** A bundle that fails the gate is never live. Validates: 3.2
- **P3:** No bundle contains a changed catalogue, gateway, consent or score file. Validates: 4.1

## Error handling
If a bundle can't load, the tester uses the previous one and records that it did so.

## Testing strategy
Deliberately bad lessons that must fail the gate, mislabelled feedback, rollback tests, private-lesson leak tests, and a with-and-without comparison.
