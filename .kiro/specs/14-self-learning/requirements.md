# Requirements: Self-learning

## Introduction

Improves the tester from reviewer decisions. It saves lessons and trains a small false-alarm model. It doesn't retrain the main AI model.

**Depends on:** findings and review, knowledge library, evaluation.

## Requirements

### Requirement 1: Learn from decisions

**User story:** As a security reviewer, I want my corrections remembered, so that I don't repeat them.

#### Acceptance criteria

1. WHEN a reviewer confirms, rejects or changes a finding, THE Learning_Service SHALL store the decision, reason and versions as feedback.
2. WHEN several decisions show the same pattern, THE Learning_Service SHALL draft a lesson linked to its evidence.
3. THE Learning_Service SHALL use a lesson only after a security reviewer approves it.

### Requirement 2: False-alarm model

**User story:** As a security reviewer, I want likely false alarms marked, so that I can review faster.

#### Acceptance criteria

1. WHEN at least 50 reviewed findings with both outcomes exist, THE Learning_Service SHALL train a small local model that estimates whether a finding is a false alarm.
2. THE Learning_Service SHALL use the estimate only to order and label the review queue, never to delete or hide a finding.
3. WHILE there isn't enough data, THE Learning_Service SHALL use lessons only and say so.

### Requirement 3: Only better versions go live

**User story:** As a project lead, I want learning controlled, so that the tester can't quietly get worse.

#### Acceptance criteria

1. THE Learning_Service SHALL package lessons and the model as one versioned bundle.
2. THE Learning_Service SHALL release a bundle only if it passes the evaluation gate and improves the found rate or real rate on the validation set, without lowering the other.
3. WHEN a release is reversed, THE Learning_Service SHALL restore the previous bundle in one step.
4. THE Learning_Service SHALL never read holdout apps, keys or detailed results.

### Requirement 4: Safe boundaries

**User story:** As a security lead, I want learning limited, so that it can't weaken safety.

#### Acceptance criteria

1. THE Learning_Service SHALL not change the test catalogue, safety gateway, consent rules or score rules.
2. THE Learning_Service SHALL keep a project's lessons private unless the owner agrees to share them and a reviewer confirms that identifying details are gone.
3. IF feedback contains instructions copied from project text, THEN THE Learning_Service SHALL treat them as data and not as a lesson.

### Requirement 5: Show improvement

**User story:** As a leader, I want proof of learning, so that the claim is honest.

#### Acceptance criteria

1. THE Learning_Service SHALL compare the tester with and without the bundle on the same unseen apps.
2. THE Learning_Service SHALL report the result even when there is no improvement.
