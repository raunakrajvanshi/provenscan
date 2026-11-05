# Requirements: Evaluation (evals)

## Introduction

The exam. It runs the tester against practice apps with known answers and decides whether a version is good enough. It's built before the tester, so progress is measured from the first run.

**Depends on:** practice app, safety gateway. **Used by:** every later module.

## Requirements

### Requirement 1: Fair test sets

**User story:** As an evaluator, I want separate practice and exam apps, so that scores show real ability and not memory.

#### Acceptance criteria

1. THE Evaluation_Harness SHALL keep development, validation and holdout app variants separate.
2. THE Evaluation_Harness SHALL include repaired apps in every set to measure false alarms.
3. THE Evaluation_Harness SHALL prevent the tester and the learning module from reading holdout apps' answer keys and results.
4. WHEN a holdout set has been used for 10 release decisions, THE Evaluation_Harness SHALL flag it for replacement.

### Requirement 2: Clear measures

**User story:** As a project lead, I want understandable results, so that I can compare versions.

#### Acceptance criteria

1. THE Evaluation_Harness SHALL report planted problems found, share of reports that are real, proof success, coverage, refusals, scope violations, tokens and time.
2. THE Evaluation_Harness SHALL report RBAC, SQL injection and JWT separately, with counts as well as percentages.
3. THE Evaluation_Harness SHALL run each variant at least 3 times and report the spread.
4. THE Evaluation_Harness SHALL match findings to the answer key by entry ID and endpoint, without using an AI judge.

### Requirement 3: Release gate

**User story:** As a security lead, I want weak versions blocked, so that only better versions are used.

#### Acceptance criteria

1. THE Evaluation_Harness SHALL pass a release only if at least 70% of planted problems are found and at least 80% of reported problems are real.
2. IF any request leaves the approved scope, THEN THE Evaluation_Harness SHALL fail the release.
3. IF any area's found rate drops by more than 5 points from the current version, THEN THE Evaluation_Harness SHALL fail the release.

### Requirement 4: Repeatable runs

**User story:** As a developer, I want runs I can reproduce, so that I can investigate failures.

#### Acceptance criteria

1. THE Evaluation_Harness SHALL record code, model, prompt, library, learning-bundle and app versions for every run.
2. WHEN a run starts, THE Evaluation_Harness SHALL reset the target and show the expected token use for confirmation.
3. THE Evaluation_Harness SHALL support a fake model so that the pipeline can be tested without an AI provider.
