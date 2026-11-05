# Requirements: Reports and dashboard

## Introduction

Gives owners a plain-language fix list, developers the technical detail, and leaders one view of all projects.

**Depends on:** consent, findings and review, security score. **Used by:** pilot.

## Requirements

### Requirement 1: Owner report

**User story:** As a non-technical owner, I want a clear report, so that I know what to do next.

#### Acceptance criteria

1. THE Report_Service SHALL show the score, label, main reason, coverage, option used and top fixes on the first page.
2. THE Report_Service SHALL explain each finding in plain language: what could happen, how serious it is and who should fix it.
3. THE Report_Service SHALL state that a score of 100 means no problems were found in the tested areas, not that the product can't be hacked.

### Requirement 2: Technical detail

**User story:** As a developer, I want evidence and steps, so that I can reproduce and fix the problem.

#### Acceptance criteria

1. THE Report_Service SHALL include affected endpoints, redacted evidence, reproduction steps, control result, suggested fix and sources.
2. WHERE Option 2 was used, THE Report_Service SHALL include the related file and line.
3. THE Report_Service SHALL list tests that were not applicable, refused, blocked or failed.

### Requirement 3: Project overview

**User story:** As a leader, I want one view, so that I can see progress across projects.

#### Acceptance criteria

1. THE Dashboard SHALL show each project's latest score, change since its last check, coverage, option and consent state.
2. THE Dashboard SHALL show "incomplete" or "paused" in place of a number where that applies.
3. IF two results use different rules or test versions, THEN THE Dashboard SHALL mark them as not directly comparable.
4. THE Dashboard SHALL not rank projects by score.

### Requirement 4: Restricted access

**User story:** As a security lead, I want details limited, so that reports don't help an attacker.

#### Acceptance criteria

1. THE Report_Service SHALL show finding details only to the project's owner, its named developers and the security team.
2. THE Dashboard SHALL give other leaders totals only.
3. THE Report_Service SHALL log each view and export.
4. WHEN the agreed retention period ends, THE Report_Service SHALL delete evidence and keep only the score summary.
