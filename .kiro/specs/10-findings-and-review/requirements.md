# Requirements: Findings and review

## Introduction

Turns the AI's claims into proven findings. Code repeats each proof without the AI, then a person confirms or rejects it.

**Depends on:** safety gateway, agent core. **Used by:** score, reports, self-learning.

## Requirements

### Requirement 1: Independent proof

**User story:** As a security reviewer, I want claims repeated without the AI, so that I can trust them.

#### Acceptance criteria

1. WHEN a candidate finding arrives, THE Findings_Service SHALL repeat its proof and control through the gateway without using a model.
2. THE Findings_Service SHALL mark a finding proven only if the proof succeeds twice and the control behaves as expected.
3. IF the proof can't be repeated, THEN THE Findings_Service SHALL mark it unproven and keep the reason.

### Requirement 2: Clean records

**User story:** As a project owner, I want one entry per real problem, so that the list and score are fair.

#### Acceptance criteria

1. THE Findings_Service SHALL group findings with the same catalogue entry and root cause, and list every affected endpoint.
2. THE Findings_Service SHALL store redacted request and response evidence, accounts used, versions and time.
3. THE Findings_Service SHALL assign the catalogue's starting severity.

### Requirement 3: Human decision

**User story:** As a security reviewer, I want the final say, so that mistakes don't reach the owner.

#### Acceptance criteria

1. THE Findings_Service SHALL let a reviewer confirm, reject or change the severity, and SHALL require a reason for each rejection or change.
2. THE Findings_Service SHALL let a reviewer accept or reject each "not applicable" result.
3. WHILE any proven finding is waiting for review, THE Findings_Service SHALL keep the report as a draft.

### Requirement 4: Retest

**User story:** As a project owner, I want fixes checked, so that I know the problem is gone.

#### Acceptance criteria

1. WHEN a retest is requested, THE Findings_Service SHALL check consent and repeat the saved proof and control on the new version.
2. IF the proof now fails and the original user journey still works, THEN THE Findings_Service SHALL mark the finding fixed.
3. IF a fixed finding succeeds again later, THEN THE Findings_Service SHALL reopen it.
