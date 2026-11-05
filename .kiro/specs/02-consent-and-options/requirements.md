# Requirements: Consent and options

## Introduction

Records who allowed a check, on what, for how long, and which option they chose. Nothing else in the system may start without a valid record.

- **Option 1:** product and its docs.
- **Option 2:** product, docs and codebase.

**Depends on:** nothing. **Used by:** safety gateway, code inspection, reports.

## Requirements

### Requirement 1: Record permission

**User story:** As a project owner, I want to state exactly what is allowed, so that testing stays within my consent.

#### Acceptance criteria

1. THE Consent_Service SHALL record the project, owner, option, approved targets, allowed test areas, off-limits items, emergency contact, start time and end time.
2. IF a required field is missing, THEN THE Consent_Service SHALL reject the record and name the field.
3. THE Consent_Service SHALL reject a target that is marked as a live system.
4. THE Consent_Service SHALL limit a permission to 30 days unless the security lead sets a shorter limit.

### Requirement 2: Approvals

**User story:** As a security lead, I want the right people to approve, so that one person can't authorise a test alone.

#### Acceptance criteria

1. THE Consent_Service SHALL require approval from both the project owner and the security lead before a record becomes active.
2. WHERE Option 2 is chosen, THE Consent_Service SHALL also require approval to share the code with the AI provider.
3. WHERE a client owns the product or code, THE Consent_Service SHALL also require a reference to the client's written approval.
4. THE Consent_Service SHALL prevent the same person from giving both the owner and the security approval.

### Requirement 3: Expiry and withdrawal

**User story:** As a project owner, I want permission to end when I say so, so that I stay in control.

#### Acceptance criteria

1. WHEN the end time passes, THE Consent_Service SHALL mark the record as expired.
2. WHEN the owner withdraws permission, THE Consent_Service SHALL mark the record withdrawn and notify the Safety_Gateway within 5 seconds.
3. IF any approved detail changes, THEN THE Consent_Service SHALL return the record to draft and require new approvals.

### Requirement 4: Proof of consent

**User story:** As an auditor, I want a reliable history, so that I can show who approved what.

#### Acceptance criteria

1. THE Consent_Service SHALL keep an append-only history of every change with person, time and reason.
2. WHEN another module asks, THE Consent_Service SHALL return the record's current state, option and scope.
3. THE Consent_Service SHALL detect any later alteration of an approved record.
