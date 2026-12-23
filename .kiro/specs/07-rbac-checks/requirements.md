# Requirements: RBAC and access control checks

## Introduction

Finds users doing or seeing things their role shouldn't allow, using the project's permission table as the source of truth.

**Depends on:** agent core. **Catalogue entries:** RBAC-01 to RBAC-08.

## Requirements

### Requirement 1: Know what is allowed

**User story:** As a project owner, I want results judged against my rules, so that intended access isn't reported as a flaw.

#### Acceptance criteria

1. THE RBAC_Checks SHALL load a permission table of role, action, resource and scope before testing.
2. IF a rule is missing or unclear, THEN THE RBAC_Checks SHALL mark the case "needs owner decision" and not report a flaw.
3. THE RBAC_Checks SHALL require at least one account per role and two accounts with separate records.

### Requirement 2: Compare users

**User story:** As a security reviewer, I want the same request tried as different users, so that broken access is visible.

#### Acceptance criteria

1. THE RBAC_Checks SHALL send each selected request as an allowed user and a disallowed user, and each request that only reads as a signed-out visitor too.
2. THE RBAC_Checks SHALL cover all eight entries: record ID changes, higher-role features, self-promotion, hidden actions, change or delete methods, other clients' data, private fields and stale roles.
3. THE RBAC_Checks SHALL test actions listed in the API document even when the screen hides them.

### Requirement 3: Prove access

**User story:** As a security reviewer, I want strong proof, so that error pages aren't mistaken for access.

#### Acceptance criteria

1. WHEN a disallowed user gets a reply, THE RBAC_Checks SHALL confirm a flaw only if the reply contains the protected record's canary marker or the forbidden change can be read back.
2. THE RBAC_Checks SHALL not treat a success status alone as proof.

### Requirement 4: Change nothing important

**User story:** As a project owner, I want write tests contained, so that my data isn't damaged.

#### Acceptance criteria

1. WHEN a test changes or deletes data, THE RBAC_Checks SHALL use a record created for that test and request approval through the gateway.
2. WHEN a write test ends, THE RBAC_Checks SHALL remove its records or report what remains.
