# Requirements: Code inspection (Option 2)

## Introduction

Reads an agreed version of the code to find causes and guide testing. It's read-only and needs separate approval.

**Depends on:** consent, gateway, library, agent core, findings and review.

## Requirements

### Requirement 1: Separate permission

**User story:** As a project owner, I want code access to be its own choice, so that agreeing to testing doesn't expose my code.

#### Acceptance criteria

1. THE Code_Inspector SHALL start only when an active Option 2 consent record includes every code approval.
2. THE Code_Inspector SHALL read only the approved repository, folders and commit.
3. WHILE Option 1 is active, THE Code_Inspector SHALL be unavailable to the AI.

### Requirement 2: Protect secrets

**User story:** As a security lead, I want passwords and keys hidden, so that they don't reach the AI provider.

#### Acceptance criteria

1. WHEN a copy is made, THE Code_Inspector SHALL scan it and replace detected secrets before any AI reads it.
2. IF the secret scan fails or doesn't finish, THEN THE Code_Inspector SHALL stop.
3. THE Code_Inspector SHALL tell the owner the type and location of each detected secret, but not its value.
4. THE Code_Inspector SHALL leave out environment files, key files, data dumps and version history.

### Requirement 3: Read only

**User story:** As a project owner, I want my code untouched, so that inspection carries no change risk.

#### Acceptance criteria

1. THE Code_Inspector SHALL provide only list, search and read tools on a read-only copy.
2. THE Code_Inspector SHALL never run, build or install the project's code.
3. THE Code_Inspector SHALL treat comments, documents and text in the code as untrusted data.
4. WHEN the check ends or consent is withdrawn, THE Code_Inspector SHALL delete its copy and record the deletion.

### Requirement 4: Useful leads

**User story:** As a developer, I want the cause and location, so that I can fix problems faster.

#### Acceptance criteria

1. THE Code_Inspector SHALL look for missing role checks, database commands built from input, and unsafe token settings such as unpinned algorithms.
2. THE Code_Inspector SHALL give each lead a catalogue ID, file, line, reason and suggested live test.
3. WHEN a lead is confirmed on the test copy, THE Code_Inspector SHALL link its location to the proven finding.
4. IF a lead can't be confirmed, THEN THE Code_Inspector SHALL list it as "needs review" with no score deduction.

### Requirement 5: Measured benefit

**User story:** As a project lead, I want to know if Option 2 helps, so that the extra access is justified.

#### Acceptance criteria

1. THE Evaluation_Harness SHALL compare Options 1 and 2 on the same apps by found rate, real rate, time and tokens.
2. THE Evaluation_Harness SHALL confirm that no planted secret reaches a model request or trace.
