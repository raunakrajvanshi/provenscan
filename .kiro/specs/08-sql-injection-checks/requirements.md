# Requirements: SQL injection checks

## Introduction

Finds inputs that a database treats as commands. Proof relies on harmless differences, never on copying or changing data.

**Depends on:** agent core. **Catalogue entries:** SQLI-01 to SQLI-07.

## Requirements

### Requirement 1: Find every input

**User story:** As a security reviewer, I want all inputs considered, so that less obvious fields aren't missed.

#### Acceptance criteria

1. THE SQLi_Checks SHALL list path, query, body, header and cookie inputs from the API document and observed requests.
2. THE SQLi_Checks SHALL include search, login, sort, filter, page and ID fields.
3. THE SQLi_Checks SHALL record which inputs were tested, skipped or blocked.

### Requirement 2: Cover each technique

**User story:** As a security lead, I want all seven entries tested, so that silent flaws are found too.

#### Acceptance criteria

1. THE SQLi_Checks SHALL cover error-based, boolean, time-based, UNION, login bypass, non-search fields and second-order injection.
2. WHEN testing second-order injection, THE SQLi_Checks SHALL store a harmless marker and check the later page that uses it.

### Requirement 3: Harmless proof

**User story:** As a project owner, I want safe tests, so that my database isn't changed or copied.

#### Acceptance criteria

1. THE SQLi_Checks SHALL build test inputs only from an approved list of harmless templates.
2. THE SQLi_Checks SHALL never send commands that change data, change structure, read files or run programs.
3. WHERE UNION is tested, THE SQLi_Checks SHALL return only a constant marker and no table contents.
4. WHERE login bypass is tested, THE SQLi_Checks SHALL target only a named test account.

### Requirement 4: Avoid false alarms

**User story:** As a developer, I want reliable findings, so that I don't chase noise.

#### Acceptance criteria

1. WHEN a true and false condition give different replies, THE SQLi_Checks SHALL repeat the pair 3 times in mixed order before proposing a finding.
2. WHEN timing is used, THE SQLi_Checks SHALL compare against a measured baseline and show that delay follows the requested value.
3. THE SQLi_Checks SHALL not treat an error message alone as proof.
