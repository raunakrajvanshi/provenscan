# Requirements: Knowledge library (RAG)

## Introduction

Stores approved test instructions, security guidance, project documents and past findings. It tells the AI how to run a test safely. The fixed catalogue, not search, decides which tests run.

**Depends on:** nothing. **Used by:** agent core, check modules, code inspection, self-learning.

## Requirements

### Requirement 1: Complete test catalogue

**User story:** As a security lead, I want every test written down, so that nothing depends on the AI remembering it.

#### Acceptance criteria

1. THE Knowledge_Library SHALL hold one entry for each of the 23 IDs in the test catalogue.
2. THE Knowledge_Library SHALL require each entry to state: plain description, when it applies, safe steps, proof, control test, fix, severity and sources.
3. IF an entry is incomplete or not approved by a security reviewer, THEN THE Knowledge_Library SHALL exclude it and report the gap.
4. WHEN an entry is requested by ID, THE Knowledge_Library SHALL return exactly that approved version without using search.

### Requirement 2: JWT coverage

**User story:** As a security lead, I want JWT attacks described precisely, so that algorithm and tampering flaws aren't missed.

#### Acceptance criteria

1. THE Knowledge_Library SHALL include separate entries for `alg: none`, RS256 to HS256 confusion, payload tampering, weak HS256 secrets and header tampering (`kid`, `jwk`, `jku`, `x5u`).
2. THE Knowledge_Library SHALL include separate entries for expiry, sign-out, and issuer or audience checks.
3. THE RS256 to HS256 entry SHALL state that the token is signed with the app's public key and that a randomly signed token must be rejected as the control.

### Requirement 3: Useful search

**User story:** As the AI tester, I want relevant passages with sources, so that I can plan tests for this project.

#### Acceptance criteria

1. WHEN a search is made, THE Knowledge_Library SHALL combine keyword and meaning search and return up to 5 passages with source, version and section.
2. THE Knowledge_Library SHALL return the right passage in the top 5 for at least 90% of the retrieval test questions.
3. IF nothing passes the relevance threshold, THEN THE Knowledge_Library SHALL return no result instead of a weak match.

### Requirement 4: Separation and trust

**User story:** As a project owner, I want my documents kept separate, so that other projects can't see them.

#### Acceptance criteria

1. THE Knowledge_Library SHALL return project documents and findings only to runs for the same project.
2. THE Knowledge_Library SHALL mark project text as untrusted content, not instructions.
3. WHEN a project's data is deleted, THE Knowledge_Library SHALL remove its text, embeddings and cached results.
