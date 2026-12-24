# Tasks: Knowledge library (RAG)

Sub-tasks marked `*` are optional. Numbers after each sub-task point to acceptance criteria in `requirements.md`.

- [ ] 1. Write the catalogue
  - [x] 1.1 Define the entry schema and completeness check
    - _Requirements: 1.2, 1.3_
  - [x] 1.2 Write RBAC-01 to RBAC-08
    - _Requirements: 1.1, 1.2_
  - [x] 1.3 Write SQLI-01 to SQLI-07
    - _Requirements: 1.1, 1.2_
  - [x] 1.4 Write JWT-01 to JWT-05
    - _Requirements: 1.1, 2.1, 2.3_
  - [x] 1.5 Write JWT-06 to JWT-08
    - _Requirements: 1.1, 2.2_
  - [ ] 1.6 Have a security reviewer approve all 23 entries
    - _Requirements: 1.3_
    - All 23 are written. Waiting for a security reviewer: `provenscan library show RBAC-01`, then `provenscan library approve RBAC-01 --by "Name"`, and so on for each. Until then, no real test uses them.

- [x] 2. Build exact lookup
  - [x] 2.1 Implement `get` with version and approval checks
    - _Requirements: 1.4, 1.3_

- [x] 3. Build search
  - [x] 3.1 Import guides and project documents, split by heading
    - _Requirements: 3.1_
  - [x] 3.2 Add keyword search, local embeddings and rank fusion
    - _Requirements: 3.1_
  - [x] 3.3 Set the no-result threshold from test data
    - _Requirements: 3.3_

- [x] 4. Protect project data
  - [x] 4.1 Filter by project inside the store and mark untrusted text
    - _Requirements: 4.1, 4.2_
  - [x] 4.2 Implement and test full deletion
    - _Requirements: 4.3_

- [x] 5. Measure retrieval
  - [x] 5.1 Write the labelled questions and report recall at 5
    - _Requirements: 3.2_
