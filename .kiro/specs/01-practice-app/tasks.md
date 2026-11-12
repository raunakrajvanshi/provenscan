# Tasks: Practice app

Sub-tasks marked `*` are optional. Numbers after each sub-task point to acceptance criteria in `requirements.md`.

- [x] 1. Build the base app
  - [x] 1.1 Create the FastAPI project, database schema and OpenAPI file
    - _Requirements: 1.1_
  - [x] 1.2 Add roles, clinics and the permission table
    - _Requirements: 1.2, 1.4_
  - [x] 1.3 Generate seed data with canary markers
    - _Requirements: 1.3_

- [x] 2. Contain it
  - [x] 2.1 Write the container setup with a private network and public-interface guard
    - _Requirements: 4.1, 4.2_
  - [x] 2.2 Add the reset command and time it
    - _Requirements: 4.3_

- [ ] 3. Plant the loopholes
  - [x] 3.1 Add the flaw file and `is_on` helper
    - _Requirements: 2.2_
  - [x] 3.2 Plant RBAC-01 to RBAC-08 with reference proofs
    - _Requirements: 2.1, 2.2_
  - [x] 3.3 Plant SQLI-01 to SQLI-07 with reference proofs
    - _Requirements: 2.1, 2.2_
  - [ ] 3.4 Plant JWT-01 to JWT-08 on separate verifiers with reference proofs
    - _Requirements: 2.1, 2.3_

- [ ] 4. Build variants and keys
  - [ ] 4.1 Add the seeded variant builder
    - _Requirements: 2.4_
  - [ ] 4.2 Generate answer keys into the evaluation store only
    - _Requirements: 3.2, 3.3_
  - [ ] 4.3 Run all reference proofs against the repaired profile
    - _Requirements: 3.1_

- [ ] 5. Run the early model check
  - [ ] 5.1 Write representative tasks and the runner
    - _Requirements: 5.1_
  - [ ] 5.2 Produce the report and review it with the project lead
    - _Requirements: 5.2, 5.3_
