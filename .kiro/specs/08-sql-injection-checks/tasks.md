# Tasks: SQL injection checks

Sub-tasks marked `*` are optional. Numbers after each sub-task point to acceptance criteria in `requirements.md`.

- [x] 1. Map the inputs
  - [x] 1.1 Collect inputs and record their status
    - _Requirements: 1.1, 1.2, 1.3_

- [ ] 2. Build safe probes
  - [ ] 2.1 Write the approved templates and get security review
    - _Requirements: 3.1, 3.2_
    - Written and tested. Waiting for a security reviewer: `provenscan library show SQL-TEMPLATES`, then `provenscan library approve SQL-TEMPLATES --by "Name"`. Until then, no database test runs.
  - [x] 2.2 Add the constant marker and test-account rules
    - _Requirements: 3.3, 3.4_

- [x] 3. Build the judges
  - [x] 3.1 Implement repeated boolean comparison
    - _Requirements: 4.1_
  - [x] 3.2 Implement baseline and scaled timing
    - _Requirements: 4.2_
  - [x] 3.3 Treat errors as leads only
    - _Requirements: 4.3_

- [x] 4. Add the checks
  - [x] 4.1 Implement SQLI-01 to SQLI-04
    - _Requirements: 2.1_
  - [x] 4.2 Implement SQLI-05 to SQLI-07 with approval
    - _Requirements: 2.1, 2.2_

- [ ] 5. Measure
  - [ ] 5.1 Run development apps, including noisy and slow repaired ones
    - _Requirements: 4.1, 4.2_
  - [x]* 5.2 Fuzz the template builder to try to break out of the allowed list
    - _Requirements: 3.1, 3.2_
