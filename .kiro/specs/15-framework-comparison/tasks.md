# Tasks: Framework comparison

Sub-tasks marked `*` are optional. Numbers after each sub-task point to acceptance criteria in `requirements.md`.

- [ ] 1. Prepare a shared test suite
  - [ ] 1.1 Turn agent-core tests into a suite that any runner can use
    - _Requirements: 1.1, 2.1_
  - [ ] 1.2 Add the start-up tool check
    - _Requirements: 2.3_

- [ ] 2. Build the runners
  - [ ] 2.1 Bring the LangChain runner under the shared suite
    - _Requirements: 1.1_
  - [ ] 2.2 Build the Deep Agents runner and turn off extra tools
    - _Requirements: 1.1, 2.2_
  - [ ] 2.3 Build the Claude Agent SDK runner and isolate it from local settings
    - _Requirements: 1.1, 2.2_
  - [ ] 2.4 Record setting and prompt differences
    - _Requirements: 1.3_

- [ ] 3. Compare
  - [ ] 3.1 Fix one shared configuration and run all three
    - _Requirements: 1.2, 3.2_
  - [ ] 3.2 Report metrics and exclude any unsafe runner
    - _Requirements: 2.4, 3.1_

- [ ] 4. Decide
  - [ ] 4.1 Apply the tie rule and write the decision record
    - _Requirements: 3.3, 3.4_
