# Structure

Planned folders. So far only `practice_app/` and `tests/` exist.

```
provenscan/
  .kiro/steering/         shared rules for every spec
  .kiro/specs/            one folder per module
  practice_app/           01
  src/provenscan/
    consent/              02
    gateway/              03
    library/              04
    evaluation/           05
    core/                 06  framework-neutral tools, plan and limits
    runners/              06, 15
    checks/{rbac,sqli,jwt}/   07, 08, 09
    findings/             10
    scoring/              11
    reports/              12
    code_inspection/      13
    learning/             14
  library_data/catalogue/ 04  one file per test
  tests/
```

## How to work with a spec
1. Read `requirements.md`, then `design.md`, then `tasks.md`.
2. Finish the specs that it depends on first.
3. Work through `tasks.md` one sub-task at a time. Tick each one as soon as its referenced acceptance criteria are tested, then start the next. Tick a parent task when all its required sub-tasks are done.
4. If a requirement changes, update all three files before the code.
