# Structure

Planned folders. So far `practice_app/`, `src/provenscan/consent/`, `src/provenscan/gateway/`, `src/provenscan/library/`, `src/provenscan/evaluation/`, `src/provenscan/core/`, `src/provenscan/runners/`, `src/provenscan/checks/rbac/`, `src/provenscan/checks/sqli/`, `src/provenscan/checks/jwt/`, `src/provenscan/findings/`, `src/provenscan/scoring/`, `src/provenscan/reports/`, `src/provenscan/code_inspection/`, `src/provenscan/learning/`, `library_data/`, `deploy/`, `examples/`, `reports/` and `tests/` exist.

```
provenscan/
  .kiro/steering/         shared rules for every spec
  .kiro/specs/            one folder per module
  practice_app/           01
  src/provenscan/
    cli.py                the `provenscan` command
    sealed.py             seals that show altered records, used by 02, 03, 10, 11, 12, 13 and 14
    versions.py           which version of ProvenScan this is, and of its tests, used by 05, 10 and 11
    consent/              02
    gateway/              03  also changes login tokens for 09
    library/              04
    evaluation/           05, also decides on learning bundles for 14 and on the framework for 15
    core/                 06  framework-neutral tools, plan and limits
    runners/              06, 15  one file for each AI framework, and a tester without an AI
    checks/{rbac,sqli,jwt}/   07, 08, 09
    checks/shared.py      what they have in common
    findings/             10  repeats proofs, keeps findings, and checks fixes
    scoring/              11  the published rules, the calculation, and every score so far
    reports/              12  the site, its plain texts, who may see what, and deleting details
    code_inspection/      13  copies the approved code, hides secrets, and looks for causes
    learning/             14  feedback, lessons, the false-alarm model and bundles. Releases are in evaluation/
  library_data/           04
    catalogue/            one file per test
    guides/               outside sources, each pinned to one version
    sample_project/       invented documents for measuring search
    questions.yaml        labelled questions
    sql_templates.yaml    the only database text that may be sent
    approvals.yaml        written when a reviewer approves a test, the templates, the weak secrets, the score rules or the plain texts
  deploy/                 containers, separate networks and their checks
  reports/                measured results and decisions
  examples/               sample permission requests, and the report of an invented project
  data/                   consent records, findings, scores, lessons, accounts, the search database, plans, traces and all keys, never in git
  evaluation_store/       answers, results and the sealed holdout set, never in git
  tests/
```

## How to work with a spec
1. Read `requirements.md`, then `design.md`, then `tasks.md`.
2. Finish the specs that it depends on first.
3. Work through `tasks.md` one sub-task at a time. Tick each one as soon as its referenced acceptance criteria are tested, then start the next. Tick a parent task when all its required sub-tasks are done.
4. If a requirement changes, update all three files before the code.
