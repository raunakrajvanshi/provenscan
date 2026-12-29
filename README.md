# ProvenScan

ProvenScan is an AI security checker. It tests a project with its owner's consent, proves what it finds and gives a score out of 100. **All 15 modules are built:** 01, the [practice app](practice_app/README.md), 02, [consent](src/provenscan/consent/README.md), 03, the [safety gateway](src/provenscan/gateway/README.md), 04, the [knowledge library](src/provenscan/library/README.md), 05, the [evaluation](src/provenscan/evaluation/README.md), 06, the [AI tester](src/provenscan/core/README.md), 07, the [access checks](src/provenscan/checks/rbac/README.md), 08, the [database checks](src/provenscan/checks/sqli/README.md), 09, the [token checks](src/provenscan/checks/jwt/README.md), 10, [findings and review](src/provenscan/findings/README.md), 11, the [security score](src/provenscan/scoring/README.md), 12, the [reports](src/provenscan/reports/README.md) ([example](examples/report/report.html), open it in a browser), 13, [code inspection](src/provenscan/code_inspection/README.md) for Option 2 ([measured](reports/code-inspection.md) without an AI), 14, [self-learning](src/provenscan/learning/README.md) from reviewers' decisions ([release step tried](reports/learning.md), no improvement shown yet), and 15, the [framework comparison](src/provenscan/runners/README.md) ([provisional decision](reports/framework-decision.md)). All three groups of checks work without an AI and have been measured on the practice apps ([access](reports/rbac-checks.md), [database](reports/sqli-checks.md), [tokens](reports/jwt-checks.md)). The AI tester has worked with a scripted model only. A run with the real one needs a security reviewer's approval of the library's 23 tests, the database templates and the list of weak secrets, and access to the AI provider.

The layout follows Kiro specs: one folder per module, each with `requirements.md`, `design.md` and `tasks.md`. As in Kiro's Quick Spec mode, all three files were drafted together. Review a module's files before its code is written.

## Read first
- [Product rules](.kiro/steering/product.md)
- [Technology choices](.kiro/steering/tech.md)
- [Folder structure and how to use a spec](.kiro/steering/structure.md)
- [The 23 tests](.kiro/steering/test-catalogue.md)

## Modules
| Stage | Module | Needs first |
|---|---|---|
| 1. Practice app | [01 Practice app](.kiro/specs/01-practice-app/requirements.md) | None |
| 2. Safety gate | [02 Consent and options](.kiro/specs/02-consent-and-options/requirements.md) | None |
| | [03 Safety gateway](.kiro/specs/03-safety-gateway/requirements.md) | 02 |
| 3. First AI tester | [04 Knowledge library (RAG)](.kiro/specs/04-knowledge-library/requirements.md) | None |
| | [05 Evaluation (evals)](.kiro/specs/05-evaluation/requirements.md) | 01, 03 |
| | [06 Agent core (LangChain)](.kiro/specs/06-agent-core/requirements.md) | 03, 04, 05 |
| | [07 RBAC checks](.kiro/specs/07-rbac-checks/requirements.md) | 06 |
| | [08 SQL injection checks](.kiro/specs/08-sql-injection-checks/requirements.md) | 06 |
| | [09 JWT checks](.kiro/specs/09-jwt-checks/requirements.md) | 06 |
| | [10 Findings and review](.kiro/specs/10-findings-and-review/requirements.md) | 03, 06 |
| 4. Score and report | [11 Security score](.kiro/specs/11-security-score/requirements.md) | 10 |
| | [12 Reports and dashboard](.kiro/specs/12-reports-and-dashboard/requirements.md) | 02, 10, 11 |
| 5. Code inspection | [13 Code inspection](.kiro/specs/13-code-inspection/requirements.md) | 02, 03, 04, 06, 10 |
| 6. Learning | [14 Self-learning](.kiro/specs/14-self-learning/requirements.md) | 04, 05, 10 |
| 7. Comparison | [15 Framework comparison](.kiro/specs/15-framework-comparison/requirements.md) | 05 to 09 |
| 8. Pilot | Plan to be written after stage 4 | 01 to 12 |

Option 1 is complete after stage 4, and Option 2 after stage 5.

**Can be built in parallel:** 01, 02 and 04 at the start, then 07, 08, 09 and 10 after 06.

## Decide before building
| Decision | Who | Blocks |
|---|---|---|
| Will the AI model do this kind of testing? | Yes. The early check says [go](reports/model-check.md), reviewed by the project lead | 05 onwards |
| How will ProvenScan access the AI model? The early check used a signed-in Claude Code. LangChain needs API access, and the model's provider keeps the data for 30 days | Project lead | 06's last task, and any run with a real model |
| Are the 23 written tests safe and correct? Read each with `provenscan library show`, then approve it | Security reviewer | 06's last task, and any real run |
| Are the weights, deductions and limits of the score right? Read them with `provenscan library show SCORE-RULES`, then approve them | Security team | Any final score. Without it, every score is a draft |
| Are the database templates harmless? Read them with `provenscan library show SQL-TEMPLATES`, then approve them | Security reviewer | Any real database test |
| Is the list of weak secrets right? Read it with `provenscan library show WEAK-SECRETS`, then approve it | Security reviewer | JWT-04 in any real run |
| Are the plain-language explanations in the reports right? Read them with `provenscan library show PLAIN-TEXTS`, then approve them | Security reviewer | Nothing, but every report with a problem says that they haven't been checked |
| Does a non-technical person understand the report? [The reading test](examples/report/README.md) takes ten minutes | Project lead, with one reader | 12's last task |
| Does learning help? Approve real lessons, then run `provenscan evaluation release` | Security lead | Any learning bundle. Until then the tester works without lessons |
| Which AI framework stays? The [decision](reports/framework-decision.md) is provisional until the real model has taken part: `provenscan evaluation frameworks` | Project lead | Nothing. LangChain is used until then |
| Can project data and code go to the AI provider? | Security and legal | Any run with a real project's code, and the pilot |
