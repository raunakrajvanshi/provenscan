# Requirements: Practice app

## Introduction

A small, fake patient-records API with one planted example of every loophole in the test catalogue, plus a repaired copy. It gives us a known answer key and a legal, safe target. It also hosts the early check that the AI model will do this kind of testing.

**Depends on:** nothing. **Used by:** evaluation, all check modules, code inspection.

## Requirements

### Requirement 1: Realistic but fake target

**User story:** As a developer, I want a small health app with roles and clinics, so that tests resemble real projects without real data.

#### Acceptance criteria

1. THE Practice_App SHALL provide patients, appointments, notes, users and clinics through a documented HTTP API with an OpenAPI file.
2. THE Practice_App SHALL include the roles patient, nurse, doctor and admin, at least two clinics, and at least two patients per clinic.
3. THE Practice_App SHALL contain only generated data, with a unique canary marker in every record.
4. THE Practice_App SHALL ship a permission table that states which role may perform each action.

### Requirement 2: Planted loopholes

**User story:** As an evaluator, I want every catalogue entry planted, so that I can measure what the tester finds.

#### Acceptance criteria

1. THE Practice_App SHALL contain at least one planted example for each of the 23 entries in the test catalogue.
2. WHEN a loophole is switched off in the flaw file, THE Practice_App SHALL behave securely for that entry.
3. THE Practice_App SHALL isolate planted JWT loopholes from each other, so that one does not hide another.
4. WHERE a variant is built, THE Practice_App SHALL change route names, field names and the mix of loopholes from a seed.

### Requirement 3: Repaired copy and answer key

**User story:** As an evaluator, I want a fixed twin and an answer key, so that false alarms and misses are both measurable.

#### Acceptance criteria

1. THE Practice_App SHALL provide a repaired profile in which every planted loophole is off.
2. WHEN a variant is built, THE Practice_App SHALL generate an answer key listing entry ID, endpoint, affected roles and expected proof.
3. THE Practice_App SHALL keep answer keys outside every location that the tester can read.

### Requirement 4: Safe to run

**User story:** As a security lead, I want the vulnerable app contained, so that it never becomes a real weakness.

#### Acceptance criteria

1. THE Practice_App SHALL run only in containers on a private network with no internet access.
2. IF the app is configured to listen on a public interface, THEN THE Practice_App SHALL refuse to start.
3. WHEN a reset is requested, THE Practice_App SHALL restore its original data in under 30 seconds.

### Requirement 5: Early model check

**User story:** As a project lead, I want to know early whether the model will do this work, so that we can change the plan before building more.

#### Acceptance criteria

1. THE Model_Check SHALL send at least two representative tasks per area to the chosen model and record completed, refused or failed.
2. WHEN the check ends, THE Model_Check SHALL write a short report with a go, change-model or stop recommendation.
3. IF any area is refused in more than 20% of attempts, THEN THE Model_Check SHALL not recommend go.
