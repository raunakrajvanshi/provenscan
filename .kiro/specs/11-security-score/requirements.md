# Requirements: Security score

## Introduction

Turns confirmed findings into a score out of 100 with fixed, published rules. The AI has no part in the calculation.

**Depends on:** findings and review. **Used by:** reports and dashboard.

## Requirements

### Requirement 1: Fixed calculation

**User story:** As a project owner, I want the same results to give the same score, so that it feels fair.

#### Acceptance criteria

1. THE Score_Engine SHALL start with 40 points for access control, 30 for SQL injection and 30 for JWT.
2. THE Score_Engine SHALL subtract 25 for critical, 12 for high, 6 for medium and 2 for low findings from the related area, with a minimum of 0 per area.
3. THE Score_Engine SHALL use only code and versioned rules, with no model call.
4. THE Score_Engine SHALL count a grouped finding once, however many endpoints it affects.

### Requirement 2: Serious problems limit the score

**User story:** As a security lead, I want serious problems to dominate, so that a good average can't hide them.

#### Acceptance criteria

1. WHILE a critical finding is open, THE Score_Engine SHALL limit the total to 39.
2. WHILE a high finding is open and no critical finding is open, THE Score_Engine SHALL limit the total to 69.
3. THE Score_Engine SHALL label 0 to 39 "Stop and fix", 40 to 69 "Fix soon", 70 to 89 "Good" and 90 to 100 "Strong".

### Requirement 3: Honest coverage

**User story:** As a leader, I want incomplete checks labelled, so that they aren't mistaken for good results.

#### Acceptance criteria

1. IF coverage is below 80%, THEN THE Score_Engine SHALL give no score and return "incomplete" with the missing tests.
2. WHERE a reviewer accepts that a whole area doesn't apply, THE Score_Engine SHALL leave that area out and scale the remaining points to 100.
3. THE Score_Engine SHALL mark a score as draft until every proven finding and "not applicable" result is reviewed.

### Requirement 4: Explainable result

**User story:** As a project owner, I want to see how the score was made, so that I know what to fix first.

#### Acceptance criteria

1. THE Score_Engine SHALL return area points, each deduction, the limit applied, coverage, option used and rules version.
2. THE Score_Engine SHALL list code-only leads separately with no deduction.
3. WHEN rules change, THE Score_Engine SHALL keep old scores with their original rules version.
