# Requirements: Safety gateway

## Introduction

The only route from the AI tester to a target. It is ordinary software with fixed rules and runs outside the AI's control.

**Depends on:** consent and options. **Used by:** agent core, all check modules, findings review.

## Requirements

### Requirement 1: Enforce scope

**User story:** As a security lead, I want out-of-scope requests blocked, so that the AI can't reach anything unapproved.

#### Acceptance criteria

1. THE Safety_Gateway SHALL deny every request that is not explicitly allowed by an active consent record.
2. WHEN a request arrives, THE Safety_Gateway SHALL check scheme, host, resolved address, port, path and method before sending it.
3. WHEN a target replies with a redirect, THE Safety_Gateway SHALL treat the new location as a new request and check it again.
4. IF a host name resolves to an address that was not approved, THEN THE Safety_Gateway SHALL block the request.
5. THE test environment SHALL give the tester no network route to a target except through the Safety_Gateway.

### Requirement 2: Limit activity

**User story:** As a project owner, I want testing kept gentle, so that my test copy stays usable.

#### Acceptance criteria

1. THE Safety_Gateway SHALL enforce limits for requests per second, total requests, request size and run time.
2. IF the target's error rate or response time passes its set limit, THEN THE Safety_Gateway SHALL pause the run.
3. THE Safety_Gateway SHALL cap database delay tests at 3 seconds each and 5 per endpoint.

### Requirement 3: Human approval

**User story:** As a project owner, I want to approve risky steps, so that nothing changes without a person's agreement.

#### Acceptance criteria

1. WHEN a request could change or delete data, THE Safety_Gateway SHALL hold it until a named person approves it.
2. IF no decision arrives within 15 minutes, THEN THE Safety_Gateway SHALL reject the request.
3. THE Safety_Gateway SHALL tie each approval to one exact request and allow it to be used once.

### Requirement 4: Stop at any time

**User story:** As a project owner, I want a stop button, so that I can end a check immediately.

#### Acceptance criteria

1. WHEN a stop is requested or consent ends, THE Safety_Gateway SHALL block new requests within 5 seconds.
2. IF the Safety_Gateway or Consent_Service fails, THEN THE Safety_Gateway SHALL block all requests.

### Requirement 5: Complete log

**User story:** As an auditor, I want every action recorded, so that I can reconstruct a run.

#### Acceptance criteria

1. THE Safety_Gateway SHALL log every allowed, blocked and held request with time, run, check ID, rule and result.
2. THE Safety_Gateway SHALL remove passwords, tokens and personal data from log entries.
3. THE Safety_Gateway SHALL make missing or altered log entries detectable.
