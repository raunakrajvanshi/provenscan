# Requirements: JWT checks

## Introduction

Finds login tokens that can be forged, altered or reused. It covers `alg: none`, RS256 to HS256 confusion and token tampering by name.

**Depends on:** agent core. **Catalogue entries:** JWT-01 to JWT-08.

## Requirements

### Requirement 1: Forged signatures

**User story:** As a security reviewer, I want signature attacks tested, so that forged tokens are caught.

#### Acceptance criteria

1. THE JWT_Checks SHALL test tokens with no signature and `alg: none`, including letter-case variations.
2. WHERE a token uses an asymmetric method such as RS256 and its public key is available, THE JWT_Checks SHALL test a switch to HS256 signed with that public key.
3. THE JWT_Checks SHALL test an edited role or user ID with the original signature kept.
4. THE JWT_Checks SHALL test `kid`, `jwk`, `jku` and `x5u` header changes using only a key host inside the test network.

### Requirement 2: Weak secrets

**User story:** As a security reviewer, I want guessable secrets found, so that attackers can't sign their own tokens.

#### Acceptance criteria

1. WHERE a token uses HS256, THE JWT_Checks SHALL compare it offline with an approved list of up to 10,000 weak secrets.
2. THE JWT_Checks SHALL use only tokens issued to the run's test accounts.
3. IF a secret is found, THEN THE JWT_Checks SHALL report that it is weak without writing it to logs, reports or the AI's context.

### Requirement 3: Lifetime and audience

**User story:** As a security reviewer, I want reuse tested, so that old or misplaced tokens don't work.

#### Acceptance criteria

1. THE JWT_Checks SHALL test a token after expiry, after sign-out, and with a wrong issuer or audience.
2. IF the project documents say that sign-out doesn't cancel tokens, THEN THE JWT_Checks SHALL report this as a design risk for the reviewer to rate.

### Requirement 4: Reliable proof

**User story:** As a developer, I want each flaw named correctly, so that I fix the right thing.

#### Acceptance criteria

1. THE JWT_Checks SHALL first show that the original token works and a randomly signed token is rejected on the same route.
2. IF the randomly signed token is accepted, THEN THE JWT_Checks SHALL report "signature not checked" and SHALL not also report algorithm confusion from that evidence.
3. THE JWT_Checks SHALL use a protected, read-only route for proof.
4. THE JWT_Checks SHALL create altered tokens in code and keep full tokens out of the AI's context.
