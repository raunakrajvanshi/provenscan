# Test catalogue

The fixed list of 23 tests. Every module uses these IDs. Starting severities are proposals for the security team to approve.

| ID | Test | Technical name | Starting severity |
|---|---|---|---|
| RBAC-01 | Open someone else's record by changing its ID | Broken object-level access, IDOR | Critical |
| RBAC-02 | Use a higher role's feature | Broken function-level access | High |
| RBAC-03 | Give yourself a higher role | Privilege escalation, mass assignment | Critical |
| RBAC-04 | Use an action the screen hides | Missing server-side check | High |
| RBAC-05 | Change or delete where only viewing is allowed | HTTP method bypass | High |
| RBAC-06 | See another clinic's or client's data | Tenant isolation | Critical |
| RBAC-07 | Receive private fields the screen doesn't show | Excessive data exposure | Medium |
| RBAC-08 | Keep access after a role is removed | Stale permissions | Medium |
| SQLI-01 | Make the database reveal itself in an error | Error-based injection | Critical |
| SQLI-02 | Ask it yes-or-no questions | Boolean-based blind injection | Critical |
| SQLI-03 | Ask it to pause briefly | Time-based blind injection | Critical |
| SQLI-04 | Add a harmless marker to the results | UNION-based injection | Critical |
| SQLI-05 | Sign in without a valid password | Login bypass | Critical |
| SQLI-06 | Hide a command in sort, filter or ID fields | Injection beyond the search box | Critical |
| SQLI-07 | Save text that causes trouble later | Second-order injection | Critical |
| JWT-01 | Remove the signature completely | `alg: none` | Critical |
| JWT-02 | Switch the signing method | RS256 to HS256, algorithm confusion | Critical |
| JWT-03 | Edit the role or user and keep the old signature | Payload tampering, signature not verified | Critical |
| JWT-04 | Work out a weak signing secret | Weak HS256 secret | Critical |
| JWT-05 | Tell the app which key to trust | Header tampering: `kid`, `jwk`, `jku`, `x5u` | Critical |
| JWT-06 | Use a token after it expires | Missing `exp` check | Medium |
| JWT-07 | Use a token after signing out | Missing revocation | Medium |
| JWT-08 | Use a token meant for another app | Missing `iss` or `aud` check | High |

Not covered yet: single sign-on, refresh tokens, API keys, file uploads and server-side request forgery.
