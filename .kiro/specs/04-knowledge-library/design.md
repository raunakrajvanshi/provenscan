# Design: Knowledge library (RAG)

## Overview
Two access paths. `get(id)` is exact and is used for test instructions. `search(query)` is hybrid RAG and is used for context.

## Architecture
```
catalogue files ─┐
OWASP, CWE, RFC ─┼─> check ─> split by heading ─> keyword index + vector index
project docs ────┤                                     └─ rank fusion ─> top 5 + sources
past findings ───┘
```

## Components and interfaces
```python
class KnowledgeLibrary(Protocol):
    def get(self, entry_id: str) -> CatalogueEntry: ...
    def search(self, query: str, *, project_id: str, kinds: Collection[Kind]) -> list[Passage]: ...
```
The project filter is applied inside the store before ranking, so other projects' text can't affect the order either. Embeddings run locally with sentence-transformers, so documents aren't sent to a separate embedding service.

## Data models
```yaml
id: JWT-02
title: Switching the signing method (RS256 to HS256)
area: jwt
applies_when: Tokens use RS256 or similar, and the public key can be obtained
safe_steps: Change the header to HS256, sign with the public key bytes, send to one read-only route
proof: The altered token is accepted
control: The same token with a random signature is rejected
fix: Accept only the expected algorithm on the server, never the token's choice
severity: critical
sources: [rfc-8725, cwe-347, wstg-jwt, cheatsheet-jwt]  # IDs in sources.yaml
version: 1
```
This example is shortened. Approvals are kept apart from the entries, in `approvals.yaml`. Each one names the reviewer and holds the hash of the exact entry, so an edited entry needs approval again.

A passage counts as relevant if its likeness in meaning, plus 0.2 times the share of the question's distinctive words that it holds, reaches a threshold. Shared text and project text have separate thresholds, because one value rejected too many right answers from short project notes. `reports/retrieval.md` has the results.

## Correctness properties
- **P1:** The set of approved entry IDs equals the catalogue, or start-up reports a gap. Validates: 1.1, 1.3
- **P2:** No search returns a passage from another project. Validates: 4.1
- **P3:** After deletion, no query returns the project's text. Validates: 4.3

## Error handling
A missing catalogue entry stops the related check and lowers coverage. It never falls back to the model's memory.

## Testing strategy
At least 60 labelled questions, some to set the thresholds and others to test them, including plain-language wording, exact terms such as `alg none`, and questions with no answer. Report recall at 5 for keyword only, meaning only and combined.

## Notes
Record the licence and version of each outside source. The OWASP testing guide is shared under a Creative Commons licence that requires attribution.
