# Technology

Versions below were the latest on PyPI on 2026-12-23. Pin exact versions in the lock file when building starts.

| Need | Choice | Latest version seen |
|---|---|---|
| Language | Python 3.12 with uv, ruff, pyright and pytest | |
| First agent framework | LangChain, langchain-anthropic | 1.7.1, 1.9.3 |
| Comparison frameworks | Deep Agents, Claude Agent SDK | 0.7.56, 0.2.205. In use: 0.6.8, because later ones don't fit beside Semgrep, and 0.2.205 |
| API and web pages | FastAPI | 0.168.4 |
| Data | PostgreSQL for the practice app, SQLite for our own records in the first version | |
| Local embeddings | sentence-transformers | 6.3.0 |
| False-alarm model | scikit-learn | 1.10.0 |
| Code scanning | Semgrep, Gitleaks | 1.190.0, 8.30.1 |
| Isolation | Docker with separate networks | |

## AI model
- Proposed model: `claude-opus-5-6`. The provider keeps data for 30 days, so security and legal must agree before real project data is used.
- API access isn't set up yet. The early model check ran through a signed-in Claude Code. All modules must work with a fake model in tests.
- Confirm that the installed LangChain version supports this model before building the runner.
- Use `method="json_schema"` for structured output. The model rejects forced tool calls.
- Set `effort` explicitly and keep message history append-only.
- Record refusals. Never reword a request to get around one.

## Coding rules
- `core/` must not import an agent framework.
- Type hints everywhere, with pyright in strict mode.
- A framework may only be used through `FrameworkRunner`, and only after it passes the shared tests (`-m every_runner`).
- Secrets never go in code, logs, traces or model input.
- Safety checks fail closed: an error means "blocked".
