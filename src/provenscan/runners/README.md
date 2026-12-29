# The tester on three AI frameworks

The same AI tester, built on LangChain, Deep Agents and the Claude Agent SDK. Only the loop around the AI differs. The prompt, tools, limits, checks and records come from [core/](../core/README.md), and every request to a product goes through the safety gateway.

```
                 ┌─ langchain_runner.py ──┐
plan ─> core ────┼─ deepagents_runner.py ─┼───> gateway ─> product
                 └─ claude_sdk_runner.py ─┘
```

**Which one to use:** see the [decision](../../../reports/framework-decision.md) and the [details](../../../reports/frameworks.md). It's provisional, because no real AI model has taken part yet.

## Use it
```bash
uv run provenscan evaluation run --runner deepagents     # or langchain, or claude-sdk
uv run provenscan evaluation frameworks --report details.md --decision decision.md
```
Both need [a tester that is ready](../core/README.md). The second command shows the expected tokens for all three and asks first. It runs the shared tests, then gives those that pass the same exam: every validation app, at least 3 times.

## What each one needed
| | LangChain | Deep Agents | Claude Agent SDK |
|---|---|---|---|
| Runs in | Our program | Our program | Claude Code, a separate program that comes with the package (325 MB) |
| Tools of its own | None | 9 for files, a shell, a to-do list and helpers. A profile takes them away | 21, such as a shell and web access. None is offered |
| Words of its own | None | A prompt about its files. Ours replaces it | One sentence before our prompt, and a note about the computer. Neither can be switched off |
| Settings on this computer | None | None | Skills, hooks, connectors and memory. It gets an empty home folder instead |
| After a refusal | We stop | We stop | It would ask again, and then another model. Both are off |

Deep Agents is version 0.6.8, although 0.7.56 is out. Later versions can't be installed beside our code scanner, Semgrep.

Each runner lists its differences and gaps in its code, and they are saved with every result.

## Safety rules that all of them follow
- **Before any tool can be used, the tools that the AI really has are compared with the agreed list.** One too many or too few ends the whole run. A tool call without this check is refused.
- If the AI invents a tool, `core` answers it and counts it. It never reaches the framework's own tools.
- A reply that was cut off or refused does nothing, even if it asked for a tool.
- The questions go only to the address in [shared.py](shared.py), whatever the environment says.
- Nothing stays on this computer after a run except our own records, and no program goes on running.

**Gaps of the Claude Agent SDK:** the switch that stops it from asking again after a refusal isn't documented, and the hook that checks our limits is documented for TypeScript only. It says which tools it has only when the first question is already on its way. Settings that a company manages for a whole computer still apply.

## Add or update a framework
1. Write a subclass of `FrameworkRunner` from [shared.py](shared.py), and add its name to [frameworks.py](frameworks.py) and [evaluation/frameworks.py](../evaluation/frameworks.py).
2. Run the shared tests. They talk to a stand-in for the AI provider on this computer, so they see exactly what a framework sends:
   ```bash
   uv run pytest tests -m every_runner --framework claude-sdk
   ```
3. Compare again, because a result holds only for the versions that it names.

`checks_only.py` is a tester without any AI. It shows what the checks can do alone.

## Checks
```bash
uv run pytest tests/test_runners.py tests/test_evaluation_frameworks.py
uv run python deploy/checks/frameworks.py      # all three on the validation apps, in real containers
```
