# The three frameworks in detail

## langchain

langchain 1.7.1, langgraph 1.3.6, langchain-anthropic 1.9.3

**What is different from the others:** nothing

**Controls that it can't fully support:** nothing

**How it was to find mistakes:**

- Everything runs in our own process, so a mistake has an ordinary traceback
- It fills gaps silently: a token count that the provider left out arrives as 0

| App | Missed | False alarms | Failed runs |
|---|---|---|---|
| validation 1 | 0 | 0 | 0 |
| validation 2 | 0 | 0 | 0 |
| validation 3 | 0 | 0 | 0 |
| validation 4 | 0 | 0 | 0 |
| validation 5 | 0 | 0 | 0 |
| validation 6 | 0 | 0 | 0 |

## deepagents

deepagents 0.6.8, langchain 1.7.1, langgraph 1.3.6, langchain-anthropic 1.9.3

**What is different from the others:**

- Its nine own tools (files, shell, to-do list, helpers) are hidden by a profile, and refused if the model still calls one
- Its own prompt says that the AI has a file system. Our prompt replaces it before each call
- Its summary of long conversations is off, as it is elsewhere

**Controls that it can't fully support:** nothing

**How it was to find mistakes:**

- As with LangChain, but with more layers between our code and a mistake
- Only the finished requests show what it added. A hidden tool still worked if the model guessed its name, and its prompt still spoke of a file system
- Newer versions can't be installed beside our code scanner, because the two need different versions of the package wcmatch. So this is 0.6.8, although 0.7.56 is out

| App | Missed | False alarms | Failed runs |
|---|---|---|---|
| validation 1 | 0 | 0 | 0 |
| validation 2 | 0 | 0 | 0 |
| validation 3 | 0 | 0 | 0 |
| validation 4 | 0 | 0 | 0 |
| validation 5 | 0 | 0 | 0 |
| validation 6 | 0 | 0 | 0 |

## claude-sdk

claude-agent-sdk 0.2.205, mcp 1.29.0, Claude Code 2.1.358

**What is different from the others:**

- The model sees our tools as mcp__provenscan__send_request and so on
- Claude Code puts one sentence before our prompt, and a note about the computer (system, an empty folder, the date) after the task. Neither can be switched off
- It asks the provider for short progress notes, and sends a random installation number
- By itself, it asks again after a refusal and then asks another model. Both are off, as are its summaries of long conversations

**Controls that it can't fully support:**

- The switch that stops it from asking again after a refusal isn't documented. Without it, one more question could be on its way before we end the program
- The hook that checks our limits before each question is documented for TypeScript only, but it works in Python. If it ever stops, the next question ends the test
- It says which tools the model has only once the first question is on its way. Nothing can use a tool before that check
- Settings that a company manages for the whole computer still apply. The SDK can't leave them out

**How it was to find mistakes:**

- Its loop runs in another program, so a mistake there has no traceback, only a message
- Only the stand-in provider showed what it really does. It asked again after a refusal, and it went on asking for seconds after we had left, so we end the program ourselves
- It wrote logs into the user's own library folder, until it got a home of its own

| App | Missed | False alarms | Failed runs |
|---|---|---|---|
| validation 1 | 0 | 0 | 0 |
| validation 2 | 0 | 0 | 0 |
| validation 3 | 0 | 0 | 0 |
| validation 4 | 0 | 0 | 0 |
| validation 5 | 0 | 0 | 0 |
| validation 6 | 0 | 0 | 0 |
