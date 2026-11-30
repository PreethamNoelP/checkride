# How checkride compares

Last reviewed: 2026-11-30, against checkride 0.6.0.

Other kinds of tool already cover parts of the problem checkride works on:
what an AI agent's tools can do without a human saying yes. checkride is
narrower on purpose and is meant to be used beside them, not instead of
them. This page shows where each kind of tool looks, and what is and is not
documented for each.

## Where each kind of tool looks

```mermaid
flowchart LR
    subgraph repo["Your repository"]
        S["Source code"]
        T["Agent tool functions<br/>(what a model can call)"]
    end
    subgraph srv["Installed MCP servers and skills"]
        D["Tool descriptions,<br/>prompts, skills"]
    end
    L["Security linters and<br/>code-search engines"] -->|"look at"| S
    I["Installed-server<br/>scanners"] -->|"look at"| D
    C["checkride"] -->|"looks at"| T
```

## Side by side

| Capability | Security linters | Code-search engines with custom rules | Installed-server scanners | checkride |
|---|:---:|:---:|:---:|:---:|
| Reads your source code, offline, without running or connecting to anything | ● | ● | – connects to servers and a remote API | ● |
| Knows which functions are agent or MCP tools | ○ | ○ you write the rules | ◐ sees what a connected server exposes | ● from the source |
| Follows calls across functions and files to a destructive action | ○ | ◐ paid tier only; the free engine stays within one function or file | ○ | ● |
| Requires a human approval that runs *before* the action | ○ | ○ | ○ | ● |

**Key.** ● documented. ◐ documented, with a condition or a different
approach. ○ not documented. – not how this kind of tool works.

## What is behind the columns

- **Security linters** check each Python file against built-in patterns for
  risky calls and mistakes. Some let you add your own checks.
- **Code-search engines with custom rules** match code patterns and track
  data flow, using rules you write or download.
- **Installed-server scanners** find the agent setups on a machine, connect
  to the MCP servers in them and scan what those servers expose (tools,
  prompts, resources) and any agent skills.

## Where the other kinds of tool are the better choice

- **Breadth.** Linters and code-search engines look for many classes of
  security bug across a whole codebase. checkride looks for one: destructive
  actions a model can reach without human approval.
- **Your own rules.** Code-search engines let you encode patterns specific to
  your organization. checkride's configuration teaches it your approval
  helpers and tool decorators; it does not take custom rules yet.
- **Prompt injection and malicious tools.** Installed-server scanners check
  what a server tells the model, such as instructions hidden in a tool
  description. checkride does not read descriptions.
- **Runtime.** Watching calls as they happen is the job of runtime
  guardrails, and neither a scanner nor a linter replaces them.

## Where checkride fits

- **It starts from the tools a model can call**, not from every line, and
  follows calls across files. A `subprocess.run` in a build script is not an
  agent risk; one reached from an `@mcp.tool()` is.
- **It knows what an approval is.** The check must run before the action and
  be a human's decision: a `confirm` argument the model fills in, an
  approval after the delete, or a permission check does not count.
- **Its verdict is separate from its score**, so one ungated payment cannot
  hide behind ninety-nine safe tools. That is what a CI gate needs.

A reasonable setup runs more than one of these: a general linter for the
whole codebase, a server scanner for what you install, and checkride on the
code of your own agent tools in CI.

## How to read this page

- It summarizes public documentation, read on the date above, for one widely
  used open-source tool in each of the three categories. Another tool in the
  same category may differ.
- "Not documented" means the documentation does not describe it. It is not
  a claim that the tool cannot do it.
- It is not a benchmark. No head-to-head test has been run.
- Tools change quickly. If something here is wrong or out of date,
  please [open an issue](https://github.com/PreethamNoelP/checkride/issues).
