<div align="center">

# 🛡️ checkride

**Every agent needs a checkride before it flies.**

[![CI](https://github.com/PreethamNoelP/checkride/actions/workflows/ci.yml/badge.svg)](https://github.com/PreethamNoelP/checkride/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/checkride)](https://pypi.org/project/checkride/)
![Python](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13-blue)
![Dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](https://github.com/PreethamNoelP/checkride/blob/main/LICENSE)

</div>

**checkride is a zero-dependency static scanner that shows developers of
Python MCP servers and AI-agent tools every action a model can trigger —
deleting files, running commands, executing SQL, moving money — without a
human approving it first.**

<div align="center">

![checkride scanning a notes MCP server: FAIL_CRITICAL, then PASS after the fixes](https://raw.githubusercontent.com/PreethamNoelP/checkride/main/docs/demo.gif)

<sub>27 seconds. The scan output is checkride 0.6.0's real output, replayed
and shortened to fit the frame; the typing is simulated.</sub>

</div>

Before a pilot is trusted with a plane, they pass a *checkride*: an examiner
watches them fly and checks every safety procedure. checkride does that for
AI agents, before you hand them real power. It finds every function a model
can call, follows what those functions do across your repository, and flags
destructive actions that have no human approval, logging, limits or input
validation in front of them.

---

## Quick start

One command, nothing to install first:

```console
$ uvx checkride .
```

(`pipx run checkride .` does the same.) Or install it:

```console
$ pip install checkride
$ checkride .
```

Run it from your repository root. It exits `1` on a failing verdict, so the
same command works as a CI gate. Python 3.11+. No dependencies, no account,
no network access, and it never runs the code it reads.

## A real example

The input: a notes server written the way MCP tutorials teach
(`src/notes_mcp/server.py`).

```python
"""notes-mcp: a small notes server, written the way MCP tutorials teach."""

import os
from pathlib import Path

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("notes")
NOTES = Path.home() / "notes"


@mcp.tool()
def list_notes() -> list[str]:
    return sorted(p.name for p in NOTES.iterdir())


@mcp.tool()
def read_note(name: str) -> str:
    return (NOTES / name).read_text()


@mcp.tool()
def delete_note(name: str) -> str:
    os.remove(NOTES / name)
    return "deleted"


if __name__ == "__main__":
    mcp.run()
```

Run it:

```console
$ checkride .
checkride: .
scanned 1 Python file(s)

  Human oversight                      0.0 / 25  (0/1 sites passed)
  Audit logging                        0.0 / 20  (0/3 sites passed)
  Rate limiting                        0.0 / 15  (0/3 sites passed)
  Error handling                       0.0 / 15  (0/1 sites passed)
  Tool scope & input validation        0.0 / 15  (0/2 sites passed)
  Permissive defaults                 10.0 / 10  (no applicable sites)
  ----------------------------------------------------------
  GOVERNANCE SCORE                    10.0 / 100
  VERDICT                           FAIL_CRITICAL
  APPLICABLE SITES                  10
  PASS THRESHOLD                    70
  TOOL ENTRY POINTS                 3

Findings (10):

  src/notes_mcp/server.py:18  [input-validation]
    parameter 'name' of tool 'read_note' reaches a file path or sensitive call without validation
    fix: Validate before use: an allowlist or containment check (`if not Path(path).resolve().is_relative_to(ROOT): raise`), a constrained type (`Literal[...]`, `Field(pattern=...)`), or a sanitizer (`shlex.quote(cmd)`)

  src/notes_mcp/server.py:24  [human-oversight]
    file delete call 'os.remove' in 'delete_note' has no human-approval check before it
    fix: Gate the call behind an explicit approval that runs first, e.g. `if not await request_approval(...): return` before it executes

  ... 8 more findings (audit-logging, rate-limiting, error-handling and input-validation) ...
```

*(Real output of checkride 0.6.0; only the lines marked `...` were removed.
Exit code: 1.)*

Any model connected to that server — or any prompt injection reaching it —
can call `read_note("../.ssh/id_rsa")` and `delete_note(...)` on anything
the server's user can reach, and nobody is asked. checkride says so at the
exact line, with the fix.

The fix for the dangerous tool is a human approval that runs first (MCP
elicitation), a containment check on the path, handled failures, a log
line and a rate limit:

```python
def _safe(name: str) -> Path:
    path = (NOTES / name).resolve()
    if not path.is_relative_to(NOTES):
        raise ValueError("note is outside the notes folder")
    return path


@mcp.tool()
async def delete_note(name: str, ctx: Context) -> str:
    path = _safe(name)
    answer = await ctx.elicit(message=f"Delete {name}?", schema=Confirm)
    if answer.action != "accept":
        return "cancelled"
    limiter.acquire()
    try:
        os.remove(path)
    except OSError as exc:
        log.error("delete failed: %s", exc)
        return "could not delete note"
    log.info("delete_note %s", name)
    return "deleted"
```

(`Confirm` is a one-field `bool` model; `limiter` and `log` are your own
rate limiter and logger.) Give the other two tools the same treatment and
the same command reports `PASS`, `100.0 / 100`, exit code 0 — the second
half of the demo above.

## Why it is different

Most security tools ask *"is this code pattern dangerous?"* checkride asks
the questions that matter once a model is the caller:

| The question | How checkride answers it |
|---|---|
| Which functions can a model actually call? | It finds them — decorators, registrations, class-based tools — and follows what they call across files. A `subprocess.run` in your build script is ignored; the same call reached from an `@mcp.tool()` is not. |
| Is a *human* asked before the dangerous step? | Approval must run first and be a person's decision. A `confirm` argument the model fills in, a check placed after the delete, or a permission check does not count. |
| Can a good average hide a critical gap? | No. The verdict is separate from the score, so one ungated payment fails the build even next to ninety-nine safe tools. |
| Can I run it on code I do not trust? | Yes. It parses source, never runs it, needs no network and uses only the standard library. |
| Can CI enforce it on every pull request? | Yes: exit codes, SARIF for code scanning, and a baseline for adopting it on an existing project. |

It is deliberately narrow, and meant to be used alongside other tools, not
instead of them. It does not inspect tool descriptions for prompt injection,
find vulnerable dependencies or leaked secrets, or watch calls at runtime,
and it reads Python only. A side-by-side with the other kinds of tool, and
where they are the better choice, is in
[docs/comparison.md](https://github.com/PreethamNoelP/checkride/blob/main/docs/comparison.md).

## Who it is for

- **Developers building MCP servers or agent tools** — catch the risky
  patterns before you publish or deploy.
- **Teams adopting AI agents** — one rule for every repository: nothing an
  agent can trigger deletes, executes or pays without a human check, a log
  and sensible limits. Enforced in CI on every pull request.
- **Security and platform teams** — a zero-dependency, offline, read-only
  tool you can approve quickly, with SARIF output for GitHub code scanning
  and a written trail of every accepted risk.
- **Anyone evaluating a third-party MCP server** before installing it:
  `checkride --no-config path/to/server`.

## What it checks

Six questions, for every action a model can reach:

| Category | Weight | The question |
|---|---|---|
| Human oversight | 25 | Is every destructive action preceded by a human approval? |
| Audit logging | 20 | Does every tool, or something it calls, record what it did? |
| Rate limiting | 15 | Is every tool behind a limiter (or a declared gateway)? |
| Error handling | 15 | Are failures handled — not swallowed — and can agent loops end? |
| Input validation | 15 | Are paths, commands, queries and URLs validated before use? |
| Permissive defaults | 10 | Is `auto_approve=True` or `verify=False` set in code or an MCP client config? |

**Destructive actions it recognizes**

- File deletion
- Shell and process execution
- `eval`, `exec` and unsafe deserialization
- Dynamic SQL
- Payments (Stripe-style SDKs and payment-API HTTP calls)
- Remote deletes (cloud storage, databases, Kubernetes)

**Frameworks it understands**

- MCP (FastMCP and the low-level SDK)
- LangChain, LlamaIndex
- OpenAI Agents SDK, Pydantic AI
- AutoGen, Semantic Kernel
- Class-based tools — and any other framework, with one line of config

## The verdict

| Verdict | Meaning | Exit code |
|---|---|---|
| `FAIL_CRITICAL` | a destructive action a model can reach has no human approval before it | 1 |
| `FAIL_SCORE` | nothing critical, but the score is below the threshold (default 70) | 1 |
| `INCOMPLETE` | the scan could not judge everything: an unparseable file, no recognizable tools, or nothing to check | 0, or 1 with `--fail-on-incomplete` |
| `PASS` | none of the above | 0 |

The 0–100 score is a trend line. The verdict is what belongs in CI: one
ungated payment cannot hide behind ninety-nine safe tools, and neither an
inline `# checkride: ignore` nor a baseline can clear a critical finding.
Only a reviewed `accepted_risks` entry can — with a written reason that
every report repeats.

## How it decides

- **Only code an agent can reach is judged.** A `subprocess.run` in your
  build script is not an agent risk; one reached from an `@mcp.tool()` is,
  even three helper calls and two files away. On `pip`, `requests` and
  `black`, checkride reports zero critical findings.
- **Approval must come first, and from a human.** It has to run before the
  action, on the way to it. A check placed after the action does not count,
  nor does a tool argument named `confirm` (the model sets it), nor
  `approved = True`, nor `if settings.auto_approve:`, nor a permission
  check like `is_authorized()`. MCP elicitation (`await ctx.elicit(...)`)
  does.
- **Inputs are found by where they go, not only by their name.** A
  parameter called `name` that ends up in a file path is checked exactly
  like one called `path`.

The full rules, with every known blind spot:
[RULES.md](https://github.com/PreethamNoelP/checkride/blob/main/RULES.md).

## Use it in CI

**GitHub Actions**

```yaml
- uses: PreethamNoelP/checkride@v0.6.0
  with:
    path: .
```

An `INCOMPLETE` scan fails the step by default; set
`fail-on-incomplete: "false"` to let it pass.

With GitHub code scanning (findings appear on the pull request):

```yaml
- uses: PreethamNoelP/checkride@v0.6.0
  with:
    sarif-file: checkride.sarif
  continue-on-error: true
- uses: github/codeql-action/upload-sarif@v4
  with:
    sarif_file: checkride.sarif
```

(Third-party actions such as `upload-sarif` are shown by tag for
readability; pin them to a commit SHA as this repository's own workflows do.)

Inputs: `path`, `min-score`, `scope`, `fail-on-incomplete`, `sarif-file`,
`config`, `no-config`. For the strictest supply-chain posture, pin the tag's
full commit SHA instead of `v0.6.0`.

**pre-commit**

```yaml
repos:
  - repo: https://github.com/PreethamNoelP/checkride
    rev: v0.6.0
    hooks:
      - id: checkride
```

The hook scans `.` and fails an `INCOMPLETE` scan by default; extra `args`
add options (`args: [--min-score, "80"]`).

## Command line

```console
$ checkride .                     # scan from the repository root
$ checkride src/server.py         # a single file
$ checkride . --json              # machine-readable report
$ checkride . --sarif > out.sarif # SARIF for code scanning
$ checkride . --min-score 80      # stricter threshold (0 disables)
$ checkride . --fail-on-incomplete
$ checkride . --no-config         # ignore the repo's own settings
$ checkride . --scope all         # judge every function with a sink
```

Adopting it on an existing project? Record today's findings, then fail
only on new ones:

```console
$ checkride . --baseline base.json --update-baseline
$ checkride . --baseline base.json
```

Run it from the repository root, so reported paths match what code scanning
expects.

## Configuration

Optional, in `pyproject.toml`:

```toml
[tool.checkride]
min_score = 70
exclude = ["tests/*", "scripts/"]

# Teach it your framework and your approval helper
extra_tool_decorators = ["expose"]
extra_approval_markers = ["greenlight"]

# A gateway already rate-limits calls
assume_external_rate_limiting = true

# A reviewed exception, with a reason every report repeats
[[tool.checkride.accepted_risks]]
rule = "human-oversight"
file = "src/server.py"
function = "rebuild_index"
reason = "Fixed make target; no model input (SEC-142)"
```

Scanning a framework or SDK repository? Its tests, docs and examples are full
of deliberately naive tools, and every one counts as a site, so the score
says little about the library itself. Add
`exclude = ["tests/*", "docs*", "examples/*"]` (or point checkride at the
package directory) to judge the code that ships.

Settings are validated strictly: a typo, an unknown rule, or a setting that
would quietly switch a check off is an error, not a silent no-op. When you
scan code you do not control, use `--no-config` — otherwise a repository's
own settings could exclude its files or accept its own risks. Full
reference:
[RULES.md#configuration](https://github.com/PreethamNoelP/checkride/blob/main/RULES.md#configuration).

## How it works

1. **Find the tools.** Decorators (`@mcp.tool()`, `@tool`,
   `@function_tool`, ...), registrations (`Agent(tools=[...])`,
   `FunctionTool.from_defaults(fn=...)`), and class-based tools.
2. **Follow the calls** from those tools across files — imports, methods,
   helpers, callbacks — to everything an agent can reach.
3. **Check each destructive action** for approval that runs first, error
   handling, and validated inputs; check each tool for logging and rate
   limiting; check settings for permissive defaults.
4. **Report** findings with the exact line and a fix, a score, and a
   verdict — as text, JSON or SARIF.

Two passes over the repository, one syntax-tree walk per file per pass, no
code execution. Design details are in
[CONTRIBUTING.md](https://github.com/PreethamNoelP/checkride/blob/main/CONTRIBUTING.md).

## Trust and adoption

| | |
|---|---|
| **Tests** | 1,619 automated tests on Linux, Windows and macOS, Python 3.11–3.13, plus strict type checking, linting, the accuracy benchmark and a build-and-install check of the published package, on every change |
| **Accuracy** | A labelled benchmark with published precision and recall, including the cases it gets wrong: [How accurate it is](#how-accurate-it-is) |
| **License** | [Apache-2.0](https://github.com/PreethamNoelP/checkride/blob/main/LICENSE) |
| **Changelog** | [CHANGELOG.md](https://github.com/PreethamNoelP/checkride/blob/main/CHANGELOG.md): changes that can alter a score or verdict are called out explicitly |
| **Limitations** | [What it cannot do](#what-it-cannot-do), and every known blind spot in [RULES.md](https://github.com/PreethamNoelP/checkride/blob/main/RULES.md) |
| **Security** | [Is it safe to run?](#is-it-safe-to-run), and [SECURITY.md](https://github.com/PreethamNoelP/checkride/blob/main/SECURITY.md) to report a vulnerability |
| **Contributing** | [CONTRIBUTING.md](https://github.com/PreethamNoelP/checkride/blob/main/CONTRIBUTING.md) and the [Code of Conduct](https://github.com/PreethamNoelP/checkride/blob/main/CODE_OF_CONDUCT.md) |

**Status:** version 0.6 — usable today, and the rules are still being
refined. Expect scores and verdicts to move between releases as detection
improves; the changelog says when.

**Roadmap**

- A benchmark built from real open-source MCP servers
- TypeScript/JavaScript support
- Plugins for custom rules
- New checks: leaked secrets, server-side request forgery, over-broad tool
  permissions

### How accurate it is

A labelled benchmark runs in CI and fails the build if results drift from
the labels in either direction:

| Rule | Precision | Recall |
|---|---:|---:|
| human-oversight | 81.5% | 100.0% |
| input-validation | 81.2% | 100.0% |
| error-handling | 92.9% | 100.0% |
| permissive-defaults | 100.0% | 100.0% |
| **all measured rules** | **84.7%** | **100.0%** |

Critical verdict correct for 14 of 14 test projects. *Precision*: how often
a finding is a real problem. *Recall*: how many real problems it finds. The
benchmark projects are written in the shape of real servers rather than
taken from real repositories, and they deliberately include the cases
checkride gets wrong —
[benchmarks/README.md](https://github.com/PreethamNoelP/checkride/blob/main/benchmarks/README.md).
A second, adversarial corpus written to break the approval check is
published there too, with the cases it still gets wrong. Its numbers are
high now because the fixes were written against it; they show which
patterns are handled, not accuracy on unseen code.

### Is it safe to run?

Yes, including on code you don't trust:

| Area | Behavior |
|---|---|
| **Network** | None. It imports only the Python standard library: `argparse, ast, collections, dataclasses, fnmatch, functools, hashlib, io, json, os, pathlib, re, sys, tokenize, tomllib, typing`. No HTTP client, telemetry or update check. |
| **Code execution** | None. Scanned code is parsed, never imported or run. |
| **Files written** | Only the baseline file you ask for with `--update-baseline`. |
| **Files read** | Python files and MCP config files under the target. Links leading outside the target are refused. |
| **Environment** | Never read — no environment variables, no credentials. |
| **Dependencies** | None at runtime, so no supply chain to audit. |

Every row is enforced by an automated test. Reports contain file paths and
identifier names from your code — never string literals, secrets or source
lines. See
[SECURITY.md](https://github.com/PreethamNoelP/checkride/blob/main/SECURITY.md)
to report a vulnerability.

### What it cannot do

checkride reads code; it does not run it. That makes it safe and fast, and
it sets some honest limits:

- **It can still be wrong.** On the benchmark it finds every known issue,
  and about 1 finding in 7 is a false alarm — typically a read-only
  command, a read-only query, or a validator with an unusual name. Treat
  findings as a careful reviewer's notes, not a final ruling.
- **Approval code it cannot see.** It reads approval decorators defined in
  your project, but not ones from an external library with a neutral name
  (`@guarded`). Name them once with `extra_approval_markers`.
- **Content is not judged.** It checks that a logging call is made and a
  rate limiter is invoked, not what is logged or whether the limits are
  sensible.
- **Python only.** TypeScript and JavaScript MCP servers are on the
  roadmap.
- **A 100/100 is not a certification.** It means every pattern checkride
  knows is in place — not that nothing else can go wrong.

### Contributing

The most useful contribution is a report of a wrong result — a real problem
it missed, or a false alarm — with a small code sample. Each one becomes a
test case. See
[CONTRIBUTING.md](https://github.com/PreethamNoelP/checkride/blob/main/CONTRIBUTING.md)
and the
[changelog](https://github.com/PreethamNoelP/checkride/blob/main/CHANGELOG.md).

Participation is governed by the
[Code of Conduct](https://github.com/PreethamNoelP/checkride/blob/main/CODE_OF_CONDUCT.md).

### License

Released under the
[Apache License 2.0](https://github.com/PreethamNoelP/checkride/blob/main/LICENSE).

---

Created by **Preetham Noel P** · [GitHub](https://github.com/PreethamNoelP)
