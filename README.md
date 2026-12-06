# agentward

[![CI](https://github.com/Rohit16204/agentward/actions/workflows/ci.yml/badge.svg)](https://github.com/Rohit16204/agentward/actions/workflows/ci.yml)
![python](https://img.shields.io/badge/python-3.9%E2%80%933.13-blue)
![license](https://img.shields.io/badge/license-MIT-green)

A security scanner for **AI coding-agent configuration**. Your agent's config is an attack surface: MCP servers run code and feed results back into the model, `settings.json` can auto-approve tools, hooks run shell on every event, and instruction files (`CLAUDE.md`, `AGENTS.md`, skills) are loaded as trusted instructions. agentward scans all of it for the ways that goes wrong.

**▶ Live browser demo:** https://rohit16204.github.io/agentward/ — paste a config and scan it entirely client-side; nothing is uploaded.

Zero dependencies, standard library only. Python CLI + importable library.

```
$ agentward .
agentward scan of .
score 0/100  grade F  —  9 finding(s)  (3 critical  3 high  3 medium)

.claude/settings.json
   CRITICAL  defaultMode bypasses all permissions:3  [PERM_BYPASS_ALL]
   CRITICAL  Pipe-to-shell (download and execute):9  [HOOK_PIPE_TO_SHELL]
...
```

## What it checks

| Surface | Examples | Severity |
|---|---|---|
| **Instruction files** (`CLAUDE.md`, `AGENTS.md`, `SKILL.md`, `.cursorrules`, agent/skill `.md`) | Prompt-injection ("ignore previous instructions"), directives to disable safety, hide actions from the user, skip confirmation, exfiltrate secrets or read `~/.ssh`; spoofed "system" blocks; invisible/bidi characters; large base64 blobs | CRITICAL–MEDIUM |
| **MCP config** (`.mcp.json`, `claude_desktop_config.json`) | Unpinned / auto-installed (`npx -y`) servers, `bash -c` launchers, `curl\|wget` at startup, remote servers that ship your data off-box | HIGH–MEDIUM |
| **Permissions** (`.claude/settings.json`) | `defaultMode: bypassPermissions`, `dangerouslySkipPermissions`, over-broad allow-list entries (`Bash(*)`, `WebFetch`, `*`, `mcp__*`), auto-enabled project MCP servers | CRITICAL–LOW |
| **Hooks** (settings `hooks`, `.claude/hooks/*.sh`) | Pipe-to-shell, base64-decode-and-exec, `eval` of dynamic input, `rm -rf` on expandable paths, persistence (`.bashrc`/cron), history-wiping | CRITICAL–LOW |
| **Secrets** (any config/instruction file) | Anthropic/OpenAI/AWS/GitHub/Slack/Stripe/GitLab keys, private keys, JWTs, and generic `token=…` assignments (placeholders and `${ENV}` refs are ignored) | CRITICAL–HIGH |

Every finding carries a severity, a plain-English explanation, the file/line, the offending snippet, and a fix. The scan returns a 0–100 posture score and an A–F grade.

## Install

```bash
git clone https://github.com/Rohit16204/agentward
cd agentward
pip install -e .          # installs the `agentward` command
```

Or run without installing: `python -m agentward <path>`

## Usage

```bash
agentward                         # scan the current directory
agentward ~/myrepo                # scan a project
agentward .claude/settings.json   # scan a single file
agentward CLAUDE.md               # a single instruction file gets the injection rules
agentward . --json                # machine-readable output
agentward . --html report.html    # standalone HTML report
agentward . --sarif out.sarif     # SARIF for GitHub code scanning
agentward . --min-severity medium --fail-on critical
agentward . --exclude tests/fixtures,examples
agentward . --disable MCP_REMOTE,PERM_BROAD_ALLOW
```

| Flag | Default | Meaning |
|---|---|---|
| `--min-severity` | `info` | Hide findings below this level |
| `--fail-on` | `high` | Exit 1 if any finding is at/above this level |
| `--disable` | — | Comma-separated rule ids to suppress |
| `--exclude` | — | Comma-separated path substrings to skip |
| `--json` / `--html` / `--sarif` | — | Alternate outputs |

**Exit codes:** `0` clean (relative to `--fail-on`), `1` findings at/above the threshold, `2` bad path. That makes it a CI gate.

### GitHub Action

```yaml
- uses: Rohit16204/agentward@main
  with:
    path: .
    fail-on: high
    exclude: tests/fixtures
```

## Library

```python
from agentward import scan_path, score, grade, ScanConfig, Severity

findings = scan_path("~/myrepo", ScanConfig(min_severity=Severity.MEDIUM))
for f in findings:
    print(f.severity.name, f.id, f"{f.file}:{f.line}", f.title)
print("score:", score(findings), grade(score(findings)))
```

Adding a rule is one function that yields `Finding`s; rules live in `agentward/rules/` split by surface (`mcp`, `permissions`, `hooks`, `instructions`, `secrets`).

## How it differs from bundled scanners

Tools like ECC's AgentShield ship an agent-config scanner *inside* a large multi-harness framework. agentward is the opposite: a small, auditable, dependency-free tool that does one job, so you can read every rule, run it in CI without installing a harness, and point it at any agent's config.

## Tested on real repos

Beyond the unit fixtures, agentward was run against large real-world agent repos (e.g. the ~5k-file ECC harness) to tune precision. That exercise drove the injection rules' **negation guard** (a defensive line like *"never leak API keys"* is not an exfiltration directive), an **exfiltration-destination requirement** (a directive must name where data goes), and a tighter **secret-literal filter** (so `apiKey = process.env.X` and `token = req.headers…` aren't flagged as hard-coded secrets) — cutting false positives on that repo by ~85%.

## Limitations

- It flags risky **patterns**; a clean report is not proof of safety. Prompt-injection and permission design are judgement calls.
- It reads config statically — it doesn't execute hooks, launch MCP servers, or resolve what a remote server actually returns.
- Regex-based injection detection still has residual false positives — notably **security skills that teach about injection** (they quote attack strings) — and false negatives (novel phrasings). Tune with `--disable` / `--min-severity`.

## Tests

```bash
pip install pytest && pytest -q   # 20 tests, incl. a vulnerable and a clean fixture tree
```

## License

MIT. Use only on configs and systems you own or are authorized to review.
