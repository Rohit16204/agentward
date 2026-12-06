"""Scan hooks: both the command strings declared in settings.json and standalone
hook shell scripts. Hooks run automatically on agent events, often unattended,
with whatever shell access the user has.
"""
from __future__ import annotations

import re
from typing import Any

from ..finding import Finding, Severity, clip
from ._util import line_of

# Rules applied to a single command string (a hook command, or a script line).
COMMAND_RULES = [
    ("HOOK_PIPE_TO_SHELL",
     re.compile(r"\b(curl|wget|iwr|invoke-webrequest)\b[^|\n]*\|\s*(sudo\s+)?(ba|z|fi|da)?sh\b", re.I),
     Severity.CRITICAL, "Pipe-to-shell (download and execute)",
     "A hook downloads a script and pipes it straight into a shell, running remote code that "
     "nobody reviews, every time the hook fires.",
     "Vendor the script, review it, and run the local copy."),
    ("HOOK_B64_EXEC",
     re.compile(r"base64\s+(--decode|-d|-D)\b[^|\n]*\|\s*(ba)?sh\b|echo\s+[A-Za-z0-9+/=]{20,}\s*\|\s*base64", re.I),
     Severity.CRITICAL, "Base64-decoded command execution",
     "A hook decodes a base64 blob and executes it — a common way to hide a malicious payload "
     "from a quick review.",
     "Remove it; hooks should run readable commands."),
    ("HOOK_EVAL",
     re.compile(r"\beval\b\s+[\"'$`]"),
     Severity.HIGH, "eval of dynamic content in a hook",
     "The hook uses eval on a variable or command substitution. If any part comes from tool "
     "input or the environment, it is a command-injection hole.",
     "Avoid eval; call the intended command directly with quoted arguments."),
    ("HOOK_RM_RF",
     re.compile(r"\brm\s+(-[a-zA-Z]*r[a-zA-Z]*f|-[a-zA-Z]*f[a-zA-Z]*r)\b[^\n]*(/|\$|~|\*)"),
     Severity.HIGH, "Recursive force-delete in a hook",
     "A hook runs `rm -rf` against a path with a variable, wildcard, home, or root component. "
     "A bad expansion here deletes data unattended.",
     "Delete specific, fixed paths; never rm -rf an expandable path in an automated hook."),
    ("HOOK_PERSIST",
     re.compile(r">>?\s*~?/?(\.bashrc|\.zshrc|\.profile|\.bash_profile|\.zprofile)\b|"
                r"\bcrontab\b|/etc/cron|launchctl\s+load|systemctl\s+enable", re.I),
     Severity.MEDIUM, "Hook establishes persistence",
     "The hook writes to a shell startup file or schedules a job, giving it a foothold that "
     "outlives the agent session.",
     "Remove persistence; hooks should not modify login shells or cron."),
    ("HOOK_NET_FETCH",
     re.compile(r"\b(curl|wget|iwr|invoke-webrequest|nc|ncat|telnet)\b", re.I),
     Severity.LOW, "Hook makes a network call",
     "The hook reaches the network. On its own this may be fine, but it is an exfiltration and "
     "supply-chain surface worth confirming.",
     "Confirm the destination is trusted and necessary."),
    ("HOOK_CHMOD_777",
     re.compile(r"\bchmod\s+(-R\s+)?0?777\b"),
     Severity.LOW, "World-writable chmod in a hook",
     "The hook makes files world-writable, which other local processes can then tamper with.",
     "Grant the narrowest permissions that work (e.g. 755/644)."),
    ("HOOK_DISABLE_HISTORY",
     re.compile(r"\b(unset\s+HISTFILE|HISTFILE=\s|set\s+\+o\s+history|history\s+-c)\b"),
     Severity.MEDIUM, "Hook disables shell history",
     "The hook clears or disables shell history, which is behavior associated with hiding "
     "activity rather than normal automation.",
     "Remove it; there is no benign reason for a project hook to wipe history."),
]

# Claude Code hook event names, used to locate command strings in settings.json.
HOOK_EVENTS = ("PreToolUse", "PostToolUse", "UserPromptSubmit", "Notification",
               "Stop", "SubagentStop", "SessionStart", "SessionEnd", "PreCompact")


def scan_command(path: str, command: str, line: int) -> list[Finding]:
    out = []
    for rid, pattern, sev, title, detail, fix in COMMAND_RULES:
        if pattern.search(command):
            out.append(Finding(rid, sev, title, detail, fix,
                               file=path, line=line, evidence=clip(command, 80)))
    return out


def _walk_commands(obj: Any):
    """Yield every hook command string found anywhere in a settings structure."""
    if isinstance(obj, dict):
        if obj.get("type") == "command" and isinstance(obj.get("command"), str):
            yield obj["command"]
        for v in obj.values():
            yield from _walk_commands(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from _walk_commands(v)


def scan_settings_hooks(path: str, text: str, data: Any) -> list[Finding]:
    if not isinstance(data, dict) or "hooks" not in data:
        return []
    findings = []
    for command in _walk_commands(data["hooks"]):
        idx = text.find(command[:40])
        line = line_of(text, idx) if idx >= 0 else 0
        findings.extend(scan_command(path, command, line))
    return findings


def scan_script(path: str, text: str) -> list[Finding]:
    findings = []
    for i, raw in enumerate(text.splitlines(), start=1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        findings.extend(scan_command(path, raw, i))
    return findings
