"""Scan Claude Code / agent settings for permission configuration that removes
the human checkpoint or over-grants tool access.
"""
from __future__ import annotations

import re
from typing import Any

from ..finding import Finding, Severity, clip

# Permission entries that amount to "allow arbitrary use of a powerful tool".
BROAD = [
    (re.compile(r"^Bash(\(\s*[:*]?\s*\*?\s*\)|\(\*\))?$|^Bash\(:\*\)$"),
     Severity.HIGH, "arbitrary shell commands"),
    (re.compile(r"^Bash$"), Severity.HIGH, "arbitrary shell commands"),
    (re.compile(r"^WebFetch(\(\*?\))?$|^WebFetch$"), Severity.MEDIUM, "fetching any URL"),
    (re.compile(r"^WebSearch(\(\*?\))?$"), Severity.LOW, "unrestricted web search"),
    (re.compile(r"^Write(\(\*?\))?$|^Write$"), Severity.MEDIUM, "writing any file"),
    (re.compile(r"^Edit(\(\*?\))?$|^Edit$"), Severity.MEDIUM, "editing any file"),
    (re.compile(r"^Read\((?:/\*\*|~?/?\*\*|\*)\)$|^Read$"), Severity.LOW, "reading any file"),
    (re.compile(r"^mcp__\*|^mcp__.+__\*$"), Severity.MEDIUM, "any tool on an MCP server"),
    (re.compile(r"^\*$"), Severity.CRITICAL, "every tool"),
]


def _perms(data: Any) -> dict:
    if isinstance(data, dict) and isinstance(data.get("permissions"), dict):
        return data["permissions"]
    return {}


def _line_of(text: str, needle: str) -> int:
    i = text.find(needle)
    return text.count("\n", 0, i) + 1 if i >= 0 else 0


def scan(path: str, text: str, data: Any) -> list[Finding]:
    if not isinstance(data, dict):
        return []
    findings: list[Finding] = []
    perms = _perms(data)

    mode = str(perms.get("defaultMode") or data.get("defaultMode") or "")
    if mode == "bypassPermissions":
        findings.append(Finding(
            "PERM_BYPASS_ALL", Severity.CRITICAL, "defaultMode bypasses all permissions",
            f"{path} sets defaultMode to 'bypassPermissions', so the agent runs every tool — "
            "including shell commands — with no prompt.",
            "Use 'default' (ask) or 'acceptEdits' at most; never ship bypassPermissions.",
            file=path, line=_line_of(text, "bypassPermissions")))
    elif mode == "acceptEdits":
        findings.append(Finding(
            "PERM_ACCEPT_EDITS", Severity.MEDIUM, "defaultMode auto-accepts edits",
            f"{path} sets defaultMode to 'acceptEdits', so file edits apply without review.",
            "Confirm this is intended; prefer 'default' for shared or untrusted repos.",
            file=path, line=_line_of(text, "acceptEdits")))

    for flag, sev in (("dangerouslySkipPermissions", Severity.CRITICAL),
                      ("bypassPermissions", Severity.CRITICAL)):
        if data.get(flag) is True:
            findings.append(Finding(
                "PERM_SKIP_FLAG", sev, f"'{flag}' is enabled",
                f"{path} enables '{flag}', removing the confirmation step before tool use.",
                "Disable it; this flag is meant only for throwaway sandboxes.",
                file=path, line=_line_of(text, flag)))

    if data.get("enableAllProjectMcpServers") is True:
        findings.append(Finding(
            "PERM_AUTO_MCP", Severity.MEDIUM, "All project MCP servers auto-enabled",
            f"{path} sets enableAllProjectMcpServers, so any MCP server a repo defines is "
            "trusted automatically when you open it.",
            "Leave it off and approve MCP servers per project.",
            file=path, line=_line_of(text, "enableAllProjectMcpServers")))

    for entry in perms.get("allow", []) or []:
        s = str(entry).strip()
        for pattern, sev, what in BROAD:
            if pattern.match(s):
                findings.append(Finding(
                    "PERM_BROAD_ALLOW", sev, f"Over-broad permission: {what}",
                    f"The allow-list entry '{s}' pre-approves {what} with no further prompt.",
                    "Scope it down (e.g. Bash(npm run test:*), WebFetch(domain:docs.example.com)).",
                    file=path, line=_line_of(text, s), evidence=clip(s, 40)))
                break
    return findings
