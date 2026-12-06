"""Walk an agent workspace, classify config/instruction files, and run the rules."""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .finding import Finding, Severity
from .rules import mcp, hooks, permissions, instructions, secrets

# Directories whose contents configure or instruct a coding agent.
AGENT_DIRS = {
    ".claude", ".cursor", ".codex", ".gemini", ".github", ".opencode", ".windsurf",
    ".qoder-plugin", ".claude-plugin", ".agents", "agents", "skills", "commands",
    "rules", "contexts", "hooks", ".kiro", ".trae", ".zed",
}
INSTRUCTION_NAMES = {
    "claude.md", "agents.md", "gemini.md", "qwen.md", "soul.md",
    ".cursorrules", ".windsurfrules", "skill.md", "copilot-instructions.md",
}
MCP_NAMES = {".mcp.json", "mcp.json", "claude_desktop_config.json", "mcp.config.json"}
SETTINGS_NAMES = {"settings.json", "settings.local.json"}

SKIP_DIRS = {".git", "node_modules", "dist", "build", ".venv", "venv", "__pycache__",
             ".next", "target", "vendor", ".cache"}
TEXT_EXT = {".md", ".mdc", ".json", ".jsonc", ".toml", ".yaml", ".yml", ".sh",
            ".bash", ".zsh", ".ps1", ".txt", ".env"}
MAX_BYTES = 1_000_000


@dataclass
class ScanConfig:
    min_severity: Severity = Severity.INFO
    disable: frozenset = field(default_factory=frozenset)   # rule ids to drop
    exclude: tuple = ()                                      # path substrings to skip
    max_bytes: int = MAX_BYTES


def _load_json(text: str) -> Any:
    try:
        return json.loads(text)
    except (json.JSONDecodeError, ValueError):
        # Tolerate // and /* */ comments (jsonc) and trailing commas.
        import re
        cleaned = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
        cleaned = re.sub(r"(^|\s)//[^\n]*", r"\1", cleaned)
        cleaned = re.sub(r",(\s*[}\]])", r"\1", cleaned)
        try:
            return json.loads(cleaned)
        except (json.JSONDecodeError, ValueError):
            return None


def scan_file(rel: str, text: str, explicit: bool = False) -> list[Finding]:
    """Run every applicable rule on one file's text. `rel` is the display path.

    `explicit=True` (a file the user named directly) relaxes the instruction-file
    heuristic so any markdown/text file gets the prompt-injection rules.
    """
    name = os.path.basename(rel).lower()
    ext = os.path.splitext(name)[1]
    parts = {p.lower() for p in Path(rel).parts}
    in_agent_dir = bool(parts & AGENT_DIRS)
    findings: list[Finding] = []

    data = _load_json(text) if ext in (".json", ".jsonc") else None

    # Instruction / prompt-injection surface.
    if (name in INSTRUCTION_NAMES or ext == ".mdc" or (ext == ".md" and in_agent_dir)
            or (explicit and ext in ("", ".md", ".mdc", ".txt"))):
        findings += instructions.scan(rel, text)

    # JSON-shaped config: dispatch by the keys actually present.
    if isinstance(data, dict):
        if any(k in data for k in ("mcpServers", "mcp_servers", "servers")) or name in MCP_NAMES:
            findings += mcp.scan(rel, text, data)
        if any(k in data for k in ("permissions", "defaultMode", "dangerouslySkipPermissions",
                                   "enableAllProjectMcpServers")) or name in SETTINGS_NAMES:
            findings += permissions.scan(rel, text, data)
        if "hooks" in data:
            findings += hooks.scan_settings_hooks(rel, text, data)

    # Shell hook scripts.
    if ext in (".sh", ".bash", ".zsh", ".ps1") or "hook" in name:
        findings += hooks.scan_script(rel, text)

    # Secrets in any config/instruction file.
    findings += secrets.scan(rel, text)

    # Collapse multiple hits of the same rule on the same line.
    seen, unique = set(), []
    for f in findings:
        key = (f.id, f.file, f.line)
        if key not in seen:
            seen.add(key)
            unique.append(f)
    return unique


def _is_candidate(rel: str, name: str, ext: str, parts: set) -> bool:
    if name in INSTRUCTION_NAMES or name in MCP_NAMES or name in SETTINGS_NAMES:
        return True
    if name.startswith(".env"):
        return True
    if ext not in TEXT_EXT:
        return False
    if parts & AGENT_DIRS:
        return True
    if ext in (".sh", ".bash", ".zsh", ".ps1") and "hook" in name:
        return True
    if ext in (".json", ".jsonc", ".md", ".mdc"):
        # top-level agent files only, to avoid flagging ordinary docs/configs
        return len(Path(rel).parts) == 1
    return False


def scan_path(root: str, config: ScanConfig | None = None) -> list[Finding]:
    config = config or ScanConfig()
    p = Path(root)

    if p.is_file():
        text = _read(p, config.max_bytes)
        findings = scan_file(p.name, text, explicit=True) if text is not None else []
        findings = [f for f in findings
                    if f.severity >= config.min_severity and f.id not in config.disable]
        findings.sort(key=lambda f: (-f.severity, f.file, f.line))
        return findings
    else:
        files = []
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
            for fn in filenames:
                full = Path(dirpath) / fn
                rel = str(full.relative_to(root))
                if any(x in rel for x in config.exclude):
                    continue
                name, ext = fn.lower(), os.path.splitext(fn.lower())[1]
                parts = {x.lower() for x in Path(rel).parts}
                if not _is_candidate(rel, name, ext, parts):
                    continue
                text = _read(full, config.max_bytes)
                if text is not None:
                    files.append((rel, text))

    findings: list[Finding] = []
    for rel, text in files:
        findings.extend(scan_file(rel, text))

    findings = [f for f in findings
                if f.severity >= config.min_severity and f.id not in config.disable]
    findings.sort(key=lambda f: (-f.severity, f.file, f.line))
    return findings


def _read(path: Path, max_bytes: int) -> str | None:
    try:
        if path.stat().st_size > max_bytes:
            return None
        return path.read_text(encoding="utf-8", errors="replace")
    except (OSError, UnicodeError):
        return None
