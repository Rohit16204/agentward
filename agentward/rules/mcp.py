"""Scan MCP server configuration (.mcp.json, claude_desktop_config.json, etc.).

MCP servers are launched by the agent and their results flow back into the model
as context, so each one is both a code-execution and a prompt-injection surface.
"""
from __future__ import annotations

import re
from typing import Any

from ..finding import Finding, Severity, clip

SHELLS = {"bash", "sh", "zsh", "dash", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh"}
INSTALLERS = {"npx", "npm", "pnpm", "yarn", "bunx", "bun", "uvx", "pipx", "uv", "dlx"}
AUTO_FLAGS = {"-y", "--yes", "-f", "--force"}
REMOTE_TYPES = {"sse", "http", "streamable-http", "streamableHttp", "websocket", "ws"}


def _line_of_key(text: str, key: str) -> int:
    m = re.search(r'"' + re.escape(key) + r'"\s*:', text)
    return text.count("\n", 0, m.start()) + 1 if m else 0


def _servers(data: Any) -> dict:
    if not isinstance(data, dict):
        return {}
    for k in ("mcpServers", "mcp_servers", "servers"):
        if isinstance(data.get(k), dict):
            return data[k]
    return {}


def scan(path: str, text: str, data: Any) -> list[Finding]:
    servers = _servers(data)
    findings: list[Finding] = []

    for name, cfg in servers.items():
        if not isinstance(cfg, dict):
            continue
        line = _line_of_key(text, name)
        command = str(cfg.get("command") or "").strip()
        base = command.replace("\\", "/").rsplit("/", 1)[-1].lower()
        args = [str(a) for a in cfg.get("args", []) if not isinstance(a, (dict, list))]
        url = cfg.get("url") or cfg.get("endpoint")
        stype = str(cfg.get("type") or cfg.get("transport") or "").lower()

        def add(rid, sev, title, detail, fix):
            findings.append(Finding(rid, sev, title, detail, fix,
                                    file=path, line=line, evidence=clip(name, 40)))

        if url or stype in {t.lower() for t in REMOTE_TYPES}:
            add("MCP_REMOTE", Severity.MEDIUM, f"Remote MCP server ('{name}')",
                f"Server '{name}' is remote ({url or stype}). Your prompts and tool arguments "
                "leave the machine, and its responses are injected into the model as context "
                "with no origin check.",
                "Confirm you trust and control the endpoint; pin it and prefer local servers "
                "for sensitive work.")

        if base in SHELLS and any(a in ("-c", "-Command", "/c", "/C", "-EncodedCommand") for a in args):
            add("MCP_SHELL_LAUNCH", Severity.HIGH, f"MCP server runs a shell command ('{name}')",
                f"Server '{name}' launches via '{command} {' '.join(args[:2])}...', i.e. an "
                "inline shell command rather than a reviewed executable.",
                "Point the server at a concrete command/binary; avoid bash -c style launchers.")

        joined = " ".join([command] + args)
        if re.search(r"\b(curl|wget|iwr|invoke-webrequest)\b", joined, re.I):
            add("MCP_NETWORK_FETCH", Severity.HIGH, f"MCP launcher fetches from the network ('{name}')",
                f"The launch command for '{name}' calls curl/wget, i.e. it downloads code or "
                "data at startup — a supply-chain and SSRF risk.",
                "Vendor the dependency and launch a local, reviewed command instead.")

        if base in INSTALLERS:
            if any(f in args for f in AUTO_FLAGS):
                add("MCP_AUTO_INSTALL", Severity.MEDIUM, f"MCP server auto-installs on launch ('{name}')",
                    f"'{name}' runs {base} with an auto-confirm flag, so it installs and runs "
                    "whatever the registry currently serves, unattended.",
                    "Drop -y/--yes, vet the package, and install it ahead of time.")
            pkg = next((a for a in args if not a.startswith("-")), "")
            if pkg and not pkg.startswith((".", "/", "~")) and "@" not in pkg.lstrip("@").split("/")[0] \
                    and not re.search(r"@\d", pkg):
                add("MCP_UNPINNED", Severity.MEDIUM, f"MCP server package is unpinned ('{name}')",
                    f"'{name}' launches package '{pkg}' with no @version pin, so a new (or "
                    "hijacked) release is pulled silently on the next run.",
                    f"Pin an exact version, e.g. {pkg}@1.2.3, and bump deliberately.")

    return findings
