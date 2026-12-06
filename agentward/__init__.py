"""agentward — a security scanner for AI coding-agent configuration.

Scans an agent workspace (.mcp.json, settings.json permissions & hooks, hook
scripts, and instruction files like CLAUDE.md / AGENTS.md / skills) for
prompt-injection, dangerous permissions, risky MCP servers, insecure hooks, and
leaked secrets.
"""
from .finding import Finding, Severity
from .scanner import ScanConfig, scan_path, scan_file

__version__ = "0.1.0"


def score(findings: list[Finding]) -> int:
    """0-100 posture score (100 = clean)."""
    weight = {Severity.CRITICAL: 40, Severity.HIGH: 20, Severity.MEDIUM: 8,
              Severity.LOW: 2, Severity.INFO: 0}
    return max(0, 100 - sum(weight[f.severity] for f in findings))


def grade(s: int) -> str:
    return "A" if s >= 90 else "B" if s >= 75 else "C" if s >= 50 else "D" if s >= 25 else "F"


__all__ = ["Finding", "Severity", "ScanConfig", "scan_path", "scan_file",
           "score", "grade", "__version__"]
