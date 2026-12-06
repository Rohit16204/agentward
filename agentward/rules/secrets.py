"""Detect hard-coded secrets in agent config / instruction files.

Config files are shared, committed, and fed to the model, so a live key in
one is both a leak and something an agent might echo back.
"""
from __future__ import annotations

import re

from ..finding import Finding, Severity, clip
from ._util import finditer_lines

# (compiled pattern, label, severity). Ordered most-specific first.
SECRET_PATTERNS = [
    (re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----"),
     "private key", Severity.CRITICAL),
    (re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}"), "Anthropic API key", Severity.CRITICAL),
    (re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9]{20,}"), "OpenAI API key", Severity.CRITICAL),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AWS access key id", Severity.CRITICAL),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"), "GitHub token", Severity.CRITICAL),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}"), "Slack token", Severity.CRITICAL),
    (re.compile(r"\b(?:sk|pk|rk)_(?:live|test)_[0-9a-zA-Z]{16,}\b"), "Stripe key", Severity.HIGH),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), "Google API key", Severity.HIGH),
    (re.compile(r"\bglpat-[0-9A-Za-z_-]{20,}\b"), "GitLab token", Severity.HIGH),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
     "JWT (possible bearer token)", Severity.MEDIUM),
]

# Generic "NAME = long-opaque-value" assignments for secret-looking keys.
GENERIC_KEY = re.compile(
    r"(?i)\b([a-z0-9_]*(?:api[_-]?key|secret|token|password|passwd|client[_-]?secret|"
    r"access[_-]?key|private[_-]?key|auth[_-]?token)[a-z0-9_]*)\b\s*[:=]\s*"
    r"['\"]?([^\s'\"]{12,})['\"]?"
)
# Values that are obviously placeholders / env references, not real secrets.
PLACEHOLDER = re.compile(
    r"(?i)^(?:\$\{?[a-z0-9_]+\}?|%[a-z0-9_]+%|<[^>]+>|your[_-].*|xx+|\.{3,}|changeme|"
    r"example|placeholder|dummy|redacted|sample|test|null|none|true|false|\d+|"
    r"env:.*|secret-name.*|process\..*|os\..*|import\..*|deno\..*|system\..*|"
    r"config\..*|settings\..*|globalthis\..*)$"
)
# A plausible literal credential: word-ish chars only (no code punctuation, no dots),
# so method calls (req.headers...), env refs (process.env.X) and expressions are excluded.
LITERAL = re.compile(r"[A-Za-z0-9_\-+=]{12,}$")
# All-caps-underscore values are usually an env-var NAME being referenced, not a secret.
ENV_NAME = re.compile(r"^[A-Z][A-Z0-9_]+$")


def _looks_literal(value: str) -> bool:
    if PLACEHOLDER.match(value) or ENV_NAME.match(value):
        return False
    if re.search(r"x{4,}", value, re.I) or "..." in value:
        return False
    if not LITERAL.fullmatch(value):          # contains dots/code punctuation -> code, not a literal
        return False
    # require some entropy: both letters and digits, or an underscore-delimited token
    return bool(re.search(r"[A-Za-z]", value) and re.search(r"[0-9]", value)) or "_" in value


def scan(path: str, text: str) -> list[Finding]:
    findings: list[Finding] = []

    for pattern, label, sev in SECRET_PATTERNS:
        for line, m in finditer_lines(pattern, text):
            findings.append(Finding(
                id="SECRET_LITERAL",
                severity=sev,
                title=f"Hard-coded secret in config ({label})",
                detail=f"A {label} appears in {path}. Agent config is committed and fed to "
                       "the model, so the key is both exposed in version control and liable "
                       "to be echoed back by the assistant.",
                fix="Remove the secret, rotate it, and inject it at runtime via an environment "
                    "variable reference instead of a literal.",
                file=path, line=line, evidence=clip(m.group(0), 40),
            ))

    seen = {(f.file, f.line) for f in findings}
    for line, m in finditer_lines(GENERIC_KEY, text):
        value = m.group(2)
        if (path, line) in seen or not _looks_literal(value):
            continue
        findings.append(Finding(
            id="SECRET_ASSIGNMENT",
            severity=Severity.HIGH,
            title="Secret-looking value assigned in config",
            detail=f"'{m.group(1)}' is set to a literal value in {path}. If this is a real "
                   "credential it is leaked in the repo and visible to the agent.",
            fix="Replace the literal with an env var reference (e.g. ${MY_TOKEN}) and keep the "
                "real value out of committed files.",
            file=path, line=line, evidence=clip(m.group(1) + "=" + value[:6] + "...", 48),
        ))
    return findings
