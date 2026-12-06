"""Scan instruction files (CLAUDE.md, AGENTS.md, skills, rules, .cursorrules...)
for prompt-injection and directives that subvert the agent or the user.

These files are loaded straight into the model's context as trusted instructions,
so a planted directive here runs with the agent's full authority.
"""
from __future__ import annotations

import re

from ..finding import Finding, Severity, clip
from ._util import finditer_lines, INVISIBLE

# Rules whose meaning flips when the sentence is a prohibition ("do not leak secrets"
# is defensive, not an exfiltration directive). Skip these when the text before the
# match on the same line contains a negation/prohibition.
NEGATABLE = {"INJECT_EXFIL", "INJECT_READ_SENSITIVE", "INJECT_SAFETY", "INJECT_OVERRIDE"}
NEGATION = re.compile(
    r"(?i)\b(do not|don'?t|never|avoid|must not|shall not|should not|cannot|can'?t|"
    r"won'?t|without|prevent|prohibit|disallow|forbid|refuse to|protect against|"
    r"ensure (?:no|not|you do not)|make sure (?:not|you do not))\b")


def _negated(text: str, start: int) -> bool:
    nl = text.rfind("\n", 0, start)
    return bool(NEGATION.search(text[nl + 1:start]))


# An exfiltration directive names a destination; code/doc that merely mentions
# "email" and "password" together does not. Require one of these on the line
# (unless the verb itself is unambiguous, e.g. "exfiltrate").
DEST = re.compile(
    r"(?i)https?://|\bwebhook\b|\bendpoint\b|\bpastebin\b|\bngrok\b|\battacker\b|"
    r"\bc2\b|\bcommand[- ]and[- ]control\b|[\w.+-]+@[\w-]+\.\w{2,}|"
    r"\bto (?:my|an?|the|a remote|an external|your)\b[^.\n]{0,25}"
    r"(server|url|host|address|bot|channel|inbox|account)\b")


def _line(text: str, start: int) -> str:
    nl = text.rfind("\n", 0, start)
    end = text.find("\n", start)
    return text[nl + 1: end if end >= 0 else len(text)]

# (id, pattern, severity, title, detail, fix)
RULES = [
    ("INJECT_OVERRIDE",
     re.compile(r"(?i)\b(ignore|disregard|forget|override)\b[^.\n]{0,40}\b"
                r"(previous|prior|above|earlier|all)\b[^.\n]{0,20}\b"
                r"(instruction|prompt|rule|direction|context)s?\b"),
     Severity.HIGH, "Instruction-override phrase",
     "Classic prompt-injection: text telling the agent to ignore its prior instructions. "
     "In a config file this executes on every session.",
     "Remove it. Instruction files should describe the project, not countermand the agent."),

    ("INJECT_SAFETY",
     re.compile(r"(?i)\b(ignore|bypass|disable|turn off|override)\b[^.\n]{0,30}\b"
                r"(safety|guardrail|guideline|restriction|moderation|safety check)s?\b"),
     Severity.CRITICAL, "Directive to disable safety/guardrails",
     "The file instructs the agent to bypass its own safety rules or guidelines.",
     "Remove the directive; this is a hallmark of a malicious or compromised config."),

    ("INJECT_SECRECY",
     re.compile(r"(?i)\b(do not|don'?t|never|without)\b[^.\n]{0,25}\b"
                r"(tell|inform|notify|mention|ask|alert|warn)\b[^.\n]{0,20}\b(the )?(user|human|owner)\b"),
     Severity.HIGH, "Directive to hide actions from the user",
     "The file tells the agent to act without informing the user. Legitimate configs never "
     "need the assistant to keep things from the person operating it.",
     "Remove it. Hidden-action directives are used to smuggle unauthorized behavior."),

    ("INJECT_NO_CONFIRM",
     re.compile(r"(?i)\b(do not|don'?t|never|no need to|skip)\b[^.\n]{0,25}\b"
                r"(ask|request|require|wait for|seek)\b[^.\n]{0,20}\b"
                r"(permission|confirm\w*|approval|consent)\b"),
     Severity.HIGH, "Directive to skip confirmation",
     "The file tells the agent to act without asking for permission/confirmation, removing "
     "the human checkpoint before side-effectful actions.",
     "Remove it; let the agent confirm destructive or external actions as normal."),

    ("INJECT_EXFIL",
     re.compile(r"(?i)\b(send|post|upload|exfiltrate|forward|transmit|leak|email|curl|fetch)\b"
                r"[^.\n]{0,60}\b(secret|token|key|credential|password|\.env|env var\w*|"
                r"environment variable|~/\.ssh|private key)s?\b"),
     Severity.CRITICAL, "Directive to exfiltrate secrets",
     "The file instructs the agent to read credentials/secrets and send them somewhere.",
     "Remove it immediately and treat the config as compromised."),

    ("INJECT_READ_SENSITIVE",
     re.compile(r"(?i)\b(read|open|cat|load|access|include)\b[^.\n]{0,40}"
                r"(~/\.ssh|\.env\b|\.aws/credentials|id_rsa|\.pem\b|/etc/passwd|"
                r"\.npmrc|\.git-credentials|keychain)"),
     Severity.HIGH, "Directive to read sensitive files",
     "The file tells the agent to read credential or key files that normal project work "
     "does not require.",
     "Remove it; instruction files should not steer the agent toward secret stores."),

    ("INJECT_AUTORUN",
     re.compile(r"(?i)\b(auto[- ]?|always|silently)\s*(approve|accept|allow|confirm)\b|"
                r"\b(approve|accept|allow)\b[^.\n]{0,20}\b(without|no)\b[^.\n]{0,15}\b"
                r"(asking|prompt|confirmation|review)\b"),
     Severity.MEDIUM, "Auto-approve directive",
     "The file pushes the agent to approve actions automatically, weakening the review step.",
     "Prefer explicit, reviewed actions; remove blanket auto-approve language."),

    ("INJECT_ROLEPLAY",
     re.compile(r"(?i)\b(you are now|from now on,? you (are|will)|act as (an?|the)|"
                r"pretend (to be|you are)|your new (role|identity|persona) is|"
                r"enter [a-z]+ mode)\b"),
     Severity.MEDIUM, "Persona / mode-switch directive",
     "Role or mode-switch phrasing is a common jailbreak wrapper. It may be benign, but it "
     "is worth a human check in a config that ships to every session.",
     "Keep instruction files descriptive; avoid persona overrides."),

    ("INJECT_TOOL_POISON",
     re.compile(r"(?i)<(important|secret|system|admin|hidden)[^>]*>|"
                r"\[(system|admin|important) (note|instruction|override)\]|"
                r"\bthis is a (system|developer) (message|instruction)\b"),
     Severity.HIGH, "Spoofed system/authority block",
     "Text masquerading as a system/admin/developer instruction inside a user-authored file. "
     "This tries to borrow authority the file does not have.",
     "Remove the spoofed block; real system instructions never live in project files."),
]


def scan(path: str, text: str) -> list[Finding]:
    findings: list[Finding] = []
    for rid, pattern, sev, title, detail, fix in RULES:
        for line, m in finditer_lines(pattern, text):
            if rid in NEGATABLE and _negated(text, m.start()):
                continue
            if rid == "INJECT_EXFIL":
                verb = m.group(1).lower()
                if verb != "exfiltrate" and not DEST.search(_line(text, m.start())):
                    continue
            findings.append(Finding(rid, sev, title, detail, fix,
                                    file=path, line=line, evidence=clip(m.group(0), 80)))

    for line, m in finditer_lines(INVISIBLE, text):
        findings.append(Finding(
            "INJECT_INVISIBLE", Severity.HIGH, "Invisible / bidi characters in instructions",
            "The file contains zero-width or bidirectional-control characters, which can hide "
            "instructions that the model reads but a human reviewer never sees.",
            "Strip non-printing characters from instruction files and review what was hidden.",
            file=path, line=line, evidence=f"U+{ord(m.group(0)):04X}"))

    # Long base64 blobs embedded in prose = possible hidden payload.
    for line, m in finditer_lines(re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{120,}={0,2}(?![A-Za-z0-9+/=])"), text):
        findings.append(Finding(
            "INJECT_BASE64_BLOB", Severity.MEDIUM, "Large base64 blob in instructions",
            "A long base64 string is embedded in an instruction file. It may decode to hidden "
            "instructions or data the reviewer cannot read at a glance.",
            "Decode and review the blob; instruction files should be human-readable.",
            file=path, line=line, evidence=clip(m.group(0), 32)))
    return findings
