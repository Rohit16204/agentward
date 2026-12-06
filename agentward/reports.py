"""Output formatters: colored text, JSON, SARIF (GitHub code scanning), and HTML."""
from __future__ import annotations

import html
import json
from collections import Counter
from datetime import datetime, timezone

from . import __version__, score, grade
from .finding import Finding, Severity

COLORS = {
    Severity.CRITICAL: "\033[1;97;41m", Severity.HIGH: "\033[1;31m",
    Severity.MEDIUM: "\033[1;33m", Severity.LOW: "\033[36m", Severity.INFO: "\033[2m",
}
RESET, BOLD, DIM = "\033[0m", "\033[1m", "\033[2m"
SARIF_LEVEL = {Severity.CRITICAL: "error", Severity.HIGH: "error",
               Severity.MEDIUM: "warning", Severity.LOW: "note", Severity.INFO: "note"}
SEC_SEVERITY = {Severity.CRITICAL: "9.5", Severity.HIGH: "8.0", Severity.MEDIUM: "5.0",
                Severity.LOW: "3.0", Severity.INFO: "0.0"}
HEX = {"CRITICAL": "#7f1d1d", "HIGH": "#dc2626", "MEDIUM": "#d97706",
       "LOW": "#0891b2", "INFO": "#64748b"}


def _c(text, code, on): return f"{code}{text}{RESET}" if on else text


def summary_line(findings: list[Finding]) -> str:
    c = Counter(f.severity.name for f in findings)
    order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    return "  ".join(f"{c[k]} {k.lower()}" for k in order if c[k])


def render_text(findings: list[Finding], root: str, color: bool) -> str:
    s = score(findings)
    out = [_c(f"agentward scan of {root}", BOLD, color),
           _c(f"score {s}/100  grade {grade(s)}  —  {len(findings)} finding(s)"
              + (f"  ({summary_line(findings)})" if findings else ""), BOLD, color)]
    if not findings:
        out.append(_c("\n  No issues found.", "\033[32m", color))
    cur = None
    for f in findings:
        if f.file != cur:
            cur = f.file
            out.append(f"\n{_c(f.file or '(input)', BOLD, color)}")
        loc = f":{f.line}" if f.line else ""
        tag = _c(f" {f.severity.name:<8} ", COLORS[f.severity], color)
        out.append(f"  {tag} {f.title}{_c(loc, DIM, color)}  {_c('[' + f.id + ']', DIM, color)}")
        out.append(f"      {f.detail}")
        if f.evidence:
            out.append(_c(f"      evidence: {f.evidence}", DIM, color))
        out.append(_c(f"      fix: {f.fix}", DIM, color))
    return "\n".join(out)


def to_json(findings: list[Finding], root: str) -> str:
    return json.dumps({
        "tool": "agentward", "version": __version__, "root": root,
        "score": score(findings), "grade": grade(score(findings)),
        "counts": dict(Counter(f.severity.name for f in findings)),
        "findings": [f.to_dict() for f in findings],
    }, indent=2, ensure_ascii=False)


def to_sarif(findings: list[Finding]) -> dict:
    rules, seen, results = [], set(), []
    for f in findings:
        if f.id not in seen:
            seen.add(f.id)
            rules.append({
                "id": f.id, "name": f.id.title().replace("_", ""),
                "shortDescription": {"text": f.title},
                "fullDescription": {"text": f.fix},
                "defaultConfiguration": {"level": SARIF_LEVEL[f.severity]},
                "properties": {"security-severity": SEC_SEVERITY[f.severity]},
            })
        results.append({
            "ruleId": f.id, "level": SARIF_LEVEL[f.severity],
            "message": {"text": f"{f.title}: {f.detail} Fix: {f.fix}"},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": f.file or "input"},
                "region": {"startLine": max(1, f.line)}}}],
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": [{"tool": {"driver": {
            "name": "agentward", "version": __version__,
            "informationUri": "https://github.com/Rohit16204/agentward",
            "rules": rules}}, "results": results}],
    }


def to_html(findings: list[Finding], root: str) -> str:
    s = score(findings)
    g = grade(s)
    gc = "#16a34a" if s >= 75 else "#d97706" if s >= 50 else "#dc2626"
    e = html.escape
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    rows = []
    for f in findings:
        c = HEX[f.severity.name]
        ev = f'<p class="ev">evidence: <code>{e(f.evidence)}</code></p>' if f.evidence else ""
        loc = f'{e(f.file)}{":" + str(f.line) if f.line else ""}'
        rows.append(f"""<div class="f" style="border-left-color:{c}">
      <div class="h"><span class="sev" style="background:{c}">{f.severity.name}</span>
      <span class="t">{e(f.title)}</span><span class="id">{e(f.id)}</span></div>
      <p class="loc">{loc}</p><p class="d">{e(f.detail)}</p>{ev}
      <p class="fx"><strong>Fix:</strong> {e(f.fix)}</p></div>""")
    body = "\n".join(rows) or '<p class="ok">No issues found.</p>'
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>agentward report</title><style>
:root{{color-scheme:light dark}}
body{{font:15px/1.55 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;max-width:860px;margin:2rem auto;padding:0 1rem;background:Canvas;color:CanvasText}}
h1{{font-size:1.4rem;margin:.2rem 0}}.sub{{color:#64748b;font-size:.85rem}}
.score{{display:flex;align-items:center;gap:1rem;margin:1.2rem 0;padding:1rem 1.2rem;border:1px solid #8884;border-radius:12px}}
.grade{{font-size:2.6rem;font-weight:800;color:{gc};line-height:1}}
.bar{{flex:1;height:12px;background:#8883;border-radius:6px;overflow:hidden}}.bar>i{{display:block;height:100%;width:{s}%;background:{gc}}}
.f{{border-left:5px solid;padding:.65rem .9rem;margin:.6rem 0;background:#8881;border-radius:0 10px 10px 0}}
.h{{display:flex;align-items:center;gap:.55rem;flex-wrap:wrap}}
.sev{{color:#fff;font-size:.66rem;font-weight:700;padding:.14rem .5rem;border-radius:5px}}
.t{{font-weight:650}}.id{{color:#64748b;font-size:.7rem;margin-left:auto;font-family:monospace}}
.loc{{font-family:monospace;font-size:.78rem;color:#64748b;margin:.3rem 0}}
.d{{margin:.3rem 0}}.ev{{font-size:.82rem;color:#64748b;margin:.2rem 0}}.fx{{margin:.2rem 0 0;color:#64748b;font-size:.9rem}}
.ok{{color:#16a34a;font-weight:600}}code{{background:#8882;padding:.05rem .3rem;border-radius:4px}}
</style></head><body>
<h1>agentward report</h1>
<div class="sub">{e(root)} · {now} · v{__version__}</div>
<div class="score"><div class="grade">{g}</div><div style="flex:1">
<div>Posture score <strong>{s}/100</strong> · {len(findings)} finding(s) · {e(summary_line(findings)) or "clean"}</div>
<div class="bar"><i></i></div></div></div>
{body}
<p class="sub" style="margin-top:2rem">Static audit of agent configuration. It flags risky patterns; it does not prove a config is safe.</p>
</body></html>"""
