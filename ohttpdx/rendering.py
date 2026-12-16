from __future__ import annotations

import textwrap
from typing import Any, Dict, List

from .audit_engine import count_by_severity, filter_findings, grade_color, report_fingerprint
from .colour_design_system import C, color, terminal_width
from .finding_model import SEVERITIES, _SEV_COLOR, sev_label
from .rule_registry import RULES
from .ui_primitives import err, hint, section, table, warn

# ═══════════════════════════════════════════════════════════════
# RENDERING
# ═══════════════════════════════════════════════════════════════

def score_bar(score: float, width: int = 20) -> str:
    filled = int(round(width * max(0, min(100, score)) / 100))
    clr = C.GREEN if score >= 85 else C.YELLOW if score >= 58 else C.RED
    return color("█" * filled, clr) + color("░" * (width - filled), C.DIM)

def render_targets(report: Dict[str, Any]) -> None:
    section("Parsed configurations")
    if not report["targets"]:
        print("  │ " + color("(none)", C.DIM))
    rows = []
    for t in report["targets"]:
        c = t["counts"]
        rows.append([
            color(t["server"], C.CYAN), _short_path(t["main_file"], 40),
            str(len(t["files"])), str(t["directives"]),
            color(t["grade"], grade_color(t["grade"])) + " " + str(t["score"]),
            color(str(c.get("critical", 0)), C.RED + C.BOLD) + "/" + color(str(c.get("high", 0)), C.RED) +
            "/" + color(str(c.get("medium", 0)), C.ORANGE) + "/" + color(str(c.get("low", 0)), C.YELLOW),
        ])
    if rows:
        table(["Server", "Main file", "Files", "Dirs", "Grade", "C/H/M/L"], rows)
    for t in report["targets"]:
        for w in t["warnings"]:
            warn(t["server"] + ": " + w)
    for e in report.get("errors", []):
        err(e)

def _short_path(p: str, n: int = 48) -> str:
    if len(p) <= n:
        return p
    return "…" + p[-(n - 1):]

def render_finding(f: Dict[str, Any], verbose: bool = True) -> None:
    head = sev_label(f["severity"]) + " " + color(f["rule"], C.MAGENTA) + "  " + color(f["title"], C.WHITE + C.BOLD)
    print("  │ " + head)
    loc = _short_path(f["file"], 60) + (":" + str(f["line"]) if f["line"] else "")
    print("  │     " + color("where : ", C.DIM) + color(loc, C.CYAN) + color("  [" + f["server"] + "]", C.DIM))
    if f.get("context"):
        print("  │     " + color("scope : ", C.DIM) + color(f["context"][:90], C.DIM))
    if f.get("evidence"):
        print("  │     " + color("found : ", C.DIM) + color(f["evidence"][:110], C.ORANGE))
    if verbose:
        if f.get("detail"):
            for ln in textwrap.wrap(f["detail"], width=max(40, min(terminal_width(), 110) - 16)):
                print("  │     " + color("        " + ln, C.WHITE))
        if f.get("fix"):
            first = True
            for ln in textwrap.wrap(f["fix"], width=max(40, min(terminal_width(), 110) - 16)):
                print("  │     " + color(("fix   : " if first else "        ") + ln, C.GREEN))
                first = False
        tags = ", ".join(f.get("cwe", [])) + ("  │  " + f["owasp"] if f.get("owasp") else "")
        print("  │     " + color("map   : " + tags, C.BLUE))
    print("  │")

def render_findings(findings: List[Dict[str, Any]], verbose: bool = True) -> None:
    section(f"Findings ({len(findings)})")
    if not findings:
        print("  │ " + color("[✔] No findings at the selected severity.", C.GREEN))
        return
    for f in findings:
        render_finding(f, verbose)

def render_summary(report: Dict[str, Any], shown: List[Dict[str, Any]]) -> None:
    section("Summary")
    c = count_by_severity(shown)
    parts = []
    for s in SEVERITIES[:-1]:
        parts.append(color(s.upper() + " " + str(c.get(s, 0)), _SEV_COLOR[s]))
    print("  │ " + "   ".join(parts))
    g = report["grade"]
    print("  │ Overall  " + score_bar(report["score"]) + "  " + color(f"{report['score']:>3}/100", C.WHITE) +
          "  grade " + color(g, grade_color(g)))
    rules_hit = sorted({f["rule"] for f in shown})
    if rules_hit:
        print("  │ Rules    " + color(", ".join(rules_hit), C.MAGENTA))
    print("  │ " + color(f"elapsed {report['elapsed']}s  •  fingerprint {report_fingerprint(report)}", C.DIM))

def render_report(report: Dict[str, Any], min_sev: str = "low", verbose: bool = True) -> List[Dict[str, Any]]:
    shown = filter_findings(report["findings"], min_sev)
    render_targets(report)
    render_findings(shown, verbose)
    render_summary(report, shown)
    return shown

def render_rule_table(server: str = "") -> None:
    rows = []
    for r in RULES.values():
        if server and server not in r.servers:
            continue
        rows.append([color(r.rid, C.MAGENTA), sev_label(r.severity), r.title,
                     ",".join(s[0].upper() for s in r.servers), r.cwe.split(",")[0], r.owasp])
    table(["ID", "Severity", "Title", "Srv", "CWE", "OWASP"], rows, max_col=52)
    print()
    hint("Srv: A = Apache, N = Nginx, C = Caddy. Severity shown is the default; context may raise/lower it.")
