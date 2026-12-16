from __future__ import annotations

import hashlib
import os
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from .apache_analyzer import ApacheAnalyzer
from .caddy_analyzer import CaddyAnalyzer
from .colour_design_system import C
from .config_tree_model import ConfigModel, ParseError
from .discovery import discover, guess_server, parse_config
from .finding_model import SERVERS, SEVERITIES, _SEV_PENALTY, sev_at_least, sev_rank
from .identity_constants import __author__, __version__, __website__
from .nginx_analyzer import NginxAnalyzer
from .rule_registry import finding_key
from .ui_primitives import stamp, warn

# ═══════════════════════════════════════════════════════════════
# AUDIT ENGINE
# ═══════════════════════════════════════════════════════════════

_ANALYZERS: Dict[str, Callable[[ConfigModel], Any]] = {
    "apache": ApacheAnalyzer,
    "nginx": NginxAnalyzer,
    "caddy": CaddyAnalyzer,
}

def analyze_model(model: ConfigModel) -> List[Dict[str, Any]]:
    analyzer = _ANALYZERS[model.server](model)
    items = analyzer.run()
    items.sort(key=lambda f: (sev_rank(f["severity"]), f["rule"], f["file"], f["line"]))
    return items

def compute_score(findings: List[Dict[str, Any]]) -> Tuple[int, str]:
    """
    0–100 score.  Each rule is penalised once at its worst severity
    plus a small diminishing amount for repeats, so a single noisy
    rule cannot dominate the grade.
    """
    per_rule: Dict[str, List[str]] = {}
    for f in findings:
        per_rule.setdefault(f["rule"], []).append(f["severity"])
    penalty = 0.0
    for sevs in per_rule.values():
        sevs.sort(key=sev_rank)
        penalty += _SEV_PENALTY.get(sevs[0], 0)
        for extra in sevs[1:]:
            penalty += _SEV_PENALTY.get(extra, 0) * 0.25
    score = max(0, int(round(100 - penalty)))
    crit = any(f["severity"] == "critical" for f in findings)
    highs = sum(1 for f in findings if f["severity"] == "high")
    grade = "F"
    for g, floor in (("A+", 95), ("A", 85), ("B", 72), ("C", 58), ("D", 42), ("E", 25)):
        if score >= floor:
            grade = g
            break
    if grade == "A+" and (highs or crit):
        grade = "A"
    if crit and grade in ("A+", "A", "B", "C", "D"):
        grade = "E"
    elif highs >= 3 and grade in ("A+", "A", "B"):
        grade = "C"
    return score, grade

def grade_color(g: str) -> str:
    return {"A+": C.GREEN + C.BOLD, "A": C.GREEN, "B": C.CYAN, "C": C.YELLOW,
            "D": C.ORANGE, "E": C.RED, "F": C.RED + C.BOLD}.get(g, C.WHITE)

def count_by_severity(findings: List[Dict[str, Any]]) -> Dict[str, int]:
    out = {s: 0 for s in SEVERITIES}
    for f in findings:
        out[f["severity"]] = out.get(f["severity"], 0) + 1
    return out

def filter_findings(findings: List[Dict[str, Any]], min_sev: str = "info",
                    rules: Optional[List[str]] = None,
                    servers: Optional[List[str]] = None) -> List[Dict[str, Any]]:
    out = []
    for f in findings:
        if not sev_at_least(f["severity"], min_sev):
            continue
        if rules and f["rule"] not in rules:
            continue
        if servers and f["server"] not in servers:
            continue
        out.append(f)
    return out

def build_targets(root: str = "", apache: Optional[List[str]] = None,
                  nginx: Optional[List[str]] = None,
                  caddy: Optional[List[str]] = None,
                  files: Optional[List[str]] = None) -> List[Tuple[str, str]]:
    """Resolve CLI/menu inputs into (server, path) pairs."""
    targets: List[Tuple[str, str]] = []
    for srv, paths in (("apache", apache), ("nginx", nginx), ("caddy", caddy)):
        for p in paths or []:
            targets.append((srv, os.path.abspath(os.path.expanduser(p))))
    for p in files or []:
        p = os.path.abspath(os.path.expanduser(p))
        srv = guess_server(p)
        if srv:
            targets.append((srv, p))
        else:
            warn("Could not determine server type for " + p + " (use --apache/--nginx/--caddy)")
    if root and not targets:
        found = discover(root)
        for srv in SERVERS:
            for p in found.get(srv, []):
                targets.append((srv, p))
    seen = set()
    uniq: List[Tuple[str, str]] = []
    for t in targets:
        if t not in seen:
            seen.add(t)
            uniq.append(t)
    return uniq

def audit(targets: List[Tuple[str, str]], root: str = "") -> Dict[str, Any]:
    """Parse and analyze every target; never raises for a single bad file."""
    t0 = time.time()
    models: List[Dict[str, Any]] = []
    findings: List[Dict[str, Any]] = []
    errors: List[str] = []
    for srv, path in targets:
        if not os.path.isfile(path):
            errors.append(f"{srv}: file not found: {path}")
            continue
        try:
            model = parse_config(srv, path, root)
        except (ParseError, OSError, UnicodeError, RecursionError) as e:
            errors.append(f"{srv}: {path}: {e}")
            continue
        try:
            items = analyze_model(model)
        except Exception as e:  # analyzer bug must not kill a CI run
            errors.append(f"{srv}: analyzer error on {path}: {e.__class__.__name__}: {e}")
            items = []
        score, grade = compute_score(items)
        summ = model.summary()
        summ.update({"score": score, "grade": grade, "counts": count_by_severity(items),
                     "findings": len(items)})
        models.append(summ)
        findings.extend(items)
    score, grade = compute_score(findings)
    return {
        "tool": "OHttpdX", "version": __version__, "author": __author__,
        "website": __website__, "generated": stamp(utc=True) + " UTC",
        "root": root or "", "targets": models, "findings": findings,
        "errors": errors, "score": score, "grade": grade,
        "counts": count_by_severity(findings),
        "elapsed": round(time.time() - t0, 3),
    }

def report_fingerprint(report: Dict[str, Any]) -> str:
    ids = sorted(f.get("id", finding_key(f)) for f in report.get("findings", []))
    return hashlib.sha256("\n".join(ids).encode()).hexdigest()[:16]
