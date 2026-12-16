from __future__ import annotations

import csv
import io
import json
import os
import subprocess
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Dict, List, Tuple

from .audit_engine import count_by_severity, report_fingerprint
from .colour_design_system import C, color
from .config import CONFIG, _APP_DIR
from .finding_model import SEVERITIES, _SEV_SARIF
from .identity_constants import __version__, __website__
from .rule_registry import RULES, finding_key
from .ui_primitives import err, info, ok, warn

# ═══════════════════════════════════════════════════════════════
# EXPORTS
# ═══════════════════════════════════════════════════════════════

def report_to_txt(report: Dict[str, Any], findings: List[Dict[str, Any]]) -> str:
    out = io.StringIO()
    w = out.write
    w("OHttpdX " + __version__ + " — Web-Server Configuration Audit\n")
    w("=" * 70 + "\n")
    w("Generated : " + report["generated"] + "\n")
    w("Root      : " + (report["root"] or "-") + "\n")
    w("Score     : " + str(report["score"]) + "/100  (grade " + report["grade"] + ")\n\n")
    w("Configurations\n" + "-" * 70 + "\n")
    for t in report["targets"]:
        w(f"  [{t['server']}] {t['main_file']}  files={len(t['files'])}  directives={t['directives']}  "
          f"grade={t['grade']} ({t['score']})\n")
        for fpath in t["files"][1:]:
            w("      + " + fpath + "\n")
        for wn in t["warnings"]:
            w("      ! " + wn + "\n")
    for e in report.get("errors", []):
        w("  ERROR " + e + "\n")
    w("\nFindings (" + str(len(findings)) + ")\n" + "-" * 70 + "\n")
    for f in findings:
        w(f"[{f['severity'].upper()}] {f['rule']} {f['title']}\n")
        w("    where   : " + f["file"] + (":" + str(f["line"]) if f["line"] else "") + "  [" + f["server"] + "]\n")
        if f.get("context"):
            w("    scope   : " + f["context"] + "\n")
        if f.get("evidence"):
            w("    found   : " + f["evidence"] + "\n")
        w("    detail  : " + f["detail"] + "\n")
        w("    fix     : " + f["fix"] + "\n")
        w("    mapping : " + ", ".join(f["cwe"]) + " | " + f["owasp"] + "\n\n")
    c = count_by_severity(findings)
    w("Totals: " + "  ".join(s + "=" + str(c[s]) for s in SEVERITIES[:-1]) + "\n")
    return out.getvalue()

def _md_escape(s: str) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")

def report_to_md(report: Dict[str, Any], findings: List[Dict[str, Any]]) -> str:
    L: List[str] = []
    L.append("# OHttpdX Web-Server Configuration Audit")
    L.append("")
    L.append("- **Generated:** " + report["generated"])
    L.append("- **Tool:** OHttpdX " + __version__ + " (" + __website__ + ")")
    L.append("- **Root:** `" + (report["root"] or "-") + "`")
    L.append("- **Score:** " + str(report["score"]) + "/100 — grade **" + report["grade"] + "**")
    L.append("")
    L.append("## Configurations")
    L.append("")
    L.append("| Server | Main file | Files | Directives | Grade |")
    L.append("|---|---|---|---|---|")
    for t in report["targets"]:
        L.append("| " + t["server"] + " | `" + _md_escape(t["main_file"]) + "` | " + str(len(t["files"])) +
                 " | " + str(t["directives"]) + " | " + t["grade"] + " (" + str(t["score"]) + ") |")
    L.append("")
    c = count_by_severity(findings)
    L.append("## Summary")
    L.append("")
    L.append("| " + " | ".join(s.capitalize() for s in SEVERITIES[:-1]) + " |")
    L.append("|" + "---|" * (len(SEVERITIES) - 1))
    L.append("| " + " | ".join(str(c[s]) for s in SEVERITIES[:-1]) + " |")
    L.append("")
    L.append("## Findings")
    L.append("")
    if not findings:
        L.append("_No findings at the selected severity._")
    for f in findings:
        L.append("### [" + f["severity"].upper() + "] " + f["rule"] + " — " + f["title"])
        L.append("")
        L.append("- **Location:** `" + f["file"] + (":" + str(f["line"]) if f["line"] else "") + "` (" + f["server"] + ")")
        if f.get("context"):
            L.append("- **Scope:** `" + _md_escape(f["context"]) + "`")
        if f.get("evidence"):
            L.append("- **Evidence:** `" + f["evidence"].replace("`", "'") + "`")
        L.append("- **CWE:** " + ", ".join(f["cwe"]) + "  •  **OWASP:** " + f["owasp"])
        L.append("")
        L.append(f["detail"])
        L.append("")
        L.append("> **Remediation:** " + f["fix"])
        L.append("")
    if report.get("errors"):
        L.append("## Errors")
        L.append("")
        for e in report["errors"]:
            L.append("- " + e)
    return "\n".join(L) + "\n"

def report_to_json(report: Dict[str, Any], findings: List[Dict[str, Any]]) -> str:
    data = dict(report)
    data["findings"] = findings
    data["counts"] = count_by_severity(findings)
    data["fingerprint"] = report_fingerprint(report)
    return json.dumps(data, indent=2, ensure_ascii=False)

_CSV_FIELDS = ["id", "rule", "severity", "server", "title", "file", "line", "context",
               "evidence", "cwe", "owasp", "detail", "fix"]

def report_to_csv(report: Dict[str, Any], findings: List[Dict[str, Any]]) -> str:
    buf = io.StringIO()
    wr = csv.writer(buf)
    wr.writerow(_CSV_FIELDS)
    for f in findings:
        row = []
        for k in _CSV_FIELDS:
            v = f.get(k, "")
            if isinstance(v, list):
                v = ";".join(v)
            row.append(v)
        wr.writerow(row)
    return buf.getvalue()

def _sarif_uri(path: str) -> str:
    p = path.replace(os.sep, "/")
    return "file://" + p if p.startswith("/") else p

def report_to_sarif(report: Dict[str, Any], findings: List[Dict[str, Any]]) -> str:
    used = sorted({f["rule"] for f in findings})
    rule_index = {rid: i for i, rid in enumerate(used)}
    rules = []
    for rid in used:
        r = RULES[rid]
        level, secsev = _SEV_SARIF.get(r.severity, ("warning", "5.0"))
        rules.append({
            "id": r.rid,
            "name": r.name,
            "shortDescription": {"text": r.title},
            "fullDescription": {"text": r.description},
            "help": {"text": r.fix, "markdown": "**Remediation:** " + r.fix},
            "defaultConfiguration": {"level": level},
            "properties": {
                "tags": ["security"] + r.cwe_list() + [r.owasp_full()],
                "security-severity": secsev,
                "precision": "high",
            },
        })
    results = []
    for f in findings:
        level, secsev = _SEV_SARIF.get(f["severity"], ("warning", "5.0"))
        region: Dict[str, Any] = {"startLine": max(1, int(f["line"] or 1))}
        if f.get("evidence"):
            region["snippet"] = {"text": f["evidence"]}
        results.append({
            "ruleId": f["rule"],
            "ruleIndex": rule_index[f["rule"]],
            "level": level,
            "message": {"text": f["title"] + ": " + f["detail"]},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": _sarif_uri(f["file"])},
                "region": region,
            }}],
            "partialFingerprints": {"ohttpdx/v1": f.get("id", finding_key(f))},
            "properties": {"severity": f["severity"], "server": f["server"],
                           "context": f.get("context", ""), "security-severity": secsev},
        })
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "OHttpdX", "version": __version__,
                "semanticVersion": __version__,
                "informationUri": "https://" + __website__,
                "rules": rules,
            }},
            "invocations": [{"executionSuccessful": not report.get("errors"),
                             "toolExecutionNotifications": [
                                 {"level": "warning", "message": {"text": e}} for e in report.get("errors", [])]}],
            "results": results,
        }],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False)

_EXPORTERS: Dict[str, Tuple[Callable[[Dict[str, Any], List[Dict[str, Any]]], str], str]] = {
    "txt": (report_to_txt, ".txt"),
    "md": (report_to_md, ".md"),
    "json": (report_to_json, ".json"),
    "csv": (report_to_csv, ".csv"),
    "sarif": (report_to_sarif, ".sarif"),
}

def export_report(report: Dict[str, Any], findings: List[Dict[str, Any]], fmt: str) -> str:
    fn, _ext = _EXPORTERS[fmt]
    return fn(report, findings)
def offer_save(result: str, default_name: str, ask_first: bool = True) -> None:
    """Ask user where to save the result with full path control."""
    print()
    if ask_first:
        save_r = input(color("  [»] Save to file? [y/N]: ", C.YELLOW)).strip().lower()
        if save_r != "y":
            return
    print()
    print(color("  ┌─ Save Location", C.YELLOW + C.BOLD))
    _sd   = CONFIG.get("save_dir", str(_APP_DIR))
    _cwd  = str(Path.cwd())
    _home = str(Path.home())
    print(f"  {color('[1]', C.GREEN)} {color('Default directory', C.WHITE)}  "
          + color(f"({_sd})", C.DIM))
    print(f"  {color('[2]', C.GREEN)} {color('Current directory', C.WHITE)}  "
          + color(f"({_cwd})", C.DIM))
    print(f"  {color('[3]', C.GREEN)} {color('Home directory', C.WHITE)}     "
          + color(f"({_home})", C.DIM))
    print(f"  {color('[4]', C.GREEN)} {color('Custom path', C.WHITE)}        "
          + color("(enter full path)", C.DIM))
    print()
    loc_ch = input(color("  [»] Choose location [1]: ", C.CYAN)).strip() or "1"
    if loc_ch == "1":
        base_dir = Path(_sd).expanduser()
    elif loc_ch == "2":
        base_dir = Path.cwd()
    elif loc_ch == "3":
        base_dir = Path.home()
    elif loc_ch == "4":
        custom = input(color("  [»] Full save path (file or directory): ", C.CYAN)).strip().strip("'\"")
        if not custom:
            err("No path entered."); return
        custom_p = Path(custom).expanduser()
        if custom_p.suffix and not custom_p.is_dir():
            _write_file(custom_p, result)
            return
        base_dir = custom_p
    else:
        warn("Invalid choice — using default directory.")
        base_dir = Path(_sd).expanduser()
    fname_r = input(color(f"  [»] Filename [{default_name}]: ", C.CYAN)).strip()
    fname   = fname_r if fname_r else default_name
    target  = base_dir / fname
    if target.exists():
        ow = input(color(f"  [!] File exists: {target}. Overwrite? [y/N]: ", C.ORANGE)).strip().lower()
        if ow != "y":
            info("Save cancelled.")
            return
    _write_file(target, result)

def _write_file(target: Path, result: str) -> bool:
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(str(result), encoding="utf-8")
        ok(f"Saved → {color(str(target.resolve()), C.CYAN)}")
        info(f"Size: {target.stat().st_size:,} bytes")
        return True
    except PermissionError:
        err(f"Permission denied: {target}")
    except OSError as e:
        err(f"OS error saving file: {e}")
    return False


def offer_clipboard(result: str) -> None:
    if not CONFIG.get("clipboard", True):
        return
    cp = input(color("  [»] Copy to clipboard? [y/N]: ", C.YELLOW)).strip().lower()
    if cp != "y":
        return
    text = result
    try:
        if sys.platform == "darwin":
            subprocess.run("pbcopy", input=text.encode(), check=True,
                           capture_output=True, timeout=5)
        elif sys.platform.startswith("linux"):
            try:
                subprocess.run(
                    ["xclip", "-selection", "clipboard"],
                    input=text.encode(), check=True, capture_output=True, timeout=5
                )
            except (FileNotFoundError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
                try:
                    subprocess.run(
                        ["xsel", "--clipboard", "--input"],
                        input=text.encode(), check=True, capture_output=True, timeout=5
                    )
                except (FileNotFoundError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
                    subprocess.run(
                        ["wl-copy"],
                        input=text.encode(), check=True, capture_output=True, timeout=5
                    )
        elif sys.platform == "win32":
            subprocess.run("clip", input=text.encode("utf-16-le"),
                           check=True, shell=True, capture_output=True, timeout=5)
        ok("Copied to clipboard.")
    except subprocess.TimeoutExpired:
        err("Clipboard timed out.")
    except Exception as e:
        err(f"Clipboard unavailable: {e}")

def offer_export(report: Dict[str, Any], findings: List[Dict[str, Any]], label: str = "") -> None:
    """Format picker → save chooser."""
    if not report.get("targets"):
        return
    print()
    if input(color("  [»] Export report? [y/N]: ", C.YELLOW)).strip().lower() != "y":
        return
    print()
    print(f"  {color('[1]', C.GREEN)}  TXT")
    print(f"  {color('[2]', C.GREEN)}  Markdown")
    print(f"  {color('[3]', C.GREEN)}  JSON")
    print(f"  {color('[4]', C.GREEN)}  CSV")
    print(f"  {color('[5]', C.GREEN)}  SARIF 2.1.0")
    fmt = {"1": "txt", "2": "md", "3": "json", "4": "csv", "5": "sarif"}.get(
        input(color("  [»] Format [1]: ", C.CYAN)).strip() or "1", "txt")
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    base = "ohttpdx-" + (label or "audit") + "-" + ts
    data = export_report(report, findings, fmt)
    offer_save(data, base + _EXPORTERS[fmt][1], ask_first=False)
    if fmt in ("txt", "md"):
        offer_clipboard(data)
