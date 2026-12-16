from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import List, Optional

from .audit_engine import audit, build_targets, filter_findings
from .colour_design_system import set_no_color
from .config import CONFIG
from .demo_selftest import run_demo
from .exports import _EXPORTERS, export_report
from .finding_model import SEVERITIES
from .identity_constants import __author__, __version__, __website__
from .interactive_modules import print_rule
from .rendering import render_findings, render_rule_table, render_summary, render_targets
from .rule_registry import RULES
from .ui_primitives import print_header

# ═══════════════════════════════════════════════════════════════
# CLI MODE
# ═══════════════════════════════════════════════════════════════

_EPILOG = """examples:
  OHttpdX --scan                               discover & audit under /
  OHttpdX --scan --root /mnt/image             audit a mounted image / rootfs
  OHttpdX --apache /etc/apache2/apache2.conf   audit one Apache tree
  OHttpdX --nginx nginx.conf --min-severity medium
  OHttpdX --caddy Caddyfile --format md -o report.md
  OHttpdX --scan --sarif out.sarif --fail-on high     CI gate
  OHttpdX --list-rules | --rule HTX-029 | --demo

exit codes: 0 ok · 1 error / nothing to audit · 2 --fail-on threshold reached · 3 demo failed
"""

def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] wrote {p}", file=sys.stderr)
        except OSError as e:
            print(f"[!] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        sys.stdout.write(text if text.endswith("\n") else text + "\n")
    return 0

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="OHttpdX",
        description="OHttpdX — offline Apache / Nginx / Caddy configuration auditor (read-only).",
        epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter)
    g = p.add_argument_group("targets")
    g.add_argument("--root", metavar="DIR", default="",
                   help="filesystem root to discover under / rebase absolute include paths onto")
    g.add_argument("--apache", metavar="FILE", action="append", default=[], help="Apache main config (repeatable)")
    g.add_argument("--nginx", metavar="FILE", action="append", default=[], help="nginx main config (repeatable)")
    g.add_argument("--caddy", metavar="FILE", action="append", default=[], help="Caddyfile (repeatable)")
    g.add_argument("--file", metavar="FILE", action="append", default=[], help="config file, server type auto-detected")
    g.add_argument("--scan", action="store_true", help="auto-discover configs under --root (default /)")
    f = p.add_argument_group("filtering & gating")
    f.add_argument("--min-severity", choices=SEVERITIES[:-1], default=None,
                   help="hide findings below this severity (default from config: low)")
    f.add_argument("--fail-on", choices=SEVERITIES[:-1] + ["none"], default=None,
                   help="exit 2 if any finding at/above this severity (default from config: high)")
    f.add_argument("--only", metavar="IDS", default="", help="comma-separated rule IDs to report")
    f.add_argument("--no-includes", action="store_true", help="do not follow Include/include/import")
    f.add_argument("--no-perms", action="store_true", help="skip password-file permission checks")
    o = p.add_argument_group("output")
    o.add_argument("--format", choices=list(_EXPORTERS), default=None, help="print report in this format")
    o.add_argument("-o", "--output", metavar="FILE", help="write --format output to FILE")
    for fmt in _EXPORTERS:
        o.add_argument("--" + fmt, metavar="FILE", dest="out_" + fmt, help="also write " + fmt.upper() + " report to FILE")
    o.add_argument("-q", "--quiet", action="store_true", help="summary only on the console")
    o.add_argument("--brief", action="store_true", help="omit detail/remediation text on the console")
    o.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    m = p.add_argument_group("misc")
    m.add_argument("--list-rules", action="store_true", help="show the rule catalogue")
    m.add_argument("--rule", metavar="ID", help="explain one rule")
    m.add_argument("--demo", action="store_true", help="self-test with weak + hardened sample configs")
    m.add_argument("--version", action="store_true", help="print version and exit")
    return p

def cli_main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    if args.no_color:
        set_no_color(True)
    if args.version:
        print(f"OHttpdX {__version__} — Professional Edition  ({__author__}, {__website__})")
        return 0
    if args.no_includes:
        CONFIG["follow_includes"] = False
    if args.no_perms:
        CONFIG["check_file_perms"] = False
    if args.list_rules:
        print_header(f"OHttpdX rule catalogue ({len(RULES)} rules)")
        render_rule_table()
        return 0
    if args.rule:
        rid = args.rule.upper()
        if rid.isdigit():
            rid = "HTX-" + rid.zfill(3)
        if rid not in RULES:
            print(f"[!] unknown rule {args.rule}", file=sys.stderr)
            return 1
        print_rule(RULES[rid])
        return 0
    if args.demo:
        return run_demo(verbose=not args.quiet)

    root = args.root or ""
    if args.root and not os.path.isdir(os.path.expanduser(args.root)):
        print(f"[!] --root is not a directory: {args.root}", file=sys.stderr)
        return 1
    explicit = bool(args.apache or args.nginx or args.caddy or args.file)
    if not explicit and not args.scan and not args.root:
        print("[!] nothing to audit: give --scan, --root, --apache, --nginx, --caddy or --file", file=sys.stderr)
        build_parser().print_usage(sys.stderr)
        return 1
    scan_root = root or "/"
    targets = build_targets(scan_root if not explicit else root, args.apache, args.nginx, args.caddy, args.file)
    rebase = "" if os.path.abspath(os.path.expanduser(scan_root)) == "/" else os.path.abspath(os.path.expanduser(scan_root))
    if explicit:
        rebase = os.path.abspath(os.path.expanduser(root)) if root else ""
    if not targets:
        print(f"[!] no Apache / nginx / Caddy configuration found under {scan_root}", file=sys.stderr)
        return 1

    report = audit(targets, rebase)
    if not report["targets"]:
        for e in report["errors"]:
            print("[!] " + e, file=sys.stderr)
        return 1
    min_sev = args.min_severity or CONFIG.get("min_severity", "low")
    if min_sev not in SEVERITIES:
        min_sev = "low"
    only = [x.strip().upper() for x in args.only.split(",") if x.strip()]
    shown = filter_findings(report["findings"], min_sev, rules=only or None)

    wrote_any = False
    for fmt in _EXPORTERS:
        dest = getattr(args, "out_" + fmt)
        if dest:
            if _emit(export_report(report, shown, fmt), dest):
                return 1
            wrote_any = True
    if args.format:
        if _emit(export_report(report, shown, args.format), args.output):
            return 1
    elif args.quiet:
        render_summary(report, shown)
    else:
        if not wrote_any or sys.stdout.isatty():
            render_targets(report)
            render_findings(shown, verbose=not args.brief)
        render_summary(report, shown)

    fail_on = args.fail_on or CONFIG.get("fail_on", "high")
    if fail_on != "none" and fail_on in SEVERITIES:
        gate = [f for f in filter_findings(report["findings"], fail_on, rules=only or None)]
        if gate:
            print(f"[!] {len(gate)} finding(s) at or above '{fail_on}' — exit 2", file=sys.stderr)
            return 2
    return 0
