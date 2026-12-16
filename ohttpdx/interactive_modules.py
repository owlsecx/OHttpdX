from __future__ import annotations

import os
from pathlib import Path
from typing import Any, List, Tuple

from .audit_engine import audit
from .colour_design_system import C, color
from .config import CONFIG, _CONFIG_FILE, _DEFAULT_CONFIG, save_config
from .demo_selftest import run_demo
from .discovery import discover, guess_server
from .exports import offer_export
from .finding_model import SERVERS, SEVERITIES, sev_label
from .identity_constants import __author__, __version__, __website__
from .rendering import render_report, render_rule_table
from .rule_registry import RULES, Rule
from .ui_primitives import ask, err, hint, info, ok, print_header, section, warn, wrap_print

# ═══════════════════════════════════════════════════════════════
# INTERACTIVE MODULES
# ═══════════════════════════════════════════════════════════════

def _ask_root() -> str:
    default = CONFIG.get("last_root") or "/"
    r = ask("Root to scan (/, mounted image, container rootfs)", default).strip("'\"")
    r = os.path.abspath(os.path.expanduser(r))
    if not os.path.isdir(r):
        err("Not a directory: " + r)
        return ""
    if CONFIG.get("last_root") != r:
        CONFIG["last_root"] = r
        save_config(CONFIG)
    return r

def _run_and_show(targets: List[Tuple[str, str]], root: str, label: str) -> None:
    if not targets:
        warn("No web-server configuration files found.")
        hint("Use 'Audit specific file' or CLI --apache/--nginx/--caddy FILE.")
        return
    info(f"Auditing {len(targets)} configuration(s)…")
    rep = audit(targets, root)
    min_sev = CONFIG.get("min_severity", "low")
    shown = render_report(rep, min_sev, verbose=True)
    offer_export(rep, shown, label)

def module_scan() -> None:
    print_header("Auto-Discover & Audit")
    root = _ask_root()
    if not root:
        return
    found = discover(root)
    section("Discovered")
    for srv in SERVERS:
        for p in found.get(srv, []):
            print("  │ " + color(srv.ljust(7), C.CYAN) + " " + p)
    targets = [(s, p) for s in SERVERS for p in found.get(s, [])]
    _run_and_show(targets, "" if root == "/" else root, "scan")

def module_server(server: str) -> None:
    print_header(server.capitalize() + " Audit")
    root = _ask_root()
    if not root:
        return
    found = discover(root).get(server, [])
    if not found:
        warn("No " + server + " main configuration found under " + root)
        p = ask("Path to " + server + " config file (blank = cancel)")
        if not p:
            return
        found = [os.path.abspath(os.path.expanduser(p))]
    _run_and_show([(server, p) for p in found], "" if root == "/" else root, server)

def module_file() -> None:
    print_header("Audit Specific File")
    p = ask("Config file path").strip("'\"")
    if not p:
        return
    p = os.path.abspath(os.path.expanduser(p))
    if not os.path.isfile(p):
        err("File not found: " + p)
        return
    guess = guess_server(p) or "apache"
    srv = ask("Server type (apache/nginx/caddy)", guess).lower()
    if srv not in SERVERS:
        err("Unknown server type.")
        return
    root = ask("Rebase absolute include paths under (blank = none)", "").strip("'\"")
    _run_and_show([(srv, p)], root, srv)

def module_rules() -> None:
    print_header("Rule Catalogue")
    render_rule_table()

def print_rule(r: Rule) -> None:
    section(r.rid + " — " + r.title)
    print("  │ " + color("name     : ", C.DIM) + r.name)
    print("  │ " + color("severity : ", C.DIM) + sev_label(r.severity))
    print("  │ " + color("servers  : ", C.DIM) + ", ".join(r.servers))
    print("  │ " + color("CWE      : ", C.DIM) + ", ".join(r.cwe_list()))
    print("  │ " + color("OWASP    : ", C.DIM) + r.owasp_full())
    print("  │")
    print("  │ " + color("Why it matters", C.BOLD))
    wrap_print(r.description)
    print("  │")
    print("  │ " + color("Remediation", C.BOLD))
    wrap_print(r.fix, clr=C.GREEN)

def module_demo() -> None:
    run_demo(verbose=True)

def module_settings() -> None:
    while True:
        print_header("Settings")
        keys = list(_DEFAULT_CONFIG)
        for i, k in enumerate(keys, 1):
            print(f"  {color(f'[{i}]', C.GREEN)}  {k:<18} {color(str(CONFIG[k])[:60], C.CYAN)}")
        print(f"  {color('[R]', C.YELLOW)}  Reset defaults")
        print(f"  {color('[B]', C.RED)}  Back")
        ch = ask("Choose").upper()
        if ch in ("B", ""):
            return
        if ch == "R":
            CONFIG.clear(); CONFIG.update(_DEFAULT_CONFIG)
            save_config(CONFIG); ok("Defaults restored."); continue
        if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
            err("Invalid choice."); continue
        k = keys[int(ch) - 1]
        cur = CONFIG[k]
        if isinstance(cur, bool):
            CONFIG[k] = not cur
            if k == "check_file_perms" and not CONFIG[k]:
                warn("Password-file permission checks disabled.")
        else:
            v = ask(f"New value for {k}", str(cur))
            try:
                if k in ("min_severity", "fail_on"):
                    if v.lower() not in SEVERITIES:
                        raise ValueError("one of " + ", ".join(SEVERITIES))
                    nv: Any = v.lower()
                elif isinstance(cur, int):
                    nv = int(v)
                    if nv < 0 or nv > 10 ** 10:
                        raise ValueError("out of range")
                    if k == "max_include_depth" and not 1 <= nv <= 64:
                        raise ValueError("depth must be 1–64")
                else:
                    nv = v
                CONFIG[k] = nv
            except ValueError as e:
                err(f"Invalid value: {e}"); continue
            if k == "save_dir":
                try:
                    Path(CONFIG[k]).expanduser().mkdir(parents=True, exist_ok=True)
                    ok(f"Save dir → {Path(CONFIG[k]).expanduser().resolve()}")
                except OSError as e:
                    err(f"Cannot create directory: {e}")
        if save_config(CONFIG):
            ok(f"{k} = {CONFIG[k]}")

def module_about() -> None:
    print_header("About OHttpdX")
    print()
    info(f"Version : {__version__} — Professional Edition")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"Config  : {_CONFIG_FILE}")
    print()
    section("Coverage")
    for srv in SERVERS:
        n = sum(1 for r in RULES.values() if srv in r.servers)
        print(f"  │ {srv:<8} {color('■' * (n // 2), C.CYAN)} {n} rules")
    print()
    hint("OHttpdX is strictly read-only: it parses files, never executes or contacts servers.")
    hint("Any critical finding caps the grade at E; ≥3 high findings cap it at C.")
    hint("Audit only systems you own or are authorized to assess.")
