from __future__ import annotations

import sys
import time

from .colour_design_system import C, clear, color, no_color, pause, terminal_width
from .identity_constants import __website__
from .interactive_modules import module_about, module_demo, module_file, module_rules, module_scan, module_server, module_settings
from .ui_primitives import banner, err, warn

# ═══════════════════════════════════════════════════════════════
# MENU
# ═══════════════════════════════════════════════════════════════

_MENU_ITEMS = [
    ("1",  C.GREEN,   "Auto-Discover Audit", "find & audit Apache/Nginx/Caddy under a root"),
    ("2",  C.GREEN,   "Audit Specific File", "point at one config file"),
    ("3",  C.CYAN,    "Apache Audit",        "httpd.conf / apache2.conf + includes"),
    ("4",  C.CYAN,    "Nginx Audit",         "nginx.conf + conf.d / sites-enabled"),
    ("5",  C.CYAN,    "Caddy Audit",         "Caddyfile + snippets / imports"),
    ("6",  C.MAGENTA, "Rule Catalogue",      "all rules with CWE / OWASP mapping"),
    ("7",  C.BLUE,    "Self-Test Demo",      "weak vs hardened sample configs"),
    ("S",  C.YELLOW,  "Settings",            "severity, limits, include depth ..."),
    ("A",  C.YELLOW,  "About",               "version & scoring model"),
    ("X",  C.RED,     "Exit",                ""),
]

_DISPATCH = {
    "1":  module_scan,
    "2":  module_file,
    "3":  lambda: module_server("apache"),
    "4":  lambda: module_server("nginx"),
    "5":  lambda: module_server("caddy"),
    "6":  module_rules,
    "7":  module_demo,
    "S":  module_settings,
    "A":  module_about,
}

def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if no_color() else 23}}{color(f'{label:<20}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            pause()
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)
