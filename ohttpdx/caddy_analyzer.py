from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

from .config import CONFIG
from .config_tree_model import ConfigModel, Node
from .shared_analysis import Collector, hsts_max_age, sensitive_alias, sensitive_root, weak_protocols

# ═══════════════════════════════════════════════════════════════
# CADDY ANALYZER
# ═══════════════════════════════════════════════════════════════

_CADDY_WEAK_CIPHERS = re.compile(r"(RC4|3DES|_DES_|CBC_SHA$|_NULL_|EXPORT|anon)", re.I)

class CaddyAnalyzer:
    def __init__(self, model: ConfigModel) -> None:
        self.m = model
        self.c = Collector(model)
        self.sites = [n for n in model.root.children if n.name == "#site"]
        self.glob = next((n for n in model.root.children if n.name == "#global"), None)

    def global_opt(self, key: str) -> Optional[Node]:
        if self.glob is None:
            return None
        return self.glob.last(key)

    def auto_https_off(self) -> str:
        n = self.global_opt("auto_https")
        return n.arg() if n is not None else ""

    @staticmethod
    def addr_is_tls(addr: str, auto_off: bool) -> bool:
        a = addr.lower().strip()
        if a.startswith("https://"):
            return True
        if a.startswith("http://"):
            return False
        hostport = a.split("/")[0]
        if hostport.startswith(":"):
            return hostport == ":443"
        if auto_off:
            return hostport.endswith(":443")
        m = re.search(r":(\d+)$", hostport)
        if m and m.group(1) == "80":
            return False
        return True

    def site_tls(self, site: Node) -> bool:
        off = self.auto_https_off() == "off"
        return any(self.addr_is_tls(a, off) for a in site.args)

    def site_http_only(self, site: Node) -> bool:
        off = self.auto_https_off() == "off"
        return all(not self.addr_is_tls(a, off) for a in site.args)

    @staticmethod
    def header_names(site: Node) -> Dict[str, Tuple[str, Node]]:
        out: Dict[str, Tuple[str, Node]] = {}
        for n in site.walk():
            if n.key != "header":
                continue
            if n.block:
                for ch in n.children:
                    nm = ch.name.lstrip("+?>")
                    if ch.name.startswith("-"):
                        out["-" + nm.lstrip("-").lower()] = ("", ch)
                    else:
                        out[nm.lower()] = (" ".join(ch.args), ch)
                continue
            args = list(n.args)
            if args and (args[0].startswith("@") or args[0].startswith("/") or args[0] == "*"):
                args = args[1:]
            if not args:
                continue
            nm = args[0]
            if nm.startswith("-"):
                out["-" + nm[1:].lower()] = ("", n)
            else:
                out[nm.lstrip("+?>").lower()] = (" ".join(args[1:]), n)
        return out

    def run(self) -> List[Dict[str, Any]]:
        self.r_global()
        min_age = int(CONFIG.get("hsts_min_age", 15552000))
        all_headers: Dict[str, Tuple[str, Node]] = {}
        dot_ok = False
        for site in self.sites:
            label = ", ".join(site.args)
            hdrs = self.header_names(site)
            all_headers.update(hdrs)
            tls = self.site_tls(site)
            for n in site.walk():
                if n.key == "file_server" and ("browse" in n.args or n.first("browse") is not None):
                    self.c.add("HTX-001", n, detail="file_server browse in site " + label + ".")
                if n.key == "root":
                    path = n.args[-1] if n.args else ""
                    nested = n.parent is not None and n.parent is not site
                    why = sensitive_root(path)
                    if why and not nested:
                        self.c.add("HTX-019", n, detail="Site root " + path + " exposes " + why + ".")
                    elif nested and sensitive_alias(path):
                        self.c.add("HTX-010", n, detail="Nested root under " + (n.parent.name + " " + n.parent.argline()) +
                                   " maps onto " + path + ".")
                if n.key == "protocols" and n.parent is not None and n.parent.key == "tls":
                    weak = weak_protocols(n.args[:1])
                    if weak:
                        self.c.add("HTX-003", n, detail="Minimum TLS protocol " + n.arg() + ".")
                if n.key == "ciphers" and n.parent is not None and n.parent.key == "tls":
                    bad = [c for c in n.args if _CADDY_WEAK_CIPHERS.search(c)]
                    if bad:
                        self.c.add("HTX-004", n, detail="Weak suites: " + ", ".join(bad[:6]) + ".")
                if n.key in ("basicauth", "basic_auth") and not tls:
                    self.c.add("HTX-014", n, detail="Basic auth in plain-HTTP site " + label + ".")
                if n.key == "webdav":
                    protected = any(x.key in ("basicauth", "basic_auth", "forward_auth") for x in site.walk())
                    self.c.add("HTX-017", n, severity="medium" if protected else "high",
                               detail="webdav handler in " + label + ("" if protected else " without authentication") + ".")
                if n.key in ("path", "path_regexp") or n.name.startswith("@"):
                    if re.search(r"(/\.\*|/\.git|/\\\.|\.env)", n.argline()):
                        dot_ok = True
            if self.site_http_only(site):
                redir = any(n.key == "redir" and "https://" in n.argline() for n in site.walk())
                if not redir:
                    self.c.add("HTX-005", site, evidence="site " + label,
                               detail="Site " + label + " is served over plain HTTP without 'redir https://...'.")
            if tls:
                h = hdrs.get("strict-transport-security")
                if h is None:
                    self.c.add("HTX-006", site, evidence="site " + label + " (no Strict-Transport-Security)",
                               detail="Caddy does not add HSTS automatically; site " + label + " has none.")
                else:
                    age = hsts_max_age(h[0])
                    if age is None or age < min_age:
                        self.c.add("HTX-007", h[1], detail="HSTS max-age=" + str(age) + " below " + str(min_age) + "s.")
            if "-server" not in hdrs:
                self.c.add("HTX-002", site, severity="info", evidence="site " + label + " (Server header kept)",
                           detail="Caddy sends 'Server: Caddy'; add 'header -Server' to remove product disclosure.")
            proxies = [n for n in site.walk() if n.key in ("reverse_proxy", "php_fastcgi")]
            if proxies and not any(n.key == "request_body" for n in site.walk()):
                self.c.add("HTX-011", site, severity="info", evidence="site " + label + " (no request_body max_size)",
                           detail="No request_body max_size before proxying.")
            acao = hdrs.get("access-control-allow-origin")
            if acao is not None:
                v = acao[0].strip("\"' ")
                cred = hdrs.get("access-control-allow-credentials")
                if "{http.request.header.origin}" in v.lower() or "{header.origin}" in v.lower():
                    self.c.add("HTX-027", acao[1], detail="ACAO reflects the request Origin.")
                elif v == "*" and cred is not None and "true" in cred[0].lower():
                    self.c.add("HTX-027", acao[1], detail="'*' origin combined with credentials.")
        if self.sites:
            missing = []
            if "x-content-type-options" not in all_headers:
                missing.append("X-Content-Type-Options")
            csp = all_headers.get("content-security-policy")
            if "x-frame-options" not in all_headers and not (csp and "frame-ancestors" in csp[0].lower()):
                missing.append("X-Frame-Options / CSP frame-ancestors")
            if missing:
                self.c.add("HTX-023", self.sites[0], evidence="missing: " + ", ".join(missing),
                           detail="No header directive for " + ", ".join(missing) + ".")
            if not dot_ok and any(n.key == "file_server" for s in self.sites for n in s.walk()):
                self.c.add("HTX-024", self.sites[0], evidence="no '@hidden path /.*' block",
                           detail="Dotfiles (/.git, /.env) are served by file_server.")
        return self.c.items

    def r_global(self) -> None:
        mode = self.auto_https_off()
        if mode in ("off", "disable_redirects"):
            self.c.add("HTX-005", self.global_opt("auto_https"),
                       detail="auto_https " + mode + " disables Caddy's automatic HTTP→HTTPS redirects.")
        adm = self.global_opt("admin")
        if adm is not None and adm.args:
            a = adm.arg().lower()
            if a != "off" and not a.startswith(("localhost", "127.", "[::1]", "unix/", "unix:")):
                self.c.add("HTX-030", adm, detail="Admin API listens on " + adm.arg() + " (unauthenticated).")
