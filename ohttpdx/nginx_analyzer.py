from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

from .config import CONFIG
from .config_tree_model import ConfigModel, Node
from .shared_analysis import Collector, _norm_cfg_path, file_perm_issue, hsts_max_age, human_size, parse_seconds, parse_size, sensitive_alias, sensitive_root, weak_cipher_tokens, weak_protocols

# ═══════════════════════════════════════════════════════════════
# NGINX ANALYZER
# ═══════════════════════════════════════════════════════════════

_NG_SEC_HEADERS = ("strict-transport-security", "content-security-policy",
                   "x-frame-options", "x-content-type-options", "referrer-policy",
                   "permissions-policy")

_NG_TAINTED_VARS = re.compile(r"\$(host|http_[a-z0-9_]+|arg_[a-z0-9_]+|uri|document_uri|"
                              r"request_uri|args|query_string|cookie_[a-z0-9_]+|\d)\b", re.I)

class NginxAnalyzer:
    def __init__(self, model: ConfigModel) -> None:
        self.m = model
        self.c = Collector(model)
        self.servers: List[Node] = [n for n in model.root.walk()
                                    if n.key == "server" and n.block
                                    and (n.parent is None or n.parent.key != "upstream")]
        self.https_servers = [s for s in self.servers if self.is_tls(s)]
        self.roots = [_norm_cfg_path(n.arg()) for n in model.root.find_all("root") if n.args]

    # ── helpers ───────────────────────────────────────────────
    @staticmethod
    def lookup(node: Node, key: str) -> Optional[Node]:
        """Scalar directive lookup with nginx inheritance (child wins)."""
        cur: Optional[Node] = node
        while cur is not None:
            hit = cur.last(key)
            if hit is not None:
                return hit
            cur = cur.parent
        return None

    @staticmethod
    def array(node: Node, key: str) -> Tuple[List[Node], Optional[Node]]:
        """
        Array-directive lookup (add_header, proxy_set_header): the
        nearest level that defines ANY entry wins; parents are dropped.
        """
        cur: Optional[Node] = node
        while cur is not None:
            hits = cur.find(key)
            if hits:
                return hits, cur
            cur = cur.parent
        return [], None

    @staticmethod
    def listens(server: Node) -> List[Node]:
        return server.find("listen")

    def ports(self, server: Node) -> List[int]:
        out: List[int] = []
        for l in self.listens(server):
            a = l.arg()
            if a.startswith("unix:"):
                continue
            m = re.search(r"(\d+)$", a.split("]")[-1])
            out.append(int(m.group(1)) if m else 80)
        return out or [80]

    def is_tls(self, server: Node) -> bool:
        for l in self.listens(server):
            if "ssl" in l.args[1:] or "quic" in l.args[1:] or "http3" in l.args[1:]:
                return True
        s = self.lookup(server, "ssl")
        return bool(s and s.arg() == "on")

    def plain_listens(self, server: Node) -> List[Node]:
        return [l for l in self.listens(server)
                if not ({"ssl", "quic"} & set(l.args[1:])) and not l.arg().startswith("unix:")]

    @staticmethod
    def server_label(server: Node) -> str:
        sn = server.first("server_name")
        if sn is not None and sn.args:
            return " ".join(sn.args)[:60]
        return "(no server_name)"

    def loopback_only(self, server: Node) -> bool:
        ls = self.listens(server)
        return bool(ls) and all(l.arg().startswith(("127.", "[::1]", "localhost", "unix:")) for l in ls)

    def redirects_https(self, server: Node) -> bool:
        cands = [server] + [l for l in server.find("location") if l.arg() in ("/", "=", "^~") or l.arg() == "/"]
        for scope in cands:
            for n in scope.children:
                if n.key == "return" and len(n.args) >= 2 and n.args[0] in ("301", "302", "303", "307", "308") \
                        and n.args[1].lower().startswith("https://"):
                    return True
                if n.key == "return" and n.args and n.args[0].lower().startswith("https://"):
                    return True
                if n.key == "rewrite" and any(a.lower().startswith("https://") for a in n.args):
                    return True
                if n.key == "if" and n.block and "$scheme" in n.argline() or (n.key == "if" and "$https" in n.argline()):
                    if any(c.key in ("return", "rewrite") and "https://" in c.argline() for c in n.children):
                        return True
        return False

    def is_catch_all_reject(self, server: Node) -> bool:
        for n in server.children:
            if n.key == "return" and n.args and n.args[0] in ("400", "403", "404", "410", "444", "421"):
                return True
        return False

    def header_map(self, nodes: List[Node]) -> Dict[str, Node]:
        return {n.arg().lower(): n for n in nodes if n.args}

    @staticmethod
    def has_access_control(node: Node) -> bool:
        cur: Optional[Node] = node
        while cur is not None and cur.key not in ("http", "#root"):
            for c in cur.children:
                if c.key in ("auth_basic",) and c.arg() != "off":
                    return True
                if c.key in ("auth_request", "auth_jwt", "satisfy", "limit_except"):
                    return True
                if c.key == "deny":
                    return True
                if c.key == "allow" and c.arg() != "all":
                    return True
            cur = cur.parent
        return False

    # ── rules ─────────────────────────────────────────────────
    def run(self) -> List[Dict[str, Any]]:
        self.r_listing_tokens()
        self.r_tls()
        self.r_redirect_hsts()
        self.r_paths()
        self.r_limits()
        self.r_php_cgi()
        self.r_auth()
        self.r_proxy()
        self.r_dav_status()
        self.r_headers()
        self.r_dotfiles()
        self.r_misc()
        return self.c.items

    def r_listing_tokens(self) -> None:
        for key in ("autoindex", "fancyindex"):
            for n in self.m.root.find_all(key):
                if n.arg() == "on":
                    self.c.add("HTX-001", n, detail=key + " on in " + (n.context() or "main") + ".")
        http = self.m.root.first("http")
        top = http if http is not None else self.m.root
        st = self.lookup(top, "server_tokens") if http is not None else top.last("server_tokens")
        if st is None and self.m.is_main:
            self.c.add("HTX-002", http, evidence="server_tokens (not set)",
                       detail="server_tokens defaults to 'on' — 'Server: nginx/1.x.y' and version on error pages.")
        elif st is not None and st.arg() in ("on", "build"):
            self.c.add("HTX-002", st, detail="server_tokens " + st.arg() + " discloses the nginx version.")
        for s in self.servers:
            for n in s.walk():
                if n.key == "server_tokens" and n.arg() in ("on", "build"):
                    self.c.add("HTX-002", n, detail="server_tokens " + n.arg() + " in server " + self.server_label(s) + ".")

    def r_tls(self) -> None:
        for n in self.m.root.find_all("ssl_protocols"):
            weak = weak_protocols(n.args)
            if weak:
                self.c.add("HTX-003", n, detail="ssl_protocols enables " + ", ".join(weak) + ".")
        for n in self.m.root.find_all("ssl_ciphers"):
            weak = weak_cipher_tokens(n.arg())
            if weak:
                self.c.add("HTX-004", n, detail="Weak cipher tokens enabled: " + ", ".join(weak[:8]) + ".")
        for s in self.https_servers:
            if self.lookup(s, "ssl_protocols") is None:
                self.c.add("HTX-003", s, severity="info",
                           evidence="ssl_protocols (not set) in server " + self.server_label(s),
                           detail="ssl_protocols not pinned; nginx < 1.23.4 defaults to TLSv1 TLSv1.1 TLSv1.2.")
    def r_redirect_hsts(self) -> None:
        min_age = int(CONFIG.get("hsts_min_age", 15552000))
        for s in self.servers:
            label = self.server_label(s)
            plain = self.plain_listens(s) or ([] if self.listens(s) else [s])
            if plain and not self.is_catch_all_reject(s) and not self.redirects_https(s):
                sev = "info" if self.loopback_only(s) else ""
                if self.is_tls(s):
                    self.c.add("HTX-005", plain[0], severity=sev or "low",
                               detail="Server " + label + " answers on plain HTTP and TLS without forcing HTTPS.")
                else:
                    self.c.add("HTX-005", plain[0] if plain[0] is not s else s, severity=sev,
                               evidence="server " + label + " listen " + ",".join(str(p) for p in self.ports(s)),
                               detail="Plain-HTTP server " + label + " serves content without a 301 to HTTPS.")
            if self.is_tls(s):
                hdrs, _lvl = self.array(s, "add_header")
                hm = self.header_map(hdrs)
                if "strict-transport-security" not in hm:
                    self.c.add("HTX-006", s, evidence="server " + label + " (no add_header Strict-Transport-Security)",
                               detail="TLS server " + label + " does not send HSTS.")
                else:
                    age = hsts_max_age(" ".join(hm["strict-transport-security"].args[1:]))
                    if age is None or age < min_age:
                        self.c.add("HTX-007", hm["strict-transport-security"],
                                   detail="HSTS max-age=" + str(age) + " is below " + str(min_age) + "s.")

    def r_paths(self) -> None:
        for n in self.m.root.find_all("root"):
            why = sensitive_root(n.arg())
            if why:
                self.c.add("HTX-019", n, detail="root " + n.arg() + " exposes system directory " + why + ".")
        for n in self.m.root.find_all("alias"):
            why = sensitive_alias(re.sub(r"\$\d.*$", "", n.arg()))
            if why:
                self.c.add("HTX-010", n, detail="alias maps " + (n.parent.argline() if n.parent else "?") +
                           " onto " + n.arg() + ".")
            loc = n.parent
            if loc is not None and loc.key == "location" and loc.args:
                modifier = loc.args[0] if len(loc.args) > 1 else ""
                path = loc.args[-1]
                if modifier in ("", "^~", "=") and not path.endswith("/") and n.arg().endswith("/"):
                    self.c.add("HTX-029", n, evidence="location " + loc.argline() + " { alias " + n.arg() + "; }",
                               detail="Request '" + path + "../' resolves to the parent of " + n.arg() + ".")
        for n in self.m.root.find_all("disable_symlinks"):
            if n.arg() == "off":
                self.c.add("HTX-026", n, detail="disable_symlinks off explicitly allows any symlink.")

    def r_limits(self) -> None:
        max_b = int(CONFIG.get("max_body_mb", 100)) * 1024 * 1024
        for n in self.m.root.find_all("client_max_body_size"):
            v = parse_size(n.arg())
            if v == 0:
                self.c.add("HTX-011", n, severity="medium", detail="client_max_body_size 0 disables the body limit.")
            elif v is not None and v > max_b:
                self.c.add("HTX-011", n, detail="client_max_body_size " + n.arg() + " (" + human_size(v) + ") exceeds " + human_size(max_b) + ".")
        for key, limit in (("client_body_timeout", 120), ("client_header_timeout", 120),
                           ("send_timeout", 300), ("keepalive_timeout", 300)):
            for n in self.m.root.find_all(key):
                v = parse_seconds(n.arg())
                if v is not None and v > limit:
                    self.c.add("HTX-012", n, detail=key + " " + n.arg() + " (> " + str(limit) + "s).")
    def r_php_cgi(self) -> None:
        for loc in self.m.root.walk():
            if loc.key != "location" or not loc.block:
                continue
            pattern = loc.argline()
            fpm = loc.first("fastcgi_pass")
            if fpm is None:
                continue
            is_regex = bool(loc.args) and loc.args[0] in ("~", "~*")
            if is_regex and "php" in pattern.lower():
                tf = [t for t in loc.find("try_files") if "=404" in t.argline()]
                has_check = bool(tf) or any(
                    c.key == "if" and "-f" in c.argline() for c in loc.children)
                if not has_check:
                    self.c.add("HTX-013", loc, evidence="location " + pattern + " { fastcgi_pass " + fpm.arg() + "; }",
                               detail="PHP location without 'try_files $uri =404' — /upload/x.jpg/.php executes the "
                                      "image as PHP when cgi.fix_pathinfo=1.")
                if not re.search(r"\$['\"]?\s*$|\$\)", pattern) and "$" not in pattern:
                    self.c.add("HTX-013", loc, severity="medium", evidence="location " + pattern,
                               detail="PHP regex is not anchored with '$' and matches 'file.php.png'.")
                if re.search(r"(jpe?g|png|gif|txt|html?)", pattern, re.I):
                    self.c.add("HTX-013", loc, evidence="location " + pattern,
                               detail="PHP handler regex also matches static/image extensions.")
            if "fcgiwrap" in fpm.arg():
                if not is_regex and loc.arg() in ("/",):
                    self.c.add("HTX-009", loc, detail="All requests are executed through fcgiwrap (CGI).")
                elif not self.has_access_control(loc):
                    self.c.add("HTX-009", loc, severity="low",
                               detail="CGI via fcgiwrap in location " + pattern + " — verify the script directory is controlled.")
            if not is_regex and loc.arg() == "/" and "php" in fpm.arg().lower():
                self.c.add("HTX-013", loc, severity="medium",
                           detail="Every request under '/' is sent to PHP-FPM.")

    def r_auth(self) -> None:
        for n in self.m.root.find_all("auth_basic"):
            if n.arg() == "off":
                continue
            srv = n.enclosing("server")
            if srv is None:
                if self.m.is_main and not self.https_servers:
                    self.c.add("HTX-014", n, detail="auth_basic at http level with no TLS servers.")
                continue
            if not self.is_tls(srv) and not self.redirects_https(srv):
                self.c.add("HTX-014", n, detail="Basic auth in plain-HTTP server " + self.server_label(srv) + ".")
            elif self.is_tls(srv) and self.plain_listens(srv) and not self.redirects_https(srv):
                self.c.add("HTX-014", n, severity="medium",
                           detail="Server " + self.server_label(srv) + " accepts Basic auth on both HTTP and HTTPS.")
        for n in self.m.root.find_all("auth_basic_user_file"):
            cfg_path = n.arg()
            host = self.m.mapper.to_host(cfg_path, self.m.server_root)
            p = _norm_cfg_path(cfg_path)
            for r in self.roots:
                if r and r != "/" and p.startswith(r.rstrip("/") + "/"):
                    self.c.add("HTX-018", n, detail="Password file " + cfg_path + " lies inside web root " + r + ".")
            if CONFIG.get("check_file_perms", True):
                status, txt = file_perm_issue(host)
                if status == "world":
                    self.c.add("HTX-018", n, detail="Password file " + cfg_path + ": " + txt + ".")
                elif status == "missing":
                    self.c.add("HTX-018", n, severity="info", detail="Referenced password file not found: " + host)

    def r_proxy(self) -> None:
        resolver_present = bool(self.m.root.find_all("resolver"))
        for n in self.m.root.find_all("proxy_pass"):
            target = n.arg()
            m = re.match(r"^[a-z]+://([^/]*)(.*)$", target, re.I)
            hostpart = m.group(1) if m else target
            tainted = _NG_TAINTED_VARS.findall(hostpart)
            if tainted:
                self.c.add("HTX-016", n, severity="critical" if resolver_present else "high",
                           detail="Upstream host is built from request data ($" + ", $".join(tainted) +
                                  ") — SSRF / open proxy.")
            if n.parent is None:
                continue
            hdrs, _lvl = self.array(n.parent, "proxy_set_header")
            hm = self.header_map(hdrs)
            if "host" not in hm:
                self.c.add("HTX-015", n, detail="proxy_pass without 'proxy_set_header Host $host;' "
                           "(upstream receives '$proxy_host').")
            else:
                hv = hm["host"].arg(1)
                if "$http_host" in hv or "$http_x_forwarded_host" in hv:
                    self.c.add("HTX-015", hm["host"], severity="medium",
                               detail="Host forwarded from client-controlled " + hv + " (Host header injection).")

    def r_dav_status(self) -> None:
        for n in self.m.root.find_all("dav_methods") + self.m.root.find_all("dav_ext_methods"):
            if n.arg() == "off":
                continue
            loc = n.parent or self.m.root
            protected = self.has_access_control(loc)
            self.c.add("HTX-017", n, severity="medium" if protected else "high",
                       detail=n.name + " " + n.argline() + (" (protected)" if protected else " with no authentication/allow-list") + ".")
        for key in ("stub_status", "vhost_traffic_status_display", "status"):
            for n in self.m.root.find_all(key):
                if key == "stub_status" and n.arg() == "off":
                    continue
                if n.parent is not None and n.parent.key == "location" and not self.has_access_control(n.parent):
                    self.c.add("HTX-022", n, detail=key + " exposed at location " + n.parent.argline() + " without allow/deny.")

    def r_headers(self) -> None:
        all_add = self.m.root.find_all("add_header")
        names = {n.arg().lower() for n in all_add if n.args}
        if self.servers:
            missing = []
            if "x-content-type-options" not in names:
                missing.append("X-Content-Type-Options")
            csp_fa = any(n.arg().lower().startswith("content-security-policy") and "frame-ancestors" in n.argline().lower()
                         for n in all_add)
            if "x-frame-options" not in names and not csp_fa:
                missing.append("X-Frame-Options / CSP frame-ancestors")
            if missing:
                self.c.add("HTX-023", self.servers[0], evidence="missing: " + ", ".join(missing),
                           detail="No add_header for " + ", ".join(missing) + ".")
        # CORS
        for n in all_add:
            if n.arg().lower() == "access-control-allow-origin":
                val = n.arg(1)
                if "$http_origin" in val:
                    self.c.add("HTX-027", n, detail="ACAO reflects $http_origin for every site.")
                elif val.strip("\"'") == "*" and n.parent is not None:
                    hm = self.header_map(n.parent.find("add_header"))
                    cred = hm.get("access-control-allow-credentials")
                    if cred is not None and "true" in cred.argline().lower():
                        self.c.add("HTX-027", n, detail="'*' origin combined with Allow-Credentials true.")
        # inheritance pitfall
        for blk in self.m.root.walk():
            if not blk.block or blk.key not in ("server", "location", "if"):
                continue
            own = blk.find("add_header")
            if not own:
                continue
            parent = blk.parent
            if parent is None:
                continue
            inherited, lvl = self.array(parent, "add_header")
            if not inherited:
                continue
            own_names = {n.arg().lower() for n in own}
            lost = sorted({n.arg().lower() for n in inherited if n.arg().lower() in _NG_SEC_HEADERS} - own_names)
            if lost:
                self.c.add("HTX-028", own[0], evidence=blk.name + " " + blk.argline() + " add_header " + own[0].arg(),
                           detail="This block's add_header drops inherited: " + ", ".join(lost) + ".")
    def r_dotfiles(self) -> None:
        if not self.servers or not self.roots and not self.m.root.find_all("alias"):
            return
        dot_ok = ht_ok = False
        for loc in self.m.root.find_all("location"):
            pat = loc.argline()
            denies = any((c.key == "deny" and c.arg() == "all") or
                         (c.key == "return" and c.arg() in ("403", "404", "444")) for c in loc.children)
            if not denies:
                continue
            if re.search(r"/\\\.|\\\.git|/\\\.\(|\^/\\\.", pat):
                dot_ok = True
                ht_ok = True
            if "\\.ht" in pat or "/.ht" in pat:
                ht_ok = True
        if not dot_ok:
            self.c.add("HTX-024", self.servers[0], evidence="no 'location ~ /\\. { deny all; }'",
                       detail="Requests for /.git/, /.env, /.svn/ are not blocked.")
        if not ht_ok:
            self.c.add("HTX-025", self.servers[0], severity="low", evidence="no 'location ~ /\\.ht { deny all; }'",
                       detail=".htaccess/.htpasswd left from Apache migrations would be served.")

    def r_misc(self) -> None:
        u = self.m.root.first("user")
        if u is not None and u.arg() in ("root", "0"):
            self.c.add("HTX-031", u, detail="nginx workers run as root.")
