from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

from .config import CONFIG
from .config_tree_model import ConfigModel, Node
from .shared_analysis import Collector, _norm_cfg_path, apache_ssl_protocols, file_perm_issue, hsts_max_age, human_size, parse_size, sensitive_alias, sensitive_root, weak_cipher_tokens, weak_protocols

# ═══════════════════════════════════════════════════════════════
# APACHE ANALYZER
# ═══════════════════════════════════════════════════════════════

# Sections that do not create a new scope for our purposes
_AP_TRANSPARENT = {"ifmodule", "ifdefine", "ifversion", "ifdirective", "iffile",
                   "ifsection", "if", "elseif", "else", "#root", "#file"}
_AP_PATH_SECTIONS = {"directory", "directorymatch", "location", "locationmatch",
                     "files", "filesmatch", "proxy", "proxymatch", "limit", "limitexcept"}

_PHP_HANDLER_RE = re.compile(r"(x-httpd-php|php-script|application/x-httpd-php|php\d*-?(fcgi|cgi|script)?$|"
                             r"proxy:fcgi.*php|proxy:unix:.*php)", re.I)
_PHP_EXT_OK = {".php", ".php3", ".php4", ".php5", ".php7", ".php8", ".phtml", ".phps", ".phar", "php"}

class ApacheAnalyzer:
    def __init__(self, model: ConfigModel) -> None:
        self.m = model
        self.c = Collector(model)
        self.vhosts = [n for n in model.root.walk() if n.key == "virtualhost"]
        self.docroots: List[str] = [_norm_cfg_path(n.arg()) for n in model.root.find_all("documentroot") if n.args]

    # ── scope helpers ─────────────────────────────────────────
    def scope_nodes(self, scope: Node, key: str) -> List[Node]:
        """Directives at `scope` level, looking through transparent sections."""
        out: List[Node] = []
        for ch in scope.children:
            if ch.key == key:
                out.append(ch)
            if ch.block and ch.key in _AP_TRANSPARENT:
                out.extend(self.scope_nodes(ch, key))
        return out

    def global_last(self, key: str) -> Optional[Node]:
        nodes = self.scope_nodes(self.m.root, key)
        return nodes[-1] if nodes else None

    def effective(self, vhost: Optional[Node], key: str) -> Optional[Node]:
        if vhost is not None:
            nodes = self.scope_nodes(vhost, key)
            if nodes:
                return nodes[-1]
        return self.global_last(key)

    def vhost_of(self, node: Node) -> Optional[Node]:
        return node.enclosing("virtualhost")

    def path_section(self, node: Node) -> Optional[Node]:
        for a in node.ancestors():
            if a.key in _AP_PATH_SECTIONS:
                return a
            if a.key == "virtualhost":
                return None
        return None

    def vhost_ports(self, vh: Node) -> List[int]:
        ports: List[int] = []
        for a in vh.args:
            m = re.search(r":(\d+)$", a)
            if m:
                ports.append(int(m.group(1)))
        return ports or [0]

    def is_tls(self, vh: Optional[Node]) -> bool:
        if vh is None:
            eng = self.global_last("sslengine")
            return bool(eng and eng.arg().lower() == "on")
        eng = self.scope_nodes(vh, "sslengine")
        if eng and eng[-1].arg().lower() == "on":
            return True
        if eng and eng[-1].arg().lower() == "off":
            return False
        return 443 in self.vhost_ports(vh) and bool(self.scope_nodes(vh, "sslcertificatefile"))

    def redirects_https(self, vh: Node) -> bool:
        for n in vh.walk():
            if n.key in ("redirect", "redirectpermanent", "redirectmatch", "redirecttemp"):
                if any(a.lower().startswith("https://") for a in n.args):
                    return True
            if n.key == "rewriterule" and any("https://" in a.lower() for a in n.args):
                return True
        return False

    def headers(self, scope: Optional[Node]) -> Dict[str, Tuple[str, Node]]:
        """Collect 'Header set' style response headers in global + scope."""
        res: Dict[str, Tuple[str, Node]] = {}
        nodes: List[Node] = []
        for n in self.m.root.walk():
            if n.key != "header":
                continue
            vh = self.vhost_of(n)
            if vh is None or (scope is not None and vh is scope):
                nodes.append(n)
        for n in nodes:
            args = list(n.args)
            if args and args[0].lower() in ("always", "onsuccess"):
                args = args[1:]
            if len(args) < 2:
                continue
            action = args[0].lower()
            if action in ("set", "append", "add", "merge", "setifempty", "edit", "edit*"):
                name = args[1].lower()
                val = " ".join(args[2:])
                res[name] = (val, n)
            elif action in ("unset",):
                res.pop(args[1].lower(), None)
        return res

    def requires_restriction(self, sec: Node) -> bool:
        """True if a section limits access (Require ip/host/local/valid-user, Deny)."""
        for n in sec.walk():
            if n.key == "require":
                a = n.argline().lower()
                if a.startswith("all granted"):
                    continue
                return True
            if n.key in ("deny", "allow") and n.argline().lower() not in ("from all",):
                if n.key == "deny":
                    return True
                if "from" in n.argline().lower() and "all" not in n.argline().lower():
                    return True
            if n.key == "authtype":
                return True
        return False

    # ── options parsing ───────────────────────────────────────
    @staticmethod
    def options(node: Node) -> Tuple[set, set]:
        """Return (enabled, disabled) option sets for an Options directive."""
        en: set = set()
        dis: set = set()
        all_opts = {"indexes", "includes", "followsymlinks", "execcgi", "symlinksifownermatch"}
        for tok in node.args:
            t = tok.lower()
            if t.startswith("-"):
                dis.add(t[1:]); en.discard(t[1:])
            elif t.startswith("+"):
                en.add(t[1:]); dis.discard(t[1:])
            elif t == "all":
                en |= all_opts
            elif t == "none":
                en.clear()
            else:
                en.add(t)
        return en, dis

    def scope_label(self, node: Node) -> str:
        sec = self.path_section(node)
        if sec is not None:
            return f"<{sec.name} {sec.argline()}>"
        vh = self.vhost_of(node)
        if vh is not None:
            return f"<VirtualHost {vh.argline()}>"
        return "server config"

    def broad_scope(self, node: Node) -> bool:
        """Is this directive applied to / , a DocumentRoot, or server/vhost level?"""
        sec = self.path_section(node)
        if sec is None:
            return True
        if sec.key in ("directory",):
            p = _norm_cfg_path(sec.arg())
            if p in ("/", "/var/www", "/srv", "/var/www/html", "/usr/share") or p in self.docroots:
                return True
        if sec.key in ("location",) and sec.arg() in ("/", "/*"):
            return True
        return False

    # ── rules ─────────────────────────────────────────────────
    def run(self) -> List[Dict[str, Any]]:
        self.r_options()
        self.r_tokens()
        self.r_tls()
        self.r_redirect_hsts()
        self.r_trace()
        self.r_cgi_handlers()
        self.r_alias_root()
        self.r_limits()
        self.r_auth_dav()
        self.r_root_dir()
        self.r_status()
        self.r_headers_misc()
        self.r_dotfiles()
        self.r_misc()
        return self.c.items

    def r_options(self) -> None:
        for n in self.m.root.find_all("options"):
            en, _ = self.options(n)
            scope = self.scope_label(n)
            if "indexes" in en:
                self.c.add("HTX-001", n, detail="Options enables Indexes in " + scope +
                           " — mod_autoindex will list directories without an index file.")
            if "execcgi" in en:
                if self.broad_scope(n):
                    self.c.add("HTX-009", n, detail="ExecCGI enabled for " + scope +
                               ", a broad scope covering web content.")
                else:
                    self.c.add("HTX-009", n, severity="low",
                               detail="ExecCGI enabled in " + scope + "; ensure only trusted scripts live there.")
            if "followsymlinks" in en and "symlinksifownermatch" not in en:
                sec = self.path_section(n)
                if not (sec is not None and sec.key == "directory" and _norm_cfg_path(sec.arg()) == "/"):
                    self.c.add("HTX-026", n, detail="FollowSymLinks in " + scope +
                               " follows any symlink regardless of owner.")
        for n in self.m.root.find_all("allowoverride"):
            if n.arg().lower() == "all" and self.broad_scope(n):
                self.c.add("HTX-021", n, detail="AllowOverride All in " + self.scope_label(n) + ".")

    def r_tokens(self) -> None:
        st = self.global_last("servertokens")
        if st is None:
            if self.m.is_main:
                self.c.add("HTX-002", None, evidence="ServerTokens (not set)",
                           detail="ServerTokens is not set — Apache defaults to 'Full' "
                                  "(e.g. 'Apache/2.4.57 (Debian) OpenSSL/3.0.11').")
        elif st.arg().lower() not in ("prod", "productonly"):
            self.c.add("HTX-002", st, detail=f"ServerTokens {st.arg()} reveals version/OS details.")
        for sig in self.m.root.find_all("serversignature"):
            if sig.arg().lower() in ("on", "email"):
                self.c.add("HTX-002", sig, detail="ServerSignature appends version info to error pages.")

    def r_tls(self) -> None:
        for n in self.m.root.find_all("sslprotocol"):
            enabled = apache_ssl_protocols(n.args)
            weak = weak_protocols(enabled)
            if weak:
                self.c.add("HTX-003", n, detail="Enabled protocols: " + ", ".join(enabled) +
                           "; weak: " + ", ".join(weak) + ".")
        for n in self.m.root.find_all("sslciphersuite"):
            spec = n.args[-1] if n.args else ""
            if len(n.args) >= 2 and n.args[0].upper() in ("SSL", "TLSV1.3"):
                spec = n.args[1]
            weak = weak_cipher_tokens(spec)
            if weak:
                self.c.add("HTX-004", n, detail="Weak cipher tokens enabled: " + ", ".join(weak[:8]) + ".")
        tls_vhosts = [v for v in self.vhosts if self.is_tls(v)]
        for vh in tls_vhosts:
            if self.effective(vh, "sslprotocol") is None:
                self.c.add("HTX-003", vh, severity="medium", evidence="SSLProtocol (not set) in <VirtualHost " + vh.argline() + ">",
                           detail="No SSLProtocol pinned: the default ('all -SSLv3' on many builds) may "
                                  "still allow TLS 1.0/1.1.")
    def r_redirect_hsts(self) -> None:
        min_age = int(CONFIG.get("hsts_min_age", 15552000))
        for vh in self.vhosts:
            tls = self.is_tls(vh)
            ports = self.vhost_ports(vh)
            if not tls and (80 in ports or ports == [0] or 8080 in ports):
                if not self.redirects_https(vh):
                    sn = self.effective(vh, "servername")
                    label = sn.arg() if sn is not None else vh.argline()
                    self.c.add("HTX-005", vh, evidence="<VirtualHost " + vh.argline() + ">",
                               detail="HTTP virtual host '" + label + "' serves content without redirecting to HTTPS.")
            if tls:
                hdrs = self.headers(vh)
                if "strict-transport-security" not in hdrs:
                    self.c.add("HTX-006", vh, evidence="<VirtualHost " + vh.argline() + "> (no HSTS header)",
                               detail="TLS virtual host does not set Strict-Transport-Security.")
                else:
                    val, hn = hdrs["strict-transport-security"]
                    age = hsts_max_age(val)
                    if age is None or age < min_age:
                        self.c.add("HTX-007", hn, detail="HSTS max-age=" + str(age) + " is below " + str(min_age) + "s.")

    def r_trace(self) -> None:
        nodes = self.m.root.find_all("traceenable")
        mitigated = any(n.key == "rewritecond" and "request_method" in n.argline().lower()
                        and "trace" in n.argline().lower() for n in self.m.root.walk())
        g = self.global_last("traceenable")
        if g is None and self.m.is_main and not mitigated:
            self.c.add("HTX-008", None, evidence="TraceEnable (not set)",
                       detail="TraceEnable is not set — Apache answers TRACE by default.")
        for n in nodes:
            if n.arg().lower() in ("on", "extended"):
                self.c.add("HTX-008", n, detail="TraceEnable " + n.arg() + " allows Cross-Site Tracing.")

    def r_cgi_handlers(self) -> None:
        for n in self.m.root.walk():
            if n.key in ("addhandler", "sethandler") and n.args:
                handler = n.arg(0)
                if handler.lower() == "cgi-script":
                    if n.key == "sethandler" or self.broad_scope(n):
                        self.c.add("HTX-009", n, severity="high" if self.broad_scope(n) else "medium",
                                   detail=n.name + " cgi-script in " + self.scope_label(n) +
                                          " makes matching files executable.")
                if _PHP_HANDLER_RE.search(handler):
                    exts = [e.lower() for e in n.args[1:]]
                    if n.key == "addhandler":
                        bad = [e for e in exts if e not in _PHP_EXT_OK]
                        if bad:
                            self.c.add("HTX-013", n, detail="PHP handler mapped to non-PHP extension(s): " +
                                       ", ".join(bad) + " — uploaded images/text execute as PHP.")
                        else:
                            self.c.add("HTX-013", n, severity="medium",
                                       detail="AddHandler matches anywhere in the filename "
                                              "('avatar.php.jpg' executes). Prefer <FilesMatch \"\\.php$\">.")
                    else:
                        sec = self.path_section(n)
                        if sec is None or sec.key not in ("filesmatch", "files"):
                            self.c.add("HTX-013", n, severity="medium",
                                       detail="SetHandler for PHP applied to every file in " + self.scope_label(n) + ".")
                        elif sec.key == "filesmatch" and "$" not in sec.arg():
                            self.c.add("HTX-013", sec, severity="medium",
                                       detail="FilesMatch '" + sec.arg() + "' is not anchored with '$'.")
            if n.key == "addtype" and len(n.args) >= 2 and "php" in n.arg(0).lower():
                bad = [e for e in n.args[1:] if e.lower() not in _PHP_EXT_OK]
                if bad:
                    self.c.add("HTX-013", n, detail="AddType PHP for non-PHP extension(s): " + ", ".join(bad) + ".")
        for n in self.m.root.walk():
            if n.key in ("scriptalias", "scriptaliasmatch") and len(n.args) >= 2:
                tgt = _norm_cfg_path(n.args[1])
                for dr in self.docroots:
                    if dr and dr != "/" and (tgt == dr or tgt.startswith(dr.rstrip("/") + "/")):
                        self.c.add("HTX-009", n, severity="medium",
                                   detail="ScriptAlias target lies inside DocumentRoot " + dr +
                                          " — scripts may also be downloadable as source.")

    def r_alias_root(self) -> None:
        for n in self.m.root.walk():
            if n.key in ("alias", "aliasmatch", "scriptalias", "scriptaliasmatch") and len(n.args) >= 2:
                tgt = n.args[1]
                if n.key.endswith("match"):
                    tgt = re.sub(r"\$\d.*$", "", tgt)
                why = sensitive_alias(tgt)
                if why:
                    self.c.add("HTX-010", n, detail="URL " + n.args[0] + " is mapped onto " + tgt +
                               " (sensitive tree " + why + ").")
        for n in self.m.root.find_all("documentroot"):
            why = sensitive_root(n.arg())
            if why:
                self.c.add("HTX-019", n, detail="DocumentRoot " + n.arg() + " exposes system directory " + why + ".")

    def r_limits(self) -> None:
        lrb = self.m.root.find_all("limitrequestbody")
        max_b = int(CONFIG.get("max_body_mb", 100)) * 1024 * 1024
        if not lrb and self.m.is_main:
            self.c.add("HTX-011", None, evidence="LimitRequestBody (not set)",
                       detail="No LimitRequestBody: unlimited before 2.4.54, 1 GiB afterwards.")
        for n in lrb:
            v = parse_size(n.arg())
            if v == 0:
                self.c.add("HTX-011", n, severity="medium", detail="LimitRequestBody 0 means unlimited.")
            elif v is not None and v > max_b:
                self.c.add("HTX-011", n, detail="LimitRequestBody " + human_size(v) + " exceeds " +
                           human_size(max_b) + ".")
        t = self.global_last("timeout")
        if t is not None and t.arg().isdigit() and int(t.arg()) > 120:
            self.c.add("HTX-012", t, detail="Timeout " + t.arg() + "s keeps idle/slow connections open.")
    def r_auth_dav(self) -> None:
        any_tls = any(self.is_tls(v) for v in self.vhosts) or self.is_tls(None)
        for n in self.m.root.find_all("authtype"):
            if n.arg().lower() != "basic":
                continue
            vh = self.vhost_of(n)
            if vh is not None:
                if not self.is_tls(vh) and not self.redirects_https(vh):
                    self.c.add("HTX-014", n, detail="Basic auth in plain-HTTP <VirtualHost " + vh.argline() + ">.")
            elif not any_tls:
                self.c.add("HTX-014", n, detail="Basic auth in server config with no TLS listener at all.")
        for n in self.m.root.find_all("dav"):
            if n.arg().lower() in ("on", "filesystem", "svn") or n.arg().lower().endswith("svn"):
                sec = n.parent or self.m.root
                protected = self.requires_restriction(sec)
                self.c.add("HTX-017", n, severity="medium" if protected else "high",
                           detail="WebDAV enabled in " + self.scope_label(n) +
                                  ("" if protected else " with no authentication or access restriction") + ".")
        for key in ("authuserfile", "authgroupfile", "authdbmuserfile", "authdigestfile"):
            for n in self.m.root.find_all(key):
                self.check_pwfile(n, n.arg())
        for n in self.m.root.find_all("proxyrequests"):
            if n.arg().lower() == "on":
                self.c.add("HTX-016", n, detail="ProxyRequests On turns Apache into a forward proxy.")
    def check_pwfile(self, n: Node, cfg_path: str) -> None:
        if not cfg_path:
            return
        host = self.m.mapper.to_host(cfg_path, self.m.server_root)
        p = _norm_cfg_path(cfg_path)
        for dr in self.docroots:
            if dr and dr != "/" and p.startswith(dr.rstrip("/") + "/"):
                self.c.add("HTX-018", n, detail="Password file " + cfg_path + " lies inside DocumentRoot " + dr + ".")
        if not CONFIG.get("check_file_perms", True):
            return
        status, txt = file_perm_issue(host)
        if status == "world":
            self.c.add("HTX-018", n, detail="Password file " + cfg_path + ": " + txt + ".")
        elif status == "missing":
            self.c.add("HTX-018", n, severity="info", detail="Referenced password file not found on disk: " + host)

    def r_root_dir(self) -> None:
        roots = [s for s in self.m.root.walk() if s.key == "directory" and _norm_cfg_path(s.arg()) == "/"]
        if self.m.is_main and not roots:
            self.c.add("HTX-020", None, severity="medium", evidence="<Directory /> (missing)",
                       detail="No deny-by-default <Directory /> section.")
        for s in roots:
            for n in s.walk():
                if n.key == "require" and n.argline().lower().startswith("all granted"):
                    self.c.add("HTX-020", n, detail="<Directory /> grants access to the whole filesystem.")
                if n.key == "allow" and n.argline().lower() == "from all":
                    self.c.add("HTX-020", n, detail="<Directory /> 'Allow from all' (2.2 syntax).")

    def r_status(self) -> None:
        for n in self.m.root.find_all("sethandler"):
            h = n.arg().lower()
            if h in ("server-status", "server-info", "balancer-manager", "ldap-status"):
                sec = n.parent if n.parent is not None else self.m.root
                if not self.requires_restriction(sec):
                    self.c.add("HTX-022", n, detail=h + " handler in " + self.scope_label(n) + " has no access restriction.")

    def r_headers_misc(self) -> None:
        all_h: Dict[str, Tuple[str, Node]] = {}
        for vh in self.vhosts + [None]:  # type: ignore[operator]
            all_h.update(self.headers(vh))
        has_xcto = "x-content-type-options" in all_h
        has_xfo = "x-frame-options" in all_h or any(
            "frame-ancestors" in v.lower() for k, (v, _) in all_h.items() if k.startswith("content-security-policy"))
        if (self.m.is_main or self.vhosts) and (not has_xcto or not has_xfo):
            missing = []
            if not has_xcto:
                missing.append("X-Content-Type-Options")
            if not has_xfo:
                missing.append("X-Frame-Options / CSP frame-ancestors")
            self.c.add("HTX-023", None, evidence="missing: " + ", ".join(missing),
                       detail="Headers not configured anywhere: " + ", ".join(missing) + ".")
        acao = all_h.get("access-control-allow-origin")
        acac = all_h.get("access-control-allow-credentials")
        if acao:
            v = acao[0].strip("\"' ").lower()
            if "%{http:origin}" in v or "%{origin" in v or "%{http_origin" in v:
                self.c.add("HTX-027", acao[1], detail="Access-Control-Allow-Origin reflects the request Origin.")
            elif v == "*" and acac and "true" in acac[0].lower():
                self.c.add("HTX-027", acao[1], detail="Wildcard ACAO combined with Allow-Credentials: true.")

    def r_dotfiles(self) -> None:
        if not (self.m.is_main or self.vhosts):
            return
        ht_ok = False
        dot_ok = False
        for s in self.m.root.walk():
            if s.key in ("files", "filesmatch", "directorymatch", "locationmatch", "location", "directory") and s.block:
                a = s.argline()
                denies = any((n.key == "require" and "denied" in n.argline().lower()) or
                             (n.key == "deny" and "all" in n.argline().lower()) or
                             (n.key == "redirectmatch" and "404" in n.argline()) for n in s.walk())
                if not denies:
                    continue
                if ".ht" in a:
                    ht_ok = True
                if re.search(r"(\\\.git|\.git|\^\\\.|/\\\.|\\\.\(|\.svn|\.env)", a):
                    dot_ok = True
            if s.key in ("redirectmatch", "rewriterule"):
                if re.search(r"(/\\\.|\\\.git|\^\\\.)", s.argline()):
                    dot_ok = True
        if not ht_ok:
            self.c.add("HTX-025", None, evidence="<Files \".ht*\"> deny (missing)",
                       detail="No <Files \".ht*\"> Require all denied — .htaccess/.htpasswd downloadable.")
        if not dot_ok:
            self.c.add("HTX-024", None, evidence="no deny rule for /.git, /.env, /.svn",
                       detail="Dotfiles and VCS metadata are not explicitly blocked.")

    def r_misc(self) -> None:
        for n in self.m.root.find_all("user"):
            if n.arg() in ("root", "0", "#0"):
                self.c.add("HTX-031", n, detail="Apache workers configured to run as root.")
