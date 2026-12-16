from __future__ import annotations

import hashlib
from typing import Any, Dict, List, Tuple

from .finding_model import OWASP, _SEV_PENALTY

# ═══════════════════════════════════════════════════════════════
# RULE REGISTRY
# ═══════════════════════════════════════════════════════════════

class Rule:
    """Static metadata for one audit rule."""

    __slots__ = ("rid", "name", "title", "severity", "cwe", "owasp",
                 "servers", "description", "fix")

    def __init__(self, rid: str, name: str, title: str, severity: str,
                 cwe: str, owasp: str, servers: Tuple[str, ...],
                 description: str, fix: str) -> None:
        self.rid = rid
        self.name = name
        self.title = title
        self.severity = severity
        self.cwe = cwe
        self.owasp = owasp
        self.servers = servers
        self.description = description
        self.fix = fix

    def cwe_list(self) -> List[str]:
        return [c.strip() for c in self.cwe.split(",") if c.strip()]

    def owasp_full(self) -> str:
        return OWASP.get(self.owasp, self.owasp)

_ALL3 = ("apache", "nginx", "caddy")
_AN = ("apache", "nginx")

RULES: Dict[str, Rule] = {}

def _r(rid: str, name: str, title: str, severity: str, cwe: str, owasp: str,
       servers: Tuple[str, ...], description: str, fix: str) -> None:
    RULES[rid] = Rule(rid, name, title, severity, cwe, owasp, servers, description, fix)

_r("HTX-001", "directory-listing", "Directory listing enabled", "medium", "CWE-548", "A01", _ALL3,
   "Automatic index generation exposes every file in a directory that lacks an index document — backups, dumps, keys and source code become browsable.",
   "Apache: use 'Options -Indexes'. Nginx: 'autoindex off;'. Caddy: drop 'browse' from file_server.")
_r("HTX-002", "version-disclosure", "Server version / OS disclosure", "low", "CWE-200", "A05", _ALL3,
   "Server banners and error-page signatures reveal the product, exact version and operating system, helping attackers pick matching exploits.",
   "Apache: 'ServerTokens Prod' + 'ServerSignature Off'. Nginx: 'server_tokens off;'. Caddy: 'header -Server'.")
_r("HTX-003", "weak-tls-protocol", "Weak / deprecated TLS protocol enabled", "high", "CWE-326, CWE-327", "A02", _ALL3,
   "SSLv2, SSLv3, TLS 1.0 and TLS 1.1 are deprecated (RFC 8996) and vulnerable to POODLE, BEAST and downgrade attacks.",
   "Apache: 'SSLProtocol -all +TLSv1.2 +TLSv1.3'. Nginx: 'ssl_protocols TLSv1.2 TLSv1.3;'. Caddy: 'tls { protocols tls1.2 tls1.3 }'.")
_r("HTX-004", "weak-cipher", "Weak cipher suites allowed", "high", "CWE-327", "A02", _ALL3,
   "Cipher strings that allow RC4, DES/3DES, NULL, EXPORT, anonymous or MD5 suites permit broken or unauthenticated encryption.",
   "Use a modern AEAD-only list, e.g. 'ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384'.")
_r("HTX-005", "missing-https-redirect", "Plain-HTTP site without HTTPS redirect", "medium", "CWE-319", "A02", _ALL3,
   "A port-80 virtual host serves content in clear text instead of redirecting to HTTPS, enabling sniffing and SSL-stripping.",
   "Apache: 'Redirect permanent / https://host/'. Nginx: 'return 301 https://$host$request_uri;'. Caddy redirects automatically unless 'auto_https off' or an explicit http:// site is used.")
_r("HTX-006", "missing-hsts", "TLS site without Strict-Transport-Security", "medium", "CWE-319, CWE-523", "A02", _ALL3,
   "Without HSTS a browser can be downgraded to plain HTTP on first contact or via a stripped link.",
   "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains' on every TLS virtual host.")
_r("HTX-007", "weak-hsts", "HSTS max-age too short", "low", "CWE-523", "A02", _ALL3,
   "An HSTS max-age below ~6 months gives little protection and is not eligible for browser preload lists.",
   "Use max-age=31536000 (1 year) or more, plus includeSubDomains.")
_r("HTX-008", "trace-enabled", "HTTP TRACE / TRACK enabled", "medium", "CWE-693, CWE-200", "A05", ("apache",),
   "TRACE echoes the request back including cookies and auth headers, enabling Cross-Site Tracing (XST). Apache enables TRACE by default.",
   "Apache: 'TraceEnable Off'. Reject TRACE/TRACK with mod_rewrite or 'if ($request_method ~ ^(TRACE|TRACK)$) { return 405; }' in nginx.")
_r("HTX-009", "cgi-broad", "CGI / ExecCGI enabled broadly", "high", "CWE-94, CWE-78", "A05", _AN,
   "ExecCGI or cgi-script handlers applied to the document root or the whole filesystem lets any uploaded or dropped script execute as the web server.",
   "Restrict CGI to a dedicated ScriptAlias directory outside DocumentRoot and remove ExecCGI from general <Directory> blocks.")
_r("HTX-010", "sensitive-alias", "Alias maps a URL onto a sensitive path", "high", "CWE-22, CWE-538", "A01", _ALL3,
   "An Alias/alias pointing at /, /etc, /root, /home, /var/log, /proc or similar publishes system files over HTTP.",
   "Remove the alias or point it at a dedicated, minimal content directory.")
_r("HTX-011", "body-limit", "Missing / unlimited request body size limit", "low", "CWE-770, CWE-400", "A05", _ALL3,
   "Unlimited request bodies let a client exhaust disk, memory or upstream workers with huge uploads.",
   "Apache: 'LimitRequestBody 10485760'. Nginx: 'client_max_body_size 10m;'. Caddy: 'request_body { max_size 10MB }'.")
_r("HTX-012", "slow-request-timeouts", "Lax request timeouts (slow-loris exposure)", "low", "CWE-400", "A05", _AN,
   "Long or missing header/body read timeouts let a handful of clients hold all worker slots open (Slowloris / slow POST).",
   "Apache: 'Timeout 60' + 'RequestReadTimeout header=20-40,MinRate=500 body=20,MinRate=500'. Nginx: client_header_timeout / client_body_timeout ≤ 30s.")
_r("HTX-013", "php-handler", "Dangerous PHP handler mapping", "high", "CWE-434, CWE-94", "A04", _AN,
   "PHP handlers bound to image/text extensions, AddHandler (matches 'shell.php.jpg'), or nginx PHP locations without a file-existence check allow uploaded files to execute.",
   "Apache: '<FilesMatch \"\\.php$\"> SetHandler \"proxy:unix:/run/php/php-fpm.sock|fcgi://localhost\" </FilesMatch>'. Nginx: add 'try_files $uri =404;' to the PHP location and deny PHP in upload dirs.")
_r("HTX-014", "basic-auth-http", "Basic authentication over plain HTTP", "high", "CWE-319, CWE-522", "A07", _ALL3,
   "HTTP Basic credentials are only base64-encoded; on a non-TLS listener they are sent in clear text with every request.",
   "Serve authenticated areas only over HTTPS and redirect port 80.")
_r("HTX-015", "proxy-host-header", "Reverse proxy without Host header hardening", "low", "CWE-644, CWE-20", "A05", ("nginx",),
   "proxy_pass without an explicit 'proxy_set_header Host' forwards the upstream name, and '$http_host' forwards attacker-controlled Host values (cache poisoning, password-reset poisoning).",
   "Nginx: 'proxy_set_header Host $host;' with a strict server_name and a default server that returns 444.")
_r("HTX-016", "open-proxy", "Open forward proxy / SSRF-capable proxy target", "critical", "CWE-441, CWE-918", "A10", _AN,
   "'ProxyRequests On' or a proxy_pass target built from request data turns the server into an open relay to internal networks.",
   "Apache: 'ProxyRequests Off'. Nginx: never build proxy_pass from $host, $http_*, $arg_* or $request_uri-derived variables without an allow-list map.")
_r("HTX-017", "webdav", "WebDAV methods enabled", "medium", "CWE-650", "A05", _ALL3,
   "WebDAV PUT/DELETE/MOVE/MKCOL let clients write to the document root; without authentication this is remote code upload.",
   "Disable Dav / dav_methods / webdav unless required, and always require authentication over TLS.")
_r("HTX-018", "htpasswd-perms", "Password file readable by others or web-served", "high", "CWE-732, CWE-538", "A01", _AN,
   "A referenced .htpasswd that is world-readable, or located under the document root, leaks password hashes to local users or the web.",
   "Store password files outside the web root, chmod 0640, owned root:www-data.")
_r("HTX-019", "root-is-system", "Document root points to / or a system directory", "critical", "CWE-22, CWE-552", "A01", _ALL3,
   "DocumentRoot/root of '/', '/etc', '/root', '/proc' etc. publishes the whole operating system configuration.",
   "Point the document root at a dedicated directory such as /var/www/site/public.")
_r("HTX-020", "root-dir-granted", "Filesystem root <Directory /> is accessible", "high", "CWE-284", "A01", ("apache",),
   "'<Directory />' with 'Require all granted' / 'Allow from all' lets any Alias or symlink reach arbitrary files.",
   "'<Directory /> AllowOverride None  Require all denied </Directory>' and grant access only to content directories.")
_r("HTX-021", "allowoverride-all", "AllowOverride All on a broad scope", "low", "CWE-15", "A05", ("apache",),
   "AllowOverride All lets any writable .htaccess re-enable CGI, handlers and rewrite rules.",
   "Use 'AllowOverride None' and move settings into the main configuration, or limit to specific override classes.")
_r("HTX-022", "status-exposed", "Server status / info page unrestricted", "medium", "CWE-200", "A05", _ALL3,
   "mod_status, mod_info, nginx stub_status or Caddy metrics without an access restriction disclose client IPs, URLs and internal state.",
   "Restrict to localhost/admin networks: 'Require ip 127.0.0.1' or 'allow 127.0.0.1; deny all;'.")
_r("HTX-023", "missing-sec-headers", "Baseline security headers not configured", "low", "CWE-693, CWE-1021", "A05", _ALL3,
   "No X-Content-Type-Options / X-Frame-Options (or CSP frame-ancestors) headers are set anywhere in the configuration.",
   "Add 'X-Content-Type-Options: nosniff' and 'X-Frame-Options: DENY' (or a CSP with frame-ancestors).")
_r("HTX-024", "dotfiles-served", "Hidden / VCS files not denied", "low", "CWE-538, CWE-527", "A05", _ALL3,
   "Nothing blocks requests for '/.git/', '/.env', '/.svn/' — a common source of source-code and secret leaks.",
   "Apache: '<DirectoryMatch \"/\\.(git|svn|hg)\"> Require all denied </DirectoryMatch>'. Nginx: 'location ~ /\\.(?!well-known) { deny all; }'. Caddy: '@dot path /.* ' + 'respond @dot 404'.")
_r("HTX-025", "htaccess-served", ".ht* files not protected", "medium", "CWE-538", "A05", _AN,
   "Without a '<Files \".ht*\">' deny (Apache) or 'location ~ /\\.ht' deny (nginx), .htaccess and .htpasswd can be downloaded.",
   "Apache: '<Files \".ht*\"> Require all denied </Files>'. Nginx: 'location ~ /\\.ht { deny all; }'.")
_r("HTX-026", "symlinks", "Unrestricted symlink following", "low", "CWE-59", "A01", _AN,
   "FollowSymLinks (without SymLinksIfOwnerMatch) or 'disable_symlinks off' lets a symlink inside the web root expose any file the server can read.",
   "Apache: 'Options -FollowSymLinks +SymLinksIfOwnerMatch'. Nginx: 'disable_symlinks if_not_owner;'.")
_r("HTX-027", "cors-permissive", "Permissive CORS configured in server", "high", "CWE-942", "A05", _ALL3,
   "Access-Control-Allow-Origin reflected from $http_origin, or '*' combined with Allow-Credentials, lets any site read authenticated responses.",
   "Use an explicit allow-list (map $http_origin) and never pair '*' with credentials.")
_r("HTX-028", "add-header-inheritance", "nginx add_header inheritance drops headers", "low", "CWE-693", "A05", ("nginx",),
   "A location/server that declares any add_header silently discards ALL add_header directives inherited from the parent level, often removing HSTS/CSP.",
   "Repeat the security headers in the child block or use an 'include' snippet (or headers-more 'more_set_headers').")
_r("HTX-029", "alias-traversal", "nginx alias off-by-slash path traversal", "high", "CWE-22", "A01", ("nginx",),
   "'location /static { alias /srv/static/; }' (no trailing slash on the location) allows '/static../' to escape to the parent directory.",
   "Make location and alias agree: 'location /static/ { alias /srv/static/; }'.")
_r("HTX-030", "caddy-admin-exposed", "Caddy admin API bound to non-loopback", "high", "CWE-306", "A05", ("caddy",),
   "The Caddy admin endpoint has no authentication; binding it to 0.0.0.0 or a public interface allows full configuration takeover.",
   "Keep the default 'admin localhost:2019', use a unix socket, or 'admin off'.")
_r("HTX-031", "runs-as-root", "Worker processes run as root", "high", "CWE-250", "A05", _AN,
   "'User root' (Apache) or 'user root;' (nginx) makes any code execution in a worker a full system compromise.",
   "Run workers as an unprivileged account (www-data / nginx / apache).")

def finding(rid: str, server: str, evidence: str = "", file: str = "", line: int = 0,
            context: str = "", detail: str = "", severity: str = "",
            fix: str = "") -> Dict[str, Any]:
    """Build a finding dict pre-filled from the rule registry."""
    rule = RULES.get(rid)
    sev = (severity or (rule.severity if rule else "info")).lower()
    if sev not in _SEV_PENALTY:
        sev = "info"
    return {
        "rule": rid,
        "name": rule.name if rule else rid,
        "title": rule.title if rule else rid,
        "severity": sev,
        "server": server,
        "file": file,
        "line": int(line or 0),
        "context": context,
        "evidence": evidence,
        "detail": detail or (rule.description if rule else ""),
        "fix": fix or (rule.fix if rule else ""),
        "cwe": rule.cwe_list() if rule else [],
        "owasp": rule.owasp_full() if rule else "",
    }

def finding_key(f: Dict[str, Any]) -> str:
    """Stable identity used for de-duplication and fingerprints."""
    raw = "|".join([f.get("rule", ""), f.get("server", ""), f.get("file", ""),
                    str(f.get("line", 0)), f.get("evidence", "")])
    return hashlib.sha1(raw.encode("utf-8", "replace")).hexdigest()[:16]
