from __future__ import annotations

import json
import os
import shutil
import tempfile
import traceback
from typing import Dict, List

from .audit_engine import audit, filter_findings, grade_color
from .colour_design_system import C, color
from .exports import _EXPORTERS, export_report
from .rendering import render_findings
from .rule_registry import RULES
from .ui_primitives import err, info, ok, print_header, section, table

# ═══════════════════════════════════════════════════════════════
# SELF-TEST / DEMO
# ═══════════════════════════════════════════════════════════════

_DEMO_APACHE_WEAK = """# OHttpdX demo — deliberately WEAK Apache configuration
ServerRoot "{base}"
Listen 80
Listen 443
User www-data
ServerTokens Full
ServerSignature On
TraceEnable On
ProxyRequests On
LogLevel warn
CustomLog logs/access.log combined
<Directory />
    Options FollowSymLinks
    AllowOverride All
    Require all granted
</Directory>
<Directory /var/www/html>
    Options Indexes \\
            ExecCGI
    AllowOverride None
    Require all granted
</Directory>
AddHandler application/x-httpd-php .php .jpg
IncludeOptional sites-enabled/*.conf
"""

_DEMO_APACHE_WEAK_SITE = """<VirtualHost *:80>
    ServerName legacy.example.test
    DocumentRoot /etc
    Alias /logs /var/log
    <Location /admin>
        AuthType Basic
        AuthName "Restricted"
        AuthUserFile {base}/.htpasswd
        Require valid-user
    </Location>
    <Location /dav>
        Dav On
    </Location>
</VirtualHost>
<IfModule mod_ssl.c>
<VirtualHost *:443>
    ServerName legacy.example.test
    DocumentRoot /var/www/html
    SSLEngine on
    SSLCertificateFile /etc/ssl/certs/legacy.pem
    SSLProtocol all -SSLv2
    SSLCipherSuite HIGH:RC4:!aNULL
</VirtualHost>
</IfModule>
"""

_DEMO_APACHE_HARD = """# OHttpdX demo — HARDENED Apache configuration
ServerRoot "{base}"
Listen 80
Listen 443
User www-data
ServerTokens Prod
ServerSignature Off
TraceEnable Off
Timeout 60
RequestReadTimeout header=20-40,MinRate=500 body=20,MinRate=500
LimitRequestBody 10485760
LogLevel warn
CustomLog logs/access.log combined
Header always set X-Content-Type-Options "nosniff"
Header always set X-Frame-Options "DENY"
<Directory />
    Options None
    AllowOverride None
    Require all denied
</Directory>
<Directory /var/www/site/public>
    Options -Indexes -FollowSymLinks +SymLinksIfOwnerMatch
    AllowOverride None
    Require all granted
</Directory>
<Files ".ht*">
    Require all denied
</Files>
<DirectoryMatch "/\\.(git|svn|hg)">
    Require all denied
</DirectoryMatch>
<FilesMatch "\\.php$">
    SetHandler "proxy:unix:/run/php/php-fpm.sock|fcgi://localhost"
</FilesMatch>
<VirtualHost *:80>
    ServerName www.example.test
    Redirect permanent / https://www.example.test/
</VirtualHost>
<VirtualHost *:443>
    ServerName www.example.test
    DocumentRoot /var/www/site/public
    SSLEngine on
    SSLCertificateFile /etc/ssl/certs/site.pem
    SSLProtocol -all +TLSv1.2 +TLSv1.3
    SSLCipherSuite ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-CHACHA20-POLY1305
    SSLCompression off
    Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"
</VirtualHost>
"""

_DEMO_NGINX_WEAK = """# OHttpdX demo — deliberately WEAK nginx configuration
user www-data;
worker_processes auto;
events { worker_connections 1024; }
http {
    server_tokens on;
    autoindex on;
    client_max_body_size 0;
    ssl_protocols TLSv1 TLSv1.1 TLSv1.2;
    access_log /var/log/nginx/access.log;
    include conf.d/*.conf;
}
"""

_DEMO_NGINX_WEAK_SITE = """server {
    listen 80;
    server_name legacy.example.test;
    root /;
    location /static {
        alias /var/www/static/;
    }
    location /api/ {
        proxy_pass http://127.0.0.1:9000;
    }
    location /dav/ {
        dav_methods PUT DELETE MKCOL;
    }
    location ~ \\.php$ {
        fastcgi_pass 127.0.0.1:9000;
        include fastcgi_params;
    }
}
server {
    listen 443 ssl;
    server_name legacy.example.test;
    root /var/www/html;
    ssl_ciphers 'HIGH:3DES:!aNULL';
}
"""

_DEMO_NGINX_HARD = """# OHttpdX demo — HARDENED nginx configuration
user www-data;
worker_processes auto;
events { worker_connections 1024; }
http {
    server_tokens off;
    client_max_body_size 10m;
    client_body_timeout 20s;
    client_header_timeout 20s;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-CHACHA20-POLY1305;
    access_log /var/log/nginx/access.log;
    add_header X-Content-Type-Options "nosniff" always;
    add_header X-Frame-Options "DENY" always;
    server {
        listen 80 default_server;
        server_name www.example.test;
        return 301 https://$host$request_uri;
    }
    server {
        listen 443 ssl;
        http2 on;
        server_name www.example.test;
        root /var/www/site/public;
        add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
        add_header X-Content-Type-Options "nosniff" always;
        add_header X-Frame-Options "DENY" always;
        location ~ /\\.(?!well-known) { deny all; }
        location / { try_files $uri $uri/ =404; }
        location /app/ {
            proxy_pass http://127.0.0.1:8080;
            proxy_set_header Host $host;
            proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        }
        location ~ \\.php$ {
            try_files $uri =404;
            fastcgi_pass unix:/run/php/php-fpm.sock;
        }
    }
}
"""

# rule IDs the weak set MUST trigger, per server
_DEMO_EXPECT: Dict[str, List[str]] = {
    "apache": ["HTX-001", "HTX-002", "HTX-003", "HTX-004", "HTX-005", "HTX-006", "HTX-008",
               "HTX-009", "HTX-010", "HTX-013", "HTX-014", "HTX-016", "HTX-017", "HTX-018",
               "HTX-019", "HTX-020"],
    "nginx": ["HTX-001", "HTX-002", "HTX-003", "HTX-004", "HTX-005", "HTX-006", "HTX-011",
              "HTX-013", "HTX-015", "HTX-017", "HTX-019", "HTX-029"],
}

def _demo_write(path: str, text: str, mode: int = 0o644) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)
    os.chmod(path, mode)

def build_demo(base: str) -> Dict[str, Dict[str, str]]:
    """Write weak + hardened configs under `base`; return their paths."""
    wa = os.path.join(base, "weak", "apache")
    wn = os.path.join(base, "weak", "nginx")
    ha = os.path.join(base, "hard", "apache")
    hn = os.path.join(base, "hard", "nginx")
    _demo_write(os.path.join(wa, "apache2.conf"), _DEMO_APACHE_WEAK.replace("{base}", wa))
    _demo_write(os.path.join(wa, "sites-enabled", "000-legacy.conf"), _DEMO_APACHE_WEAK_SITE.replace("{base}", wa))
    _demo_write(os.path.join(wa, ".htpasswd"), "admin:$apr1$demo$0000000000000000000000\n", 0o644)
    _demo_write(os.path.join(wn, "nginx.conf"), _DEMO_NGINX_WEAK)
    _demo_write(os.path.join(wn, "conf.d", "legacy.conf"), _DEMO_NGINX_WEAK_SITE)
    _demo_write(os.path.join(wn, "fastcgi_params"), "fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;\n")
    _demo_write(os.path.join(ha, "apache2.conf"), _DEMO_APACHE_HARD.replace("{base}", ha))
    _demo_write(os.path.join(hn, "nginx.conf"), _DEMO_NGINX_HARD)
    return {
        "weak": {"apache": os.path.join(wa, "apache2.conf"), "nginx": os.path.join(wn, "nginx.conf")},
        "hard": {"apache": os.path.join(ha, "apache2.conf"), "nginx": os.path.join(hn, "nginx.conf")},
    }

def run_demo(verbose: bool = True) -> int:
    """
    Self-test: audit weak and hardened sample configs and verify the
    detections.  Returns 0 on success, 3 if any expectation failed.
    """
    print_header("OHttpdX Self-Test (--demo)")
    base = tempfile.mkdtemp(prefix="ohttpdx-demo-")
    failures: List[str] = []
    try:
        paths = build_demo(base)
        info("Temporary configs written to " + base)
        weak = audit([(s, p) for s, p in paths["weak"].items()])
        hard = audit([(s, p) for s, p in paths["hard"].items()])
        for e in weak["errors"] + hard["errors"]:
            failures.append("engine error: " + e)
        section("Weak configuration — expected detections")
        rows = []
        for srv, expect in _DEMO_EXPECT.items():
            got = {f["rule"] for f in weak["findings"] if f["server"] == srv}
            for rid in expect:
                hit = rid in got
                rows.append([color(srv, C.CYAN), color(rid, C.MAGENTA), RULES[rid].title,
                             color("detected", C.GREEN) if hit else color("MISSED", C.RED + C.BOLD)])
                if not hit:
                    failures.append(srv + ": expected " + rid + " (" + RULES[rid].title + ") not detected")
        table(["Server", "Rule", "Check", "Result"], rows, max_col=50)
        print()
        info(f"Weak set: {len(weak['findings'])} findings, score {weak['score']}/100, grade {weak['grade']}")
        section("Hardened configuration — must have no medium+ findings")
        bad = filter_findings(hard["findings"], "medium")
        for t in hard["targets"]:
            n_bad = len([f for f in bad if f["file"] in t["files"]])
            mark = color("clean", C.GREEN) if n_bad == 0 else color(str(n_bad) + " issue(s)", C.RED)
            print("  │ " + color(t["server"], C.CYAN).ljust(18) + " grade " +
                  color(t["grade"], grade_color(t["grade"])) + f" ({t['score']})  " + mark)
        for f in bad:
            failures.append("hardened " + f["server"] + ": unexpected " + f["rule"] + " " + f["severity"] +
                            " at " + os.path.basename(f["file"]) + ":" + str(f["line"]) + " — " + f["detail"])
        if verbose and bad:
            render_findings(bad, verbose=False)
        if weak["score"] >= hard["score"]:
            failures.append("weak set scored >= hardened set")
        # export round-trip sanity
        for fmt in _EXPORTERS:
            out = export_report(weak, weak["findings"], fmt)
            if not out or (fmt in ("json", "sarif") and not json.loads(out)):
                failures.append("export " + fmt + " produced no output")
        sarif = json.loads(export_report(weak, weak["findings"], "sarif"))
        if len(sarif["runs"][0]["results"]) != len(weak["findings"]):
            failures.append("SARIF result count mismatch")
    except Exception as e:
        failures.append("demo crashed: " + e.__class__.__name__ + ": " + str(e))
        if verbose:
            traceback.print_exc()
    finally:
        shutil.rmtree(base, ignore_errors=True)
        if not os.path.exists(base):
            info("Temporary files removed.")
    print()
    if failures:
        for f in failures:
            err(f)
        err(f"Self-test FAILED ({len(failures)} problem(s)).")
        return 3
    ok("Self-test passed — all expected weaknesses detected, hardened set clean.")
    return 0
