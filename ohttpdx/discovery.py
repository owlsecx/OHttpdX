from __future__ import annotations

import os
import re
from typing import Dict, List

from .apache_parser import ApacheParser
from .caddy_parser import CaddyParser
from .config import CONFIG
from .config_tree_model import ConfigModel, ParseError, PathMapper, _read_text
from .nginx_parser import NginxParser

# ═══════════════════════════════════════════════════════════════
# DISCOVERY
# ═══════════════════════════════════════════════════════════════

_APACHE_MAINS = [
    "etc/apache2/apache2.conf", "etc/httpd/conf/httpd.conf", "etc/httpd/httpd.conf",
    "usr/local/apache2/conf/httpd.conf", "usr/local/etc/apache24/httpd.conf",
    "opt/lampp/etc/httpd.conf", "etc/apache/httpd.conf",
]
_NGINX_MAINS = [
    "etc/nginx/nginx.conf", "usr/local/nginx/conf/nginx.conf",
    "usr/local/etc/nginx/nginx.conf", "opt/nginx/conf/nginx.conf",
]
_CADDY_MAINS = ["etc/caddy/Caddyfile", "usr/local/etc/caddy/Caddyfile", "srv/Caddyfile"]

_NAME_HINTS: Dict[str, str] = {
    "httpd.conf": "apache", "apache2.conf": "apache", "apache.conf": "apache",
    "nginx.conf": "nginx", "caddyfile": "caddy",
}

def guess_server(path: str) -> str:
    """Best-effort detection of the product a config file belongs to."""
    base = os.path.basename(path).lower()
    if base in _NAME_HINTS:
        return _NAME_HINTS[base]
    if base.endswith(".caddyfile") or base.startswith("caddyfile"):
        return "caddy"
    low = path.lower()
    try:
        head = _read_text(path)[:20000]
    except OSError:
        head = ""
    if "/nginx/" in low or re.search(r"^\s*(server|location|http)\s*\{", head, re.M) \
            or re.search(r"^\s*(listen|server_name|proxy_pass|fastcgi_pass)\s+[^;]*;", head, re.M):
        return "nginx"
    if "/apache" in low or "/httpd" in low or re.search(r"^\s*<\s*(VirtualHost|Directory|IfModule)", head, re.M | re.I) \
            or re.search(r"^\s*(DocumentRoot|ServerName|LoadModule)\s", head, re.M | re.I):
        return "apache"
    if re.search(r"^\s*(reverse_proxy|file_server|php_fastcgi|encode)\b", head, re.M):
        return "caddy"
    return ""

def discover(root: str, max_depth: int = 6) -> Dict[str, List[str]]:
    """
    Find main configuration files under `root` (live system, mounted
    image or container rootfs).  Falls back to a bounded tree walk.
    """
    root = os.path.abspath(os.path.expanduser(root or "/"))
    found: Dict[str, List[str]] = {"apache": [], "nginx": [], "caddy": []}
    for srv, cands in (("apache", _APACHE_MAINS), ("nginx", _NGINX_MAINS), ("caddy", _CADDY_MAINS)):
        for rel in cands:
            p = os.path.join(root, rel)
            if os.path.isfile(p) and p not in found[srv]:
                found[srv].append(p)
    if any(found.values()):
        return found
    skip = {"proc", "sys", "dev", "run", "node_modules", ".git", "__pycache__"}
    base_depth = root.rstrip(os.sep).count(os.sep)
    for dirpath, dirnames, filenames in os.walk(root):
        if dirpath.count(os.sep) - base_depth >= max_depth:
            dirnames[:] = []
        dirnames[:] = [d for d in dirnames if d not in skip]
        for fn in filenames:
            lf = fn.lower()
            srv = _NAME_HINTS.get(lf, "")
            if not srv and (lf.endswith(".caddyfile")):
                srv = "caddy"
            if srv:
                found[srv].append(os.path.join(dirpath, fn))
    for srv in found:
        found[srv] = sorted(set(found[srv]))
    return found

def parse_config(server: str, path: str, root: str = "") -> ConfigModel:
    mapper = PathMapper(root)
    follow = bool(CONFIG.get("follow_includes", True))
    depth = int(CONFIG.get("max_include_depth", 12))
    if server == "apache":
        return ApacheParser(mapper, follow, depth).parse(path)
    if server == "nginx":
        return NginxParser(mapper, follow, depth).parse(path)
    if server == "caddy":
        return CaddyParser(mapper, follow, depth).parse(path)
    raise ParseError(f"unknown server type '{server}'")
