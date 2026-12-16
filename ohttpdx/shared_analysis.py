from __future__ import annotations

import os
import re
import stat
from typing import Any, Dict, Iterable, List, Optional, Tuple

from .config_tree_model import ConfigModel, Node, _unquote
from .rule_registry import finding, finding_key

# ═══════════════════════════════════════════════════════════════
# SHARED ANALYSIS HELPERS
# ═══════════════════════════════════════════════════════════════

# Paths that must never be a document root
_ROOT_FORBIDDEN_EXACT = {"/", "/etc", "/root", "/home", "/usr", "/var", "/bin", "/sbin",
                         "/lib", "/boot", "/opt", "/srv", "/proc", "/sys", "/dev", "/run",
                         "/tmp", "/var/lib", "/var/log"}
_ROOT_FORBIDDEN_TREE = ("/etc", "/root", "/proc", "/sys", "/dev", "/boot",
                        "/var/log", "/var/lib", "/var/backups", "/var/spool",
                        "/run", "/usr/bin", "/usr/sbin", "/bin", "/sbin")

# Alias targets that are sensitive (equal or below)
_ALIAS_SENSITIVE_TREE = ("/etc", "/root", "/proc", "/sys", "/dev", "/boot", "/var/log",
                         "/var/lib", "/var/backups", "/var/spool", "/var/mail",
                         "/run", "/usr/bin", "/usr/sbin", "/bin", "/sbin", "/lib")
_ALIAS_SENSITIVE_EXACT = {"/", "/home", "/usr", "/var", "/opt", "/srv", "/tmp", "/mnt", "/media"}

def _norm_cfg_path(p: str) -> str:
    p = _unquote(p.strip())
    if not p.startswith("/"):
        return p
    q = os.path.normpath(p)
    return "/" if q in ("", "//") else q

def _under(p: str, tree: Iterable[str]) -> Optional[str]:
    for t in tree:
        if p == t or p.startswith(t + "/"):
            return t
    return None

def sensitive_root(path: str) -> Optional[str]:
    """Return a reason if `path` (as written in config) is a dangerous docroot."""
    p = _norm_cfg_path(path)
    if not p.startswith("/"):
        return None
    if p in _ROOT_FORBIDDEN_EXACT:
        return p
    hit = _under(p, _ROOT_FORBIDDEN_TREE)
    if hit:
        return hit
    if re.match(r"^/home/[^/]+/?$", p) or "/.ssh" in p:
        return p
    return None

def sensitive_alias(path: str) -> Optional[str]:
    p = _norm_cfg_path(path)
    if not p.startswith("/"):
        return None
    if p in _ALIAS_SENSITIVE_EXACT:
        return p
    hit = _under(p, _ALIAS_SENSITIVE_TREE)
    if hit:
        return hit
    if re.match(r"^/home/[^/]+/?$", p) or "/.ssh" in p or "/.gnupg" in p:
        return p
    return None

_WEAK_PROTOCOLS = ("sslv2", "sslv3", "tlsv1", "tlsv1.0", "tlsv1.1")
_PROTO_CANON = {"sslv2": "SSLv2", "sslv3": "SSLv3", "tlsv1": "TLSv1", "tlsv1.0": "TLSv1",
                "tlsv1.1": "TLSv1.1", "tlsv1.2": "TLSv1.2", "tlsv1.3": "TLSv1.3"}

def apache_ssl_protocols(args: List[str]) -> List[str]:
    """
    Evaluate an Apache SSLProtocol argument list into the enabled set.
    'all' = SSLv3 TLSv1 TLSv1.1 TLSv1.2 TLSv1.3 (SSLv3 only if the
    OpenSSL build still has it — we report it conservatively).
    """
    full = ["SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"]
    enabled: List[str] = []
    for i, tok in enumerate(args):
        t = tok.strip()
        if not t:
            continue
        sign = ""
        if t[0] in "+-":
            sign, t = t[0], t[1:]
        low = t.lower()
        names = full if low == "all" else ([_PROTO_CANON[low]] if low in _PROTO_CANON else [])
        if not names:
            continue
        if sign == "-":
            enabled = [p for p in enabled if p not in names]
        elif sign == "+":
            enabled += [p for p in names if p not in enabled]
        else:
            if i == 0:
                enabled = list(names)
            else:
                enabled += [p for p in names if p not in enabled]
    return enabled

def weak_protocols(names: Iterable[str]) -> List[str]:
    out = []
    for n in names:
        low = n.lower().replace("tls1.", "tlsv1.").replace("tls1", "tlsv1")
        if low in _WEAK_PROTOCOLS:
            canon = _PROTO_CANON.get(low, n)
            if canon not in out:
                out.append(canon)
    return out

_WEAK_CIPHER_PAT = re.compile(
    r"(^|[^A-Za-z0-9])(RC4|DES|3DES|DES-CBC3|NULL|eNULL|aNULL|EXPORT|EXP|ADH|AECDH|MD5|"
    r"LOW|IDEA|SEED|RC2)([^A-Za-z0-9]|$)", re.I)

def weak_cipher_tokens(spec: str) -> List[str]:
    """Return enabled (non-negated) cipher tokens that are weak."""
    out: List[str] = []
    s = _unquote(spec.strip())
    tokens = re.split(r"[:,\s]+", s)
    negated = {t[1:].upper() for t in tokens if t[:1] in ("!", "-")}
    for t in tokens:
        if not t or t[:1] in ("!", "-"):
            continue
        tt = t.lstrip("+")
        up = tt.upper()
        if up in ("ALL", "COMPLEMENTOFALL", "COMPLEMENTOFDEFAULT"):
            if not {"ANULL", "ENULL"} <= negated and "NULL" not in negated:
                out.append(tt)
            continue
        if up in negated:
            continue
        if _WEAK_CIPHER_PAT.search(tt) and "CHACHA" not in up:
            # 'DES' inside names like ECDHE-RSA-AES… never matches thanks to
            # the token boundaries; only genuine weak primitives remain
            out.append(tt)
    seen: List[str] = []
    for t in out:
        if t not in seen:
            seen.append(t)
    return seen

def hsts_max_age(value: str) -> Optional[int]:
    m = re.search(r"max-age\s*=\s*\"?(\d+)", value or "", re.I)
    return int(m.group(1)) if m else None

def parse_size(v: str) -> Optional[int]:
    """'10m' / '1G' / '512k' / '1048576' / '10MB' → bytes."""
    m = re.match(r"^\s*(\d+(?:\.\d+)?)\s*([kKmMgGtT]?)([iI]?[bB])?\s*$", _unquote(v or ""))
    if not m:
        return None
    mult = {"": 1, "k": 1024, "m": 1024 ** 2, "g": 1024 ** 3, "t": 1024 ** 4}[m.group(2).lower()]
    return int(float(m.group(1)) * mult)

def parse_seconds(v: str) -> Optional[int]:
    """nginx time units: '60', '60s', '5m', '1h', '1m30s'."""
    s = _unquote(v or "").strip()
    if s.isdigit():
        return int(s)
    total = 0
    matched = False
    for num, unit in re.findall(r"(\d+)\s*(ms|s|m|h|d)", s):
        matched = True
        total += int(num) * {"ms": 0, "s": 1, "m": 60, "h": 3600, "d": 86400}[unit]
    return total if matched else None

def human_size(n: int) -> str:
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if n < 1024 or unit == "TiB":
            return (f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}")
        n = n / 1024.0  # type: ignore[assignment]
    return str(n)

def file_perm_issue(host_path: str) -> Tuple[str, str]:
    """
    Inspect a password file.  Returns (status, text) where status is
    'world' (others can read), 'missing', 'ok' or 'error'.
    """
    try:
        st = os.stat(host_path)
    except FileNotFoundError:
        return "missing", "file not found"
    except OSError as e:
        return "error", str(e.strerror or e)
    mode = stat.S_IMODE(st.st_mode)
    txt = "mode " + oct(mode)[2:].rjust(4, "0")
    if mode & stat.S_IROTH:
        return "world", txt + " (world-readable)"
    if mode & stat.S_IWOTH or mode & stat.S_IWGRP:
        return "world", txt + " (group/world-writable)"
    return "ok", txt

class Collector:
    """Accumulates findings for one model with de-duplication."""

    def __init__(self, model: ConfigModel) -> None:
        self.model = model
        self.items: List[Dict[str, Any]] = []
        self._keys: set = set()

    def add(self, rid: str, node: Optional[Node] = None, evidence: str = "",
            detail: str = "", severity: str = "", fix: str = "",
            file: str = "", line: int = 0, context: str = "") -> None:
        if node is not None:
            file = file or node.file
            line = line or node.line
            context = context or node.context()
            evidence = evidence or node.text()
        file = file or self.model.main_file
        f = finding(rid, self.model.server, evidence=evidence[:240], file=file,
                    line=line, context=context, detail=detail, severity=severity, fix=fix)
        k = finding_key(f)
        if k in self._keys:
            return
        self._keys.add(k)
        f["id"] = k
        self.items.append(f)
