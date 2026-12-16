from __future__ import annotations

import glob
import os
from typing import Any, Dict, Iterable, List, Optional

# ═══════════════════════════════════════════════════════════════
# CONFIGURATION TREE MODEL
# ═══════════════════════════════════════════════════════════════

class Node:
    """
    One directive or block in a parsed server configuration.

    `name` keeps the original spelling; `key` is the lookup key
    (lower-cased for Apache, verbatim for nginx/Caddy which are
    case-sensitive).  Blocks carry `children`.
    """

    __slots__ = ("name", "key", "args", "file", "line", "children",
                 "parent", "block")

    def __init__(self, name: str, args: Optional[List[str]] = None, file: str = "",
                 line: int = 0, block: bool = False, fold: bool = False) -> None:
        self.name = name
        self.key = name.lower() if fold else name
        self.args: List[str] = list(args or [])
        self.file = file
        self.line = int(line)
        self.children: List["Node"] = []
        self.parent: Optional["Node"] = None
        self.block = block

    # ── tree helpers ──────────────────────────────────────────
    def add(self, child: "Node") -> "Node":
        child.parent = self
        self.children.append(child)
        return child

    def find(self, key: str) -> List["Node"]:
        """Direct children matching key."""
        return [c for c in self.children if c.key == key]

    def first(self, key: str) -> Optional["Node"]:
        for c in self.children:
            if c.key == key:
                return c
        return None

    def last(self, key: str) -> Optional["Node"]:
        for c in reversed(self.children):
            if c.key == key:
                return c
        return None

    def walk(self) -> Iterable["Node"]:
        for c in self.children:
            yield c
            if c.children:
                yield from c.walk()

    def find_all(self, key: str) -> List["Node"]:
        return [n for n in self.walk() if n.key == key]

    def ancestors(self) -> List["Node"]:
        out: List[Node] = []
        p = self.parent
        while p is not None:
            out.append(p)
            p = p.parent
        return out

    def enclosing(self, key: str) -> Optional["Node"]:
        for a in self.ancestors():
            if a.key == key:
                return a
        return None

    def arg(self, i: int = 0, default: str = "") -> str:
        return self.args[i] if len(self.args) > i else default

    def argline(self) -> str:
        return " ".join(self.args)

    def text(self) -> str:
        s = self.name + (" " + self.argline() if self.args else "")
        return s.strip()

    def context(self) -> str:
        """Human readable context path, e.g. 'http > server[example.com] > location /'."""
        parts: List[str] = []
        for a in reversed(self.ancestors()):
            if a.name in ("#root", "#file"):
                continue
            label = {"#site": "site", "#global": "global options",
                     "#snippet": "snippet"}.get(a.name, a.name)
            if a.args:
                label += " " + " ".join(a.args)[:48]
            parts.append(label)
        return " > ".join(parts)


class ParseError(Exception):
    """Unrecoverable problem reading a configuration file."""

class PathMapper:
    """
    Maps paths written inside configuration files onto the
    filesystem being audited.  With root='/' this is the identity;
    with root='/mnt/image' an absolute '/etc/nginx/x.conf' becomes
    '/mnt/image/etc/nginx/x.conf' (chroot-style rebasing).
    """

    def __init__(self, root: str = "") -> None:
        r = os.path.abspath(os.path.expanduser(root)) if root else ""
        self.root = "" if r in ("", "/") else r

    def to_host(self, path: str, base: str = "") -> str:
        if not path:
            return path
        p = os.path.expanduser(path)
        if not os.path.isabs(p):
            p = os.path.join(base or os.getcwd(), p)
        p = os.path.normpath(p)
        if self.root and not (p == self.root or p.startswith(self.root + os.sep)):
            p = os.path.join(self.root, p.lstrip(os.sep))
        return p


class ConfigModel:
    """Parsed configuration for one server product."""

    def __init__(self, server: str, main_file: str, mapper: PathMapper) -> None:
        self.server = server
        self.main_file = main_file
        self.mapper = mapper
        self.root = Node("#root", file=main_file, block=True)
        self.files: List[str] = []
        self.warnings: List[str] = []
        self.is_main = False
        self.server_root = os.path.dirname(main_file)

    def add_warning(self, msg: str) -> None:
        if msg not in self.warnings:
            self.warnings.append(msg)

    def directive_count(self) -> int:
        return sum(1 for _ in self.root.walk())

    def summary(self) -> Dict[str, Any]:
        return {
            "server": self.server, "main_file": self.main_file,
            "files": list(self.files), "directives": self.directive_count(),
            "is_main": self.is_main, "warnings": list(self.warnings),
        }

def _read_text(path: str) -> str:
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        return f.read()

def _expand_glob(pattern: str) -> List[str]:
    if any(ch in pattern for ch in "*?["):
        return sorted(p for p in glob.glob(pattern) if os.path.isfile(p))
    if os.path.isdir(pattern):
        # Apache: Include of a directory reads every file in it
        return sorted(os.path.join(pattern, n) for n in os.listdir(pattern)
                      if os.path.isfile(os.path.join(pattern, n)))
    return [pattern] if os.path.isfile(pattern) else []

def _unquote(tok: str) -> str:
    if len(tok) >= 2 and tok[0] == tok[-1] and tok[0] in ("'", '"'):
        return tok[1:-1]
    return tok
