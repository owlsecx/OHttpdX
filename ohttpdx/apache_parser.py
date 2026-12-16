from __future__ import annotations

import os
import re
import shlex
from typing import List, Tuple

from .config_tree_model import ConfigModel, Node, PathMapper, _expand_glob, _read_text, _unquote

# ═══════════════════════════════════════════════════════════════
# APACHE PARSER
# ═══════════════════════════════════════════════════════════════

_AP_SECTION_OPEN  = re.compile(r"^<\s*([A-Za-z][A-Za-z0-9_]*)\s*(.*?)\s*>\s*$")
_AP_SECTION_CLOSE = re.compile(r"^<\s*/\s*([A-Za-z][A-Za-z0-9_]*)\s*>\s*$")

def apache_split_args(s: str) -> List[str]:
    """Split Apache directive arguments honouring double/single quotes."""
    try:
        lex = shlex.shlex(s, posix=True)
        lex.whitespace_split = True
        lex.commenters = ""
        lex.escape = ""
        return list(lex)
    except ValueError:  # unbalanced quote: fall back to whitespace split
        return [_unquote(t) for t in s.split()]

def _apache_logical_lines(text: str) -> List[Tuple[int, str]]:
    """Join backslash-continued lines; drop comments and blanks."""
    out: List[Tuple[int, str]] = []
    pending = ""
    start = 0
    for no, raw in enumerate(text.splitlines(), 1):
        line = raw.rstrip("\r\n")
        if not pending:
            start = no
        if line.rstrip().endswith("\\"):
            pending += line.rstrip()[:-1] + " "
            continue
        full = (pending + line).strip()
        pending = ""
        if not full or full.startswith("#"):
            continue
        out.append((start, full))
    if pending.strip():
        out.append((start, pending.strip()))
    return out

class ApacheParser:
    def __init__(self, mapper: PathMapper, follow_includes: bool = True,
                 max_depth: int = 12) -> None:
        self.mapper = mapper
        self.follow = follow_includes
        self.max_depth = max_depth
        self.seen: set = set()

    def parse(self, main_file: str) -> ConfigModel:
        model = ConfigModel("apache", main_file, self.mapper)
        model.server_root = os.path.dirname(os.path.abspath(main_file))
        self._parse_file(main_file, model.root, model, 0)
        keys = {n.key for n in model.root.walk()}
        model.is_main = bool(keys & {"serverroot", "loadmodule", "listen", "mutex", "pidfile"})
        return model

    def _parse_file(self, path: str, parent: Node, model: ConfigModel, depth: int) -> None:
        real = os.path.realpath(path)
        if real in self.seen:
            model.add_warning(f"include cycle skipped: {path}")
            return
        if depth > self.max_depth:
            model.add_warning(f"include depth limit reached at {path}")
            return
        self.seen.add(real)
        try:
            text = _read_text(path)
        except OSError as e:
            model.add_warning(f"cannot read {path}: {e.strerror or e}")
            return
        model.files.append(path)
        stack: List[Node] = [parent]
        for lineno, line in _apache_logical_lines(text):
            m_close = _AP_SECTION_CLOSE.match(line)
            if m_close:
                name = m_close.group(1).lower()
                if len(stack) > 1 and stack[-1].key == name:
                    stack.pop()
                else:
                    # tolerate mismatched close: unwind to matching section
                    for idx in range(len(stack) - 1, 0, -1):
                        if stack[idx].key == name:
                            del stack[idx:]
                            break
                    else:
                        model.add_warning(f"{path}:{lineno}: unmatched </{m_close.group(1)}>")
                continue
            m_open = _AP_SECTION_OPEN.match(line)
            if m_open:
                node = Node(m_open.group(1), apache_split_args(m_open.group(2)), path,
                            lineno, block=True, fold=True)
                stack[-1].add(node)
                stack.append(node)
                continue
            parts = line.split(None, 1)
            name = parts[0]
            args = apache_split_args(parts[1]) if len(parts) > 1 else []
            node = Node(name, args, path, lineno, fold=True)
            stack[-1].add(node)
            if node.key == "serverroot" and args:
                model.server_root = self.mapper.to_host(args[0], os.path.dirname(path))
            if node.key in ("include", "includeoptional") and self.follow and args:
                self._include(node, args[0], stack[-1], model, depth, path)
        if len(stack) > 1:
            model.add_warning(f"{path}: unclosed section <{stack[-1].name}>")

    def _include(self, node: Node, target: str, parent: Node, model: ConfigModel,
                 depth: int, cur_file: str) -> None:
        if "${" in target:
            target = target.replace("${APACHE_CONFDIR}", model.server_root)
        host = self.mapper.to_host(target, model.server_root)
        matches = _expand_glob(host)
        if not matches:
            if node.key == "include" and not any(ch in host for ch in "*?["):
                model.add_warning(f"{cur_file}:{node.line}: Include target not found: {target}")
            return
        for m in matches:
            self._parse_file(m, parent, model, depth + 1)
