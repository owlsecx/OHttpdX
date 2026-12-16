from __future__ import annotations

import os
from typing import List, Tuple

from .config_tree_model import ConfigModel, Node, PathMapper, _expand_glob, _read_text

# ═══════════════════════════════════════════════════════════════
# NGINX PARSER
# ═══════════════════════════════════════════════════════════════

def nginx_tokenize(text: str) -> List[Tuple[str, int, bool]]:
    """
    Tokenize nginx syntax.  Returns (token, line, quoted) triples;
    '{', '}' and ';' are emitted as their own unquoted tokens.
    """
    toks: List[Tuple[str, int, bool]] = []
    i, n, line = 0, len(text), 1
    buf = ""
    buf_line = 1
    while i < n:
        ch = text[i]
        if ch == "\n":
            line += 1
        if ch == "#" and not buf:
            while i < n and text[i] != "\n":
                i += 1
            continue
        if ch in ('"', "'") and not buf:
            q = ch
            start_line = line
            i += 1
            val = ""
            while i < n and text[i] != q:
                if text[i] == "\\" and i + 1 < n:
                    nxt = text[i + 1]
                    val += nxt if nxt in (q, "\\") else "\\" + nxt
                    i += 2
                    continue
                if text[i] == "\n":
                    line += 1
                val += text[i]
                i += 1
            toks.append((val, start_line, True))
            i += 1
            continue
        if ch.isspace():
            if buf:
                toks.append((buf, buf_line, False)); buf = ""
            i += 1
            continue
        if ch in "{};":
            if (ch == "{" and buf.endswith("$")) or (ch == "}" and buf.count("${") > buf.count("}")):
                buf += ch; i += 1; continue
            if buf:
                toks.append((buf, buf_line, False)); buf = ""
            toks.append((ch, line, False))
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            if not buf:
                buf_line = line
            buf += text[i:i + 2]
            i += 2
            continue
        if not buf:
            buf_line = line
        buf += ch
        i += 1
    if buf:
        toks.append((buf, buf_line, False))
    return toks

class NginxParser:
    def __init__(self, mapper: PathMapper, follow_includes: bool = True,
                 max_depth: int = 12) -> None:
        self.mapper = mapper
        self.follow = follow_includes
        self.max_depth = max_depth
        self.seen_stack: List[str] = []

    def parse(self, main_file: str) -> ConfigModel:
        model = ConfigModel("nginx", main_file, self.mapper)
        model.server_root = os.path.dirname(os.path.abspath(main_file))
        self._parse_file(main_file, model.root, model, 0)
        model.is_main = bool(model.root.first("http") or model.root.first("events"))
        return model

    def _parse_file(self, path: str, parent: Node, model: ConfigModel, depth: int) -> None:
        real = os.path.realpath(path)
        if real in self.seen_stack:
            model.add_warning(f"include cycle skipped: {path}")
            return
        if depth > self.max_depth:
            model.add_warning(f"include depth limit reached at {path}")
            return
        try:
            text = _read_text(path)
        except OSError as e:
            model.add_warning(f"cannot read {path}: {e.strerror or e}")
            return
        if path not in model.files:
            model.files.append(path)
        self.seen_stack.append(real)
        try:
            self._build(nginx_tokenize(text), path, parent, model, depth)
        finally:
            self.seen_stack.pop()

    def _build(self, toks: List[Tuple[str, int, bool]], path: str, parent: Node,
               model: ConfigModel, depth: int) -> None:
        stack: List[Node] = [parent]
        words: List[Tuple[str, int, bool]] = []
        for tok, line, quoted in toks:
            if not quoted and tok == ";":
                if words:
                    node = Node(words[0][0], [w[0] for w in words[1:]], path, words[0][1])
                    stack[-1].add(node)
                    if node.key == "include" and self.follow and node.args:
                        self._include(node, stack[-1], model, depth, path)
                words = []
            elif not quoted and tok == "{":
                if not words:
                    model.add_warning(f"{path}:{line}: block without a name")
                    words = [("#anon", line, False)]
                node = Node(words[0][0], [w[0] for w in words[1:]], path, words[0][1], block=True)
                stack[-1].add(node)
                stack.append(node)
                words = []
            elif not quoted and tok == "}":
                if words:
                    model.add_warning(f"{path}:{line}: directive '{words[0][0]}' missing ';'")
                    words = []
                if len(stack) > 1:
                    stack.pop()
                else:
                    model.add_warning(f"{path}:{line}: unexpected '}}'")
            else:
                words.append((tok, line, quoted))
        if words:
            model.add_warning(f"{path}: trailing tokens without ';' ({words[0][0]})")
        if len(stack) > 1:
            model.add_warning(f"{path}: unclosed block '{stack[-1].name}'")

    def _include(self, node: Node, parent: Node, model: ConfigModel, depth: int,
                 cur_file: str) -> None:
        target = node.args[0]
        host = self.mapper.to_host(target, model.server_root)
        matches = _expand_glob(host)
        if not matches and not any(ch in host for ch in "*?["):
            model.add_warning(f"{cur_file}:{node.line}: include not found: {target}")
        for m in matches:
            self._parse_file(m, parent, model, depth + 1)
