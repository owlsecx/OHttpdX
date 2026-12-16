from __future__ import annotations

import os
from typing import Dict, List, Optional

from .config_tree_model import ConfigModel, Node, PathMapper, _expand_glob, _read_text

# ═══════════════════════════════════════════════════════════════
# CADDY PARSER
# ═══════════════════════════════════════════════════════════════

def caddy_split_line(line: str) -> List[str]:
    """Split one Caddyfile line: quotes, backticks, and '#' comments."""
    out: List[str] = []
    buf = ""
    quote = ""
    i = 0
    while i < len(line):
        ch = line[i]
        if quote:
            if ch == "\\" and quote == '"' and i + 1 < len(line):
                buf += line[i + 1]; i += 2; continue
            if ch == quote:
                quote = ""
                out.append(buf); buf = ""
            else:
                buf += ch
            i += 1
            continue
        if ch in ('"', "`") and not buf:
            quote = ch
        elif ch == "#" and not buf:
            break
        elif ch.isspace():
            if buf:
                out.append(buf); buf = ""
        else:
            buf += ch
        i += 1
    if buf or quote:
        out.append(buf)
    return out

class CaddyParser:
    def __init__(self, mapper: PathMapper, follow_includes: bool = True,
                 max_depth: int = 12) -> None:
        self.mapper = mapper
        self.follow = follow_includes
        self.max_depth = max_depth
        self.snippets: Dict[str, Node] = {}
        self.seen_stack: List[str] = []

    def parse(self, main_file: str) -> ConfigModel:
        model = ConfigModel("caddy", main_file, self.mapper)
        model.server_root = os.path.dirname(os.path.abspath(main_file))
        self._parse_file(main_file, model.root, model, 0, top=True)
        model.is_main = True
        return model

    def _parse_file(self, path: str, parent: Node, model: ConfigModel, depth: int,
                    top: bool = False) -> None:
        real = os.path.realpath(path)
        if real in self.seen_stack or depth > self.max_depth:
            model.add_warning(f"import skipped (cycle/depth): {path}")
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
            self._build(text, path, parent, model, depth, top)
        finally:
            self.seen_stack.pop()

    def _build(self, text: str, path: str, parent: Node, model: ConfigModel,
               depth: int, top: bool) -> None:
        stack: List[Node] = [parent]
        bare_site: Optional[Node] = None
        first_stmt = True
        for lineno, raw in enumerate(text.splitlines(), 1):
            toks = caddy_split_line(raw.strip())
            if not toks:
                continue
            # a line may close one block and nothing else
            while toks and toks[0] == "}":
                if bare_site is None and len(stack) > 1:
                    stack.pop()
                elif bare_site is not None and len(stack) > 2:
                    stack.pop()
                else:
                    model.add_warning(f"{path}:{lineno}: unexpected '}}'")
                toks = toks[1:]
            if not toks:
                continue
            opens = toks[-1] == "{"
            if opens:
                toks = toks[:-1]
            cur = stack[-1]
            at_top = cur is parent and top and bare_site is None
            if at_top and opens and not toks and first_stmt:
                node = Node("#global", [], path, lineno, block=True)
                cur.add(node); stack.append(node)
                first_stmt = False
                continue
            first_stmt = False
            if at_top and opens:
                name = toks[0]
                if name.startswith("(") and name.endswith(")"):
                    node = Node("#snippet", [name[1:-1]], path, lineno, block=True)
                    self.snippets[name[1:-1]] = node
                else:
                    addrs = [t.rstrip(",") for t in toks]
                    node = Node("#site", addrs, path, lineno, block=True)
                cur.add(node); stack.append(node)
                continue
            if at_top and not opens and toks[0] != "import":
                # single-site Caddyfile without braces: first line is the address
                bare_site = Node("#site", [t.rstrip(",") for t in toks], path, lineno, block=True)
                cur.add(bare_site); stack.append(bare_site)
                continue
            node = Node(toks[0], toks[1:], path, lineno, block=opens)
            cur.add(node)
            if opens:
                stack.append(node)
            elif node.key == "import" and node.args and self.follow:
                self._import(node, cur, model, depth, path)
        limit = 2 if bare_site is not None else 1
        if len(stack) > limit:
            model.add_warning(f"{path}: unclosed block '{stack[-1].name}'")

    def _import(self, node: Node, parent: Node, model: ConfigModel, depth: int,
                cur_file: str) -> None:
        target = node.args[0]
        snip = self.snippets.get(target)
        if snip is not None:
            for c in snip.children:
                parent.add(_clone(c, node.args[1:]))
            return
        host = self.mapper.to_host(target, os.path.dirname(cur_file))
        matches = _expand_glob(host)
        if not matches:
            model.add_warning(f"{cur_file}:{node.line}: import not found: {target}")
        for m in matches:
            self._parse_file(m, parent, model, depth + 1, top=parent.name == "#root")

def _clone(n: Node, import_args: List[str]) -> Node:
    """Deep copy a snippet node, substituting {args[N]} placeholders."""
    def sub(a: str) -> str:
        for i, v in enumerate(import_args):
            a = a.replace("{args[" + str(i) + "]}", v).replace("{args." + str(i) + "}", v)
        return a
    c = Node(n.name, [sub(a) for a in n.args], n.file, n.line, block=n.block)
    for ch in n.children:
        c.add(_clone(ch, import_args))
    return c
