"""The files an interpreter's inline program opens for writing.

`python3 -c PROG`, `node -e PROG`, `perl -e PROG` and `ruby -e PROG` bring their program in the command. A file
such a program writes is written by the call as much as a redirect target is, so the path rules (self-modification,
guardrail, credential files) read it the same way. Only a file named by a string written in the program counts, and
only through a call that writes: `open(p, "w")`, `Path(p).write_text(...)`, a copy or move onto it. Reading a file
(`json.load(open(p))`) or naming one in a string writes nothing.
"""

from __future__ import annotations

import ast
import re

__all__ = ["inline_written_paths"]

#: `open` modes that write: write, append, exclusive create, update.
_WRITE_MODE = re.compile(r"[wax+]")
#: Python calls whose last positional argument is the file they write (a copy or move onto it).
_PY_DESTINATION_CALLS = frozenset(
    {
        "shutil.copy",
        "shutil.copy2",
        "shutil.copyfile",
        "shutil.move",
        "os.replace",
        "os.rename",
        "copy",
        "copy2",
        "copyfile",
        "move",
    }
)
#: Python `open` functions: the file is the first argument, the mode the second (or `mode=`).
_PY_OPEN = frozenset({"open", "io.open", "codecs.open", "os.fdopen"})
#: Path methods that write the receiver.
_PY_PATH_WRITES = frozenset({"write_text", "write_bytes"})
#: Path constructors whose first argument is the path.
_PY_PATHS = frozenset({"Path", "pathlib.Path", "PosixPath", "pathlib.PosixPath", "PurePath"})
#: Path methods that return the same file (`Path(p).expanduser().write_text(...)`).
_PY_SAME_FILE = frozenset({"expanduser", "resolve", "absolute"})

_QUOTED = r"""(?P<q>['"`])(?P<path>[^'"`\n]+)(?P=q)"""
#: Node: `fs.writeFileSync(PATH, ...)` and its kin (with any receiver, or none), the file first.
_NODE_FIRST = re.compile(
    r"\b(?:writeFileSync|appendFileSync|writeFile|appendFile|createWriteStream)\s*\(\s*" + _QUOTED
)
#: Node copies and renames name the file they write second.
_NODE_SECOND = re.compile(
    r"""\b(?:copyFileSync|copyFile|renameSync|rename|cpSync|cp)\s*\(\s*(['"`])[^'"`\n]*\1\s*,\s*"""
    + _QUOTED
)
#: Perl: three-argument `open(FH, '>', PATH)` and two-argument `open(FH, '>PATH')` (`>`, `>>`, `+<`, `+>`).
_PERL_3 = re.compile(
    r"""\bopen\s*(?:\(\s*)?(?:my\s+)?[$\w]+\s*,\s*(['"])(?:\+?>>?|\+<)\1\s*,\s*""" + _QUOTED
)
_PERL_2 = re.compile(
    r"""\bopen\s*(?:\(\s*)?(?:my\s+)?[$\w]+\s*,\s*(['"])(?:\+?>>?|\+<)\s*(?P<path>[^'"\s][^'"\n]*)\1"""
)
#: Ruby: `File.write(PATH, ...)` and `File.open(PATH, "w")`.
_RUBY_WRITE = re.compile(r"\bFile\.(?:write|binwrite)\s*(?:\(\s*)?" + _QUOTED)
_RUBY_OPEN = re.compile(
    r"\bFile\.open\s*(?:\(\s*)?"
    + _QUOTED
    + r"""\s*,\s*(?P<m>['"])(?=[^'"\n]*[wa+])[^'"\n]*(?P=m)"""
)


def _dotted(node: ast.expr) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted(node.value)
        return f"{base}.{node.attr}" if base else None
    return None


class _Python:
    def __init__(self, tree: ast.Module) -> None:
        self.used: set[str] = set()
        # Every string a simple name is set to anywhere in the program: a write through the name writes one of them.
        self.names: dict[str, dict[str, None]] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign):
                targets, value = node.targets, node.value
            elif isinstance(node, (ast.AnnAssign, ast.NamedExpr)) and node.value is not None:
                targets, value = [node.target], node.value
            else:
                continue
            strings = self.strings(value, follow=False)
            for t in targets:
                if isinstance(t, ast.Name) and strings:
                    self.names.setdefault(t.id, {}).update(dict.fromkeys(strings))

    def strings(self, node: ast.expr | None, *, follow: bool = True) -> list[str]:
        """The paths an expression names: a string, a name set to strings, `os.path.expanduser(...)`,
        `os.path.join` of strings, or a `Path` of one."""
        if node is None:
            return []
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return [node.value]
        if isinstance(node, ast.Name) and follow:
            # Each name's strings are given once: a program writing through one name many times adds them once.
            if node.id in self.used:
                return []
            self.used.add(node.id)
            return list(self.names.get(node.id, ()))
        if isinstance(node, ast.Call):
            name = _dotted(node.func) or ""
            if name in ("os.path.expanduser", "expanduser", "os.path.abspath", "str", "os.fspath"):
                return self.strings(node.args[0] if node.args else None, follow=follow)
            if name in ("os.path.join", "posixpath.join") and node.args:
                parts = [self.strings(a, follow=follow) for a in node.args]
                if all(len(p) == 1 for p in parts):
                    return ["/".join(p[0].rstrip("/") for p in parts)]
                return []
            if name in _PY_PATHS:
                return self.strings(node.args[0] if node.args else None, follow=follow)
            if isinstance(node.func, ast.Attribute) and node.func.attr in _PY_SAME_FILE:
                return self.strings(node.func.value, follow=follow)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
            left, right = (
                self.strings(node.left, follow=follow),
                self.strings(node.right, follow=follow),
            )
            if len(left) == 1 and len(right) == 1:
                return [left[0].rstrip("/") + "/" + right[0]]
        return []

    def written(self, tree: ast.Module) -> list[str]:
        out: list[str] = []
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            name = _dotted(func) or ""
            if name in _PY_OPEN or (isinstance(func, ast.Attribute) and func.attr == "open"):
                path_arg: ast.expr | None
                if name in _PY_OPEN:
                    path_arg = node.args[0] if node.args else _keyword(node, "file")
                    mode = node.args[1] if len(node.args) > 1 else _keyword(node, "mode")
                else:
                    # `Path(p).open("w")`: the receiver is the file.
                    assert isinstance(func, ast.Attribute)
                    path_arg = func.value
                    mode = node.args[0] if node.args else _keyword(node, "mode")
                if (
                    isinstance(mode, ast.Constant)
                    and isinstance(mode.value, str)
                    and _WRITE_MODE.search(mode.value)
                ):
                    out.extend(self.strings(path_arg))
            elif isinstance(func, ast.Attribute) and func.attr in _PY_PATH_WRITES:
                out.extend(self.strings(func.value))
            elif name in _PY_DESTINATION_CALLS and len(node.args) >= 2:
                out.extend(self.strings(node.args[-1]))
        return out


def _keyword(call: ast.Call, name: str) -> ast.expr | None:
    return next((k.value for k in call.keywords if k.arg == name), None)


def _python(program: str) -> list[str]:
    try:
        tree = ast.parse(program)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return []
    try:
        reader = _Python(tree)
        return reader.written(tree)
    except RecursionError:
        return []


def _node(program: str) -> list[str]:
    return [m.group("path") for rx in (_NODE_FIRST, _NODE_SECOND) for m in rx.finditer(program)]


def _perl(program: str) -> list[str]:
    return [m.group("path") for rx in (_PERL_3, _PERL_2) for m in rx.finditer(program)]


def _ruby(program: str) -> list[str]:
    return [m.group("path") for rx in (_RUBY_WRITE, _RUBY_OPEN) for m in rx.finditer(program)]


_FAMILIES = {
    "python": _python,
    "python2": _python,
    "python3": _python,
    "node": _node,
    "deno": _node,
    "bun": _node,
    "perl": _perl,
    "ruby": _ruby,
}


def inline_written_paths(head: str, program: str) -> list[str]:
    """The files an inline `program` run by interpreter `head` opens for writing, as written in it."""
    family = _FAMILIES.get(head)
    if family is None:
        return []
    return list(dict.fromkeys(p for p in family(program) if p.strip()))
