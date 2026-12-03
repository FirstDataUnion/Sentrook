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
#: Calls that return the home folder.
_PY_HOME = frozenset({"Path.home", "pathlib.Path.home", "PosixPath.home"})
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


def _home_key(args: list[ast.expr]) -> bool:
    """The one argument is the string `HOME`: `os.environ['HOME']`, `os.getenv('HOME')`."""
    return len(args) == 1 and isinstance(args[0], ast.Constant) and args[0].value == "HOME"


def _dotted(node: ast.expr) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted(node.value)
        return f"{base}.{node.attr}" if base else None
    return None


class _Python:
    """Reads the program's statements in source order. A name holds the string it was last set to (`p = '…'`), or
    nothing once set to anything else, so a write through it names the file the name holds at that point."""

    def __init__(self) -> None:
        self.names: dict[str, str | None] = {}

    def path(self, node: ast.expr | None) -> str | None:
        """The path an expression names: a string, a name holding one, `os.path.expanduser(...)`, `os.path.join` or
        `/` or `.joinpath` of such paths, a `Path` of one, the home folder (`Path.home()`, `os.environ['HOME']`,
        `os.getenv('HOME')`, read as `~`), or strings joined with `+` (`'~/.curl' + 'rc'`)."""
        if node is None:
            return None
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value
        if isinstance(node, ast.Name):
            return self.names.get(node.id)
        if isinstance(node, ast.Call):
            name = _dotted(node.func) or ""
            if name in ("os.path.expanduser", "expanduser", "os.path.abspath", "str", "os.fspath"):
                return self.path(node.args[0] if node.args else None)
            if name in ("os.path.join", "posixpath.join") and node.args:
                parts = [self.path(a) for a in node.args]
                if all(p is not None for p in parts):
                    return "/".join(p.rstrip("/") for p in parts if p is not None)
                return None
            if name in _PY_PATHS:
                return self.path(node.args[0] if node.args else None)
            if name in _PY_HOME:
                return "~"
            if name in ("os.getenv", "os.environ.get", "getenv") and _home_key(node.args[:1]):
                return "~"
            if isinstance(node.func, ast.Attribute) and node.func.attr == "joinpath" and node.args:
                parts = [self.path(node.func.value), *(self.path(arg) for arg in node.args)]
                if all(p is not None for p in parts):
                    return "/".join(p.rstrip("/") for p in parts if p is not None)
                return None
            if isinstance(node.func, ast.Attribute) and node.func.attr in _PY_SAME_FILE:
                return self.path(node.func.value)
        if (
            isinstance(node, ast.Subscript)
            and _dotted(node.value) == "os.environ"
            and _home_key([node.slice])
        ):
            return "~"
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Div, ast.Add)):
            left, right = self.path(node.left), self.path(node.right)
            if left is not None and right is not None:
                if isinstance(node.op, ast.Add):
                    return left + right
                return left.rstrip("/") + "/" + right
        return None

    def bind(self, targets: list[ast.expr], value: ast.expr) -> None:
        held = self.path(value)
        for t in targets:
            if isinstance(t, ast.Name):
                self.names[t.id] = held

    def write(self, node: ast.Call) -> str | None:
        """The file a call writes, if it is a write this reading knows."""
        func = node.func
        name = _dotted(func) or ""
        if name in _PY_OPEN or (isinstance(func, ast.Attribute) and func.attr == "open"):
            if name in _PY_OPEN:
                target = node.args[0] if node.args else _keyword(node, "file")
                mode = node.args[1] if len(node.args) > 1 else _keyword(node, "mode")
            else:
                # `Path(p).open("w")`: the receiver is the file.
                assert isinstance(func, ast.Attribute)
                target = func.value
                mode = node.args[0] if node.args else _keyword(node, "mode")
            if (
                isinstance(mode, ast.Constant)
                and isinstance(mode.value, str)
                and _WRITE_MODE.search(mode.value)
            ):
                return self.path(target)
            return None
        if isinstance(func, ast.Attribute) and func.attr in _PY_PATH_WRITES:
            return self.path(func.value)
        if name in _PY_DESTINATION_CALLS and len(node.args) >= 2:
            return self.path(node.args[-1])
        return None


def _events(tree: ast.Module) -> list[tuple[tuple[int, int], int, ast.AST]]:
    """The calls and simple assignments of a program in the order they take effect: a call where it starts, an
    assignment where its value ends (after the calls inside it)."""
    out: list[tuple[tuple[int, int], int, ast.AST]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            out.append(((node.lineno, node.col_offset), 0, node))
        elif (
            isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)) and node.value is not None
        ):
            value = node.value
            end = (value.end_lineno or value.lineno, value.end_col_offset or 0)
            out.append((end, 1, node))
    out.sort(key=lambda e: (e[0], e[1]))
    return out


def _keyword(call: ast.Call, name: str) -> ast.expr | None:
    return next((k.value for k in call.keywords if k.arg == name), None)


def _python(program: str) -> list[str]:
    try:
        tree = ast.parse(program)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return []
    reader = _Python()
    out: list[str] = []
    try:
        for _, _, node in _events(tree):
            if isinstance(node, ast.Call):
                written = reader.write(node)
                if written is not None:
                    out.append(written)
            elif isinstance(node, ast.Assign):
                reader.bind(node.targets, node.value)
            elif isinstance(node, (ast.AnnAssign, ast.NamedExpr)) and node.value is not None:
                reader.bind([node.target], node.value)
    except RecursionError:
        return out
    return out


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
