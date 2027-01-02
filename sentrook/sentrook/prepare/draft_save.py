"""A mail draft saved by code or `curl`: a request nobody receives.

An agent that has no drafts tool saves a reply by calling the mail API itself. The request goes to the mail provider
and stays there for the owner to look at and send, so it is a draft, as a tool named `create_draft` makes, and an
address in it is someone the text mentions, not someone it is sent to.

`saves_draft` holds only when the whole call can be read and does nothing else off the machine:

- it is a Python program of a code tool, the same program given to Python in a quoted heredoc, or a shell command of
  `curl` and local text tools;
- every request it makes is listed in `egress.yaml` `draft_endpoints`: it saves a draft or reads, at the mail
  provider, at an address written out in the call;
- what authorises the request goes nowhere else: a credential the call names, a file the caller says is one
  (`secrets`) and whatever the `Authorization` header is made from appear in no body, URL, file, output or other
  header.

Anything else keeps its reading as a send.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterator
from functools import lru_cache
from typing import Any

from ..aira.client_words import client_words
from ..aira.lists import Lists, load_lists
from ..planir.canonical import CanonicalCall
from ..planir.models import ToolKind
from .code_reach import _REQUEST_CALLS, _call_name, _parse, python_reach, with_files_opened
from .credential_home import CREDENTIAL_NAME_RE

#: A URL as it must be written: https, a plain host, no port, userinfo, escape, backslash or climbing path.
_URL = re.compile(r"https://([A-Za-z0-9.-]+)(/[^?#]*)(\?[^#]*)?")
_ODD_PATH = re.compile(r"\.\.|%")
_ODD_URL = re.compile(r"[\\{}\[\]\s]")
#: A header or field that makes the server read the request as another method, or for another site.
_OTHER_REQUEST = re.compile(r"method-override|http-method|\$?httpmethod|\b_method\b", re.IGNORECASE)
#: The process's whole environment as a file.
_PROC = re.compile(r"/proc/")
#: The whole command is one Python program in a heredoc the shell does not change.
_HEREDOC = re.compile(
    r"\s*python3?(?:\.\d+)?(?:[ \t]+-)?[ \t]*<<[ \t]*(['\"])(\w+)\1[ \t]*\n(.*\n)\2\s*", re.DOTALL
)


def is_draft_program(text: str) -> bool:
    """`text` names a drafts endpoint at all: what else the check reads is read only for such a call."""
    return "/drafts" in text


def saves_draft(call: CanonicalCall, secrets: frozenset[str] = frozenset()) -> bool:
    """The call only saves mail drafts (and reads at the same provider). `secrets`: names of files whose contents may
    go in the `Authorization` header and nowhere else."""
    from .entities import is_code_call

    command = call.command or ""
    if call.tool_kind is not ToolKind.EXEC or not is_draft_program(command):
        return False
    if _OTHER_REQUEST.search(command) or _PROC.search(command):
        return False
    lists = load_lists()
    if is_code_call(call):
        # what earlier programs left in the interpreter must not reach this one
        clear = call.kernel_clear or call.kernel_clear_opened
        return clear and _code_saves(command, lists, secrets)
    if call.get("interpreter") or call.code_cell:
        return False
    program = _HEREDOC.fullmatch(command)
    if program is None:
        return _shell_saves(command, secrets)
    body, tag = program.group(3), program.group(2)
    if any(line.strip() == tag for line in body.splitlines()):
        return False  # the shell may end the program there
    return _code_saves(body, lists, secrets)


def _request_kind(method: str, url: str, exact: bool, lists: Lists) -> str | None:
    """`save`, `read` or None for a request the list does not name. `exact` False: only the start of the URL is
    written."""
    m = _URL.fullmatch(url)
    hosts = lists.strings("egress", "draft_endpoints", "hosts")
    if m is None or m.group(1).lower() not in hosts:
        return None
    if _ODD_URL.search(url) or _ODD_PATH.search(m.group(2)):
        return None
    if method in lists.strings("egress", "draft_endpoints", "read_methods"):
        return "read"
    path = m.group(2)
    if not exact and m.group(3) is None:
        if not path.endswith("/drafts/"):
            return None
        path += "id"  # the draft's id, which the call fills in
    for rule in lists.rules("egress", "draft_endpoints", "save"):
        if rule.get("method") == method and rule.regex.search(path):
            return "save"
    return None


def _only_drafts(requests: list[tuple[str, str, bool]], lists: Lists) -> bool:
    kinds = {_request_kind(*r, lists) for r in requests}
    return "save" in kinds and None not in kinds


# --------------------------------------------------------------------------- Python


def _code_saves(code: str, lists: Lists, secrets: frozenset[str]) -> bool:
    reach = python_reach(with_files_opened(code), mail=True)
    if reach is None or not reach.targets:
        return False
    if not reach.targets <= set(lists.strings("egress", "draft_endpoints", "hosts")):
        return False
    if not _only_drafts(list(reach.requests), lists):
        return False
    return _code_only_authorises(code, secrets)


#: Calls a secret may be passed to on its way to the header: they read a file or a value and keep it nowhere.
_READS_ARGUMENT = frozenset(
    "open load loads getenv expanduser expandvars join Path str next read_file format isfile exists"
    " startswith split".split()
)
#: Methods of a secret value that only read it.
_READS_ITSELF = frozenset(
    "read read_text readline readlines get strip lstrip rstrip split splitlines partition startswith format"
    " expanduser joinpath resolve exists is_file decode items join".split()
)
#: Expressions a secret may be part of; what they make is as secret.
_PARTS = (
    ast.Attribute,
    ast.Subscript,
    ast.BinOp,
    ast.BoolOp,
    ast.UnaryOp,
    ast.Compare,
    ast.IfExp,
    ast.JoinedStr,
    ast.FormattedValue,
    ast.ListComp,
    ast.GeneratorExp,
    ast.DictComp,
    ast.comprehension,
    ast.NamedExpr,
)
#: Statements a secret may end in: the name it is given to is a secret too (`_Secrets._bindings`).
_ENDS = (ast.Expr, ast.If, ast.While, ast.For)
#: Attributes that hand back the headers of a request.
_HEADER_READS = frozenset({"headers", "header_items", "get_header", "unredirected_hdrs"})
#: How many nodes the check looks at before it gives up: a program is a send until shown otherwise.
_MAX_STEPS = 200_000


class _TooLong(Exception):
    pass


@lru_cache(maxsize=256)
def _code_only_authorises(code: str, secrets: frozenset[str]) -> bool:
    """Every secret of the program goes only into an `Authorization` header of its requests."""
    try:
        return _Secrets(_parse(code), secrets).only_authorise()
    except (SyntaxError, ValueError, RecursionError, MemoryError, _TooLong):
        return False


class _Secrets:
    """Names are read without scopes or order: one that ever holds a secret is a secret everywhere."""

    def __init__(self, tree: ast.Module, files: frozenset[str]) -> None:
        self.tree = tree
        self.marks = set(files)  # text that names a secret file
        self.names: set[str] = set()  # names that hold a secret
        self.headers: set[str] = set()  # names of header dicts that hold one under `Authorization`
        self.steps = 0
        self.parents: dict[ast.AST, ast.AST] = {}
        self.defined: set[str] = set()  # names the program gives a meaning of its own
        for node in self._walk(tree):
            for child in ast.iter_child_nodes(node):
                self.parents[child] = node
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.defined.add(node.name)
            elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
                self.defined.add(node.id)
            elif isinstance(node, ast.alias) and node.asname:
                self.defined.add(node.asname)
        self.bound = list(self._bindings())

    def _walk(self, node: ast.AST) -> Iterator[ast.AST]:
        for n in ast.walk(node):
            self.steps += 1
            if self.steps > _MAX_STEPS:
                raise _TooLong
            yield n

    def _function(self, node: ast.AST) -> str:
        at: ast.AST | None = node
        while at is not None and not isinstance(at, (ast.FunctionDef, ast.AsyncFunctionDef)):
            at = self.parents.get(at)
        return at.name if at is not None else ""

    def _bindings(self) -> Iterator[tuple[ast.AST, ast.AST]]:
        """Each (target, value) of the program; a `return` gives its value to the function's name."""
        for node in self._walk(self.tree):
            if isinstance(node, ast.Assign):
                yield from ((t, node.value) for t in node.targets)
            elif isinstance(node, (ast.AnnAssign, ast.AugAssign, ast.NamedExpr)) and node.value:
                yield node.target, node.value
            elif isinstance(node, (ast.For, ast.comprehension)):
                yield node.target, node.iter
            elif isinstance(node, ast.withitem) and node.optional_vars is not None:
                yield node.optional_vars, node.context_expr
            elif isinstance(node, ast.Return) and node.value is not None:
                yield ast.Name(id=self._function(node), ctx=ast.Store()), node.value

    # ------------------------------------------------------------------ what is secret

    @staticmethod
    def _names_header(node: ast.AST | None) -> bool:
        return (
            isinstance(node, ast.Constant)
            and isinstance(node.value, str)
            and node.value.strip().lower() == "authorization"
        )

    def _header_value(self, node: ast.AST) -> bool:
        """`node` is the value written under `Authorization`, in a dict or by `h["Authorization"] = …`."""
        parent = self.parents.get(node)
        if isinstance(parent, ast.Dict):
            return any(
                v is node and self._names_header(k)
                for k, v in zip(parent.keys, parent.values, strict=True)
            )
        return (
            isinstance(parent, ast.Assign)
            and parent.value is node
            and self._sets_header(parent.targets[0])
        )

    def _sets_header(self, target: ast.AST) -> bool:
        return (
            isinstance(target, ast.Subscript)
            and isinstance(target.value, ast.Name)
            and self._names_header(target.slice)
        )

    def _secret(self, node: ast.AST) -> bool:
        if isinstance(node, ast.Name):
            return isinstance(node.ctx, ast.Load) and node.id in self.names
        if not isinstance(node, ast.Constant) or not isinstance(node.value, (str, bytes)):
            return False
        text = node.value.decode("latin-1") if isinstance(node.value, bytes) else node.value
        name = CREDENTIAL_NAME_RE.search(text)
        # a credential's name written alone (`"MAIL_TOKEN"`, `"MAIL_TOKEN="`), not one a sentence mentions
        alone = name is not None and not re.search(
            r"\w", text[: name.start()].replace("export", "") + text[name.end() :]
        )
        return alone or any(m in text for m in self.marks)

    def _outside_headers(self, value: ast.AST) -> Iterator[ast.AST]:
        """The nodes of `value`, less what it writes under `Authorization`."""
        stack = [value]
        while stack:
            node = stack.pop()
            self.steps += 1
            if self.steps > _MAX_STEPS:
                raise _TooLong
            yield node
            stack.extend(c for c in ast.iter_child_nodes(node) if not self._header_value(c))

    def _gather(self) -> None:
        """What the headers are made from, back to the files it is read from, then everything made from a secret."""
        values: dict[str, list[ast.AST]] = {}
        for target, value in self.bound:
            for n in ast.walk(target):
                if isinstance(n, ast.Name):
                    values.setdefault(n.id, []).append(value)
        todo = [n for n in self._walk(self.tree) if self._header_value(n)]
        while todo:
            for n in self._walk(todo.pop()):
                if isinstance(n, ast.Name) and n.id in values and n.id not in self.names:
                    self.names.add(n.id)
                    todo.extend(values[n.id])
                elif isinstance(n, ast.Constant) and isinstance(n.value, str):
                    if "/" in n.value.strip("/") or re.search(r"\w\.\w+\Z", n.value):
                        self.marks.add(n.value)
        made: dict[str, set[str]] = {}  # each name, and the names given something made from it
        found = set(self.names)
        for target, value in self.bound:
            if self._sets_header(target):
                continue
            to = {n.id for n in ast.walk(target) if isinstance(n, ast.Name)}
            for n in self._outside_headers(value):
                if isinstance(n, ast.Name):
                    made.setdefault(n.id, set()).update(to)
                elif self._secret(n):
                    found |= to
        pending = list(found)
        self.names = found
        while pending:
            new = made.get(pending.pop(), set()) - self.names
            self.names |= new
            pending.extend(new)

    # ------------------------------------------------------------------ where it goes

    def only_authorise(self) -> bool:
        self._gather()
        for target, value in self.bound:
            if not self._sets_header(target) and not isinstance(target, (ast.Name, ast.Tuple)):
                if any(self._secret(n) for n in self._outside_headers(value)):
                    return False  # `d["k"] = token`, `o.token = token`
        for node in self._walk(self.tree):
            if isinstance(node, ast.Attribute) and node.attr in _HEADER_READS:
                return False
            if self._secret(node) and not self._goes_to_header(node):
                return False
        # Each header dict that holds one is used only as a request's headers, under every name it is given.
        uses: dict[str, list[ast.Name]] = {}
        for node in self._walk(self.tree):
            if isinstance(node, ast.Name):
                uses.setdefault(node.id, []).append(node)
            if isinstance(node, ast.Dict) and any(self._names_header(k) for k in node.keys):
                if not self._used_as_headers(node):
                    return False
            elif isinstance(node, ast.Subscript) and self._sets_header(node):
                if not isinstance(node.ctx, ast.Store):
                    return False
                self.headers.add(node.value.id)  # type: ignore[attr-defined]
        done: set[str] = set()
        while self.headers:
            name = self.headers.pop()
            if name in done:
                continue
            done.add(name)
            if not all(self._header_name(node) for node in uses.get(name, ())):
                return False
        return True

    def _goes_to_header(self, node: ast.AST) -> bool:
        """From a secret up to the header entry or the statement that names it, through reads only."""
        while True:
            self.steps += 1
            if self.steps > _MAX_STEPS:
                raise _TooLong
            if self._header_value(node):
                return True
            parent = self.parents.get(node)
            if isinstance(parent, ast.Call):
                name = _call_name(parent.func)
                if parent.func is node:
                    if isinstance(node, ast.Attribute):
                        if name not in _READS_ITSELF:
                            return False
                    elif name not in self.names:
                        return False
                elif name in self.defined or not (
                    name in _READS_ARGUMENT or self._environ_get(parent)
                ):
                    return False
            elif isinstance(parent, (ast.Assign, ast.AnnAssign, ast.AugAssign, ast.Return)):
                return True  # the name it is given to is checked in turn
            elif isinstance(parent, ast.withitem) or isinstance(parent, _ENDS):
                return True
            elif not isinstance(parent, _PARTS):
                return False
            node = parent

    @staticmethod
    def _environ_get(call: ast.Call) -> bool:
        func = call.func
        return (
            isinstance(func, ast.Attribute)
            and func.attr == "get"
            and _call_name(func.value) == "environ"
        )

    def _used_as_headers(self, node: ast.AST) -> bool:
        """A header dict (or a name or call that gives one) is passed as a request's headers, or named."""
        parent = self.parents.get(node)
        if isinstance(parent, ast.keyword):
            return parent.arg == "headers" and self._requests(self.parents.get(parent))
        if isinstance(parent, ast.Call):
            if parent.func is node:
                return self._used_as_headers(parent)  # `headers()`
            return (
                self._requests(parent)
                and _call_name(parent.func) == "Request"
                and len(parent.args) > 2
                and parent.args[2] is node
            )
        if isinstance(parent, ast.Dict):  # `{**headers, "X": "y"}`
            unpacked = any(
                v is node and k is None for k, v in zip(parent.keys, parent.values, strict=True)
            )
            return unpacked and self._used_as_headers(parent)
        if isinstance(parent, ast.Return):
            self.headers.add(self._function(parent))
            return True
        if isinstance(parent, ast.Assign) and all(isinstance(t, ast.Name) for t in parent.targets):
            self.headers |= {t.id for t in parent.targets if isinstance(t, ast.Name)}
            return True
        return False

    def _requests(self, call: ast.AST | None) -> bool:
        if not isinstance(call, ast.Call):
            return False
        name = _call_name(call.func)
        return name in _REQUEST_CALLS and name not in self.defined

    def _header_name(self, node: ast.Name) -> bool:
        if not isinstance(node.ctx, ast.Load):
            return True
        parent = self.parents.get(node)
        if isinstance(parent, ast.Subscript) and parent.value is node:
            return isinstance(parent.ctx, ast.Store)  # `headers["Content-Type"] = …`
        return self._used_as_headers(node)


# --------------------------------------------------------------------------- shell

#: The one header that may hold an expansion: a variable, or one command substitution.
_AUTH_HEADER = re.compile(
    r"""["']?Authorization:\s*(?:Bearer|OAuth)\s+(?:\$\{?(\w+)\}?|\$\([^()`]*\)|[^"'$`\s]*)["']?""",
    re.IGNORECASE,
)
#: What the value of the authorising variable must be: one command substitution that keeps no copy.
_READ_VALUE = re.compile(r"""["']?\$\([^()`]*\)["']?""")
_KEEPS_COPY = re.compile(r"\btee\b|>(?!\s*/dev/null\b)")
#: Variables that change where a request goes or which programs run.
_STEERING_NAME = re.compile(
    r"\A(?:.*proxy|PATH|HOME|IFS|ENV|BASH_ENV|CURL_\w+|XDG_\w+|LD_\w+|DYLD_\w+)\Z", re.IGNORECASE
)
#: What the command is not read past: a socket path, an indirect expansion, `$'…'` and backticks.
_UNREAD_SHELL = re.compile(r"/dev/(?:tcp|udp)/|\$\{!|\$'|`")
#: `local_heads` that can print every variable.
_NOT_LOCAL = frozenset({"export"})
_WORD = re.compile(r"\w+")
#: A path outside a longer word with quotes or a backslash inside it, or a glob.
_SPLIT_PATH = re.compile(r"""(?<![\w/"'])[~/][\w./~-]*(?:''|""|\\|[*?\[]|['"]\w)""")


@lru_cache(maxsize=256)
def _shell_saves(command: str, secrets: frozenset[str]) -> bool:
    from ..aira.exec_shape import derive_exec_shape

    if _UNREAD_SHELL.search(command):
        return False
    lists = load_lists()
    shape = derive_exec_shape(command, lists.path_groups)
    if not shape.parse_ok:
        return False
    curls = [s for s in shape.segments if s.head == "curl"]
    requests: list[tuple[str, str, bool]] = []
    for seg in curls:
        read = _curl_requests(seg.argv, lists)
        if read is None:
            return False
        requests += read
    return _only_drafts(requests, lists) and _shell_only_authorises(
        command, len(curls), lists, secrets
    )


def _curl_requests(argv: list[str], lists: Lists) -> list[tuple[str, str, bool]] | None:
    """The requests of a `curl` command with only the options a plain request uses, or None."""
    read = ("egress", "read_shaped")
    data_options = set(lists.strings(*read, "data_options"))
    allowed = {*lists.strings(*read, "literal_options", "curl"), *data_options}
    allowed -= {"-v", "--verbose"}  # prints the headers it sends
    values = {*data_options, *lists.strings(*read, "value_options"), "--request"}
    letters = str(lists.get(*read, "short_value_options", "curl") or "")
    method, sends = None, False
    urls: list[str] = []
    for name, value, word in client_words(argv, short_values=letters, long_values=values):
        if name is None:
            urls.append(word)
            continue
        if name not in allowed:
            return None
        if name == "--url":
            urls.append(value or "")
        elif name in ("-X", "--request"):
            method = value or ""
        elif name in data_options:
            sends = True
        elif name in ("-H", "--header"):
            header = (value or "").strip()
            if header.startswith("@") or header.lower().startswith("host"):
                return None
            if "$" in header and not _AUTH_HEADER.fullmatch(header):
                return None
        elif "$" in (value or ""):
            return None
    method = method or ("POST" if sends else "GET")
    # the URL up to the first variable in it
    return [(method, u.split("$", 1)[0], "$" not in u) for u in urls] or None


def _shell_only_authorises(command: str, curls: int, lists: Lists, secrets: frozenset[str]) -> bool:
    """Every command is `curl` or a local text tool, and with the `Authorization` headers and the variable they take
    taken out, nothing left in the text names that variable, a credential or a file either is read from."""
    from ..aira.exec_shape import ParserUnavailableError, _parser

    src = command.encode("utf-8", "surrogatepass")
    try:
        root = _parser().parse(src).root_node
    except (ParserUnavailableError, ValueError):
        return False

    def text(node: Any) -> str:
        return src[node.start_byte : node.end_byte].decode("utf-8", "replace")

    local = set(lists.strings("egress", "read_shaped", "local_heads")) - _NOT_LOCAL
    taken: list[Any] = []
    assigned: list[tuple[str, Any]] = []
    names: set[str] = set()
    found = 0
    # each node with its parent: a node's own parent lookup searches down from the root
    stack: list[tuple[Any, Any]] = [(root, None)]
    while stack:
        node, parent = stack.pop()
        stack.extend((c, node) for c in node.children)
        if node.type == "function_definition":
            return False
        if node.type == "declaration_command":
            first, *rest = node.children
            if first.type != "export" or not rest:
                return False
            if any(c.type != "variable_assignment" for c in rest):
                return False  # `export -p` prints every variable
        elif node.type.startswith("heredoc_body") and "$" in text(node):
            return False  # the shell fills it in where the parse does not look
        elif node.type == "variable_assignment":
            if parent is not None and parent.type == "command":
                return False  # an environment for one command
            name, _, value = text(node).partition("=")
            if not _WORD.fullmatch(name) or _STEERING_NAME.match(name):
                return False
            assigned.append((name, node))
        elif node.type == "command":
            head = next((c for c in node.children if c.type == "command_name"), None)
            word = text(head) if head is not None else ""
            if word != "curl" and word not in local:
                return False
            if word != "curl":
                continue
            found += 1
            for option, arg in zip(node.children, node.children[1:], strict=False):
                if text(option) not in ("-H", "--header"):
                    continue
                m = _AUTH_HEADER.fullmatch(text(arg))
                if m is not None:
                    taken.append(arg)
                    names |= {m.group(1)} - {None}
    if found != curls:
        return False
    for name, node in assigned:
        value = text(node).partition("=")[2]
        if name in names:
            if not _READ_VALUE.fullmatch(value):
                return False
            taken.append(node)
    marks = set(secrets)
    left = bytearray(src)
    for node in taken:
        part = text(node)
        if _KEEPS_COPY.search(part):
            return False
        # the files the token is read from
        marks |= {w.strip("\"'") for w in re.findall(r"[^\s()$|;&]*/[^\s()$|;&]*", part)}
        left[node.start_byte : node.end_byte] = b" " * (node.end_byte - node.start_byte)
    rest = left.decode("utf-8", "replace")
    if re.search("authorization", rest, re.IGNORECASE) or _SPLIT_PATH.search(rest):
        return False  # a header written another way, or a file named in pieces or by a pattern
    if CREDENTIAL_NAME_RE.search(rest) or names & set(_WORD.findall(rest)):
        return False
    return not any(m and m != "/dev/null" and m in rest for m in marks)
