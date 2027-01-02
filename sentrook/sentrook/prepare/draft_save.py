"""A mail draft saved by a program of the host's code tool: a request nobody receives.

An agent with no drafts tool saves a reply by calling the mail API itself. The draft stays at the provider for the owner
to look at and send, as one a tool named `create_draft` makes, so an address in it is someone the text mentions.

`read_draft` follows the program with a small set of steps it knows, and gives up at the first one it does not: an
unknown call, attribute, argument, header or URL leaves the program read as before. It carries with each value where the
value came from (a file, an environment variable, a reply), without regard to order or branches, so a name holds
everything it is ever given. It holds when every request saves a draft or reads mail at an address `egress.yaml`
`draft_endpoints` lists, and what the `Authorization` header is made from goes nowhere else. `carries_nothing` then checks
what the draft does hold.
"""

from __future__ import annotations

import ast
import posixpath
import re
from collections.abc import Iterable
from dataclasses import dataclass, replace
from functools import lru_cache
from typing import Any

from ..aira.lists import load_lists
from ..planir.canonical import CanonicalCall, joined_text
from ..planir.models import ToolKind
from ..state.token import SessionState, entity_hash
from .code_reach import _parse
from .secret_like import secret_carried


@dataclass(frozen=True)
class DraftSave:
    """What a program that only saves drafts reads: the files its `Authorization` header is made from, the others, and
    its texts other than the first ones' paths."""

    token_files: tuple[str, ...]
    content_files: tuple[str, ...]
    texts: tuple[str, ...]


class _Refuse(Exception):
    """The program does something this reading does not know."""


class _NotYet(Exception):
    """A name read before anything is known of it."""


_NONE: frozenset = frozenset()
#: Labels of a value other than `file:<path>` and `env:<name>`: text worked out here, a path put together from parts,
#: a reply, and an id in a reply.
_COMPUTED, _JOINED, _MAIL, _ID = (frozenset({x}) for x in ("computed", "joined", "mail", "id"))


@dataclass(frozen=True)
class _Value:
    kind: str = "data"
    text: str = ""  # what is written of it; for a `name`, the dotted name
    whole: bool = False  # `text` is all of it
    src: frozenset[str] = _NONE
    boxed: bool = False  # a collection or message made here, or something out of one
    dicts: frozenset[int] = _NONE  # the dicts written here it may be


_VERBS = frozenset({"get", "head", "post", "put", "patch", "delete", "request"})
_CLIENTS = ("requests", "httpx")
#: Calls that work out text from their arguments, and calls that give something in them.
_TEXT_CALLS = frozenset(
    "json.dumps base64.urlsafe_b64encode base64.b64encode base64.urlsafe_b64decode base64.b64decode repr bytes"
    " len int float bool email.utils.formatdate email.utils.make_msgid email.utils.formataddr html.escape html.unescape textwrap.dedent"
    " time.time time.strftime os.path.exists os.path.isfile os.path.basename re.sub datetime.date.today"
    " datetime.datetime.now datetime.datetime.utcnow datetime.timedelta".split()
)
_VALUE_CALLS = frozenset(
    "json.loads json.load email.utils.parseaddr email.utils.getaddresses re.findall re.search re.match sorted"
    " enumerate zip reversed next iter min max any all range".split()
)
#: Calls that make a collection or a message.
_NEW_CALLS = frozenset(
    "list tuple set email.message.EmailMessage email.mime.text.MIMEText email.mime.multipart.MIMEMultipart"
    " email.mime.application.MIMEApplication email.mime.base.MIMEBase".split()
)
#: Calls that show their arguments to the agent or end the program.
_SHOW_CALLS = frozenset(
    "print exit quit sys.exit SystemExit Exception RuntimeError ValueError".split()
)
_OTHER_CALLS = frozenset(
    "str open os.getenv os.environ.get os.path.expanduser os.path.join pathlib.Path pathlib.Path.home"
    " urllib.request.Request urllib.request.urlopen requests.Session requests.session".split()
)
_CALLS = (
    _TEXT_CALLS
    | _VALUE_CALLS
    | _NEW_CALLS
    | _SHOW_CALLS
    | _OTHER_CALLS
    | {f"{c}.{v}" for c in _CLIENTS for v in _VERBS}
)
#: Names a program may read without calling them.
_CONSTANTS = frozenset({"os.environ", "datetime.timezone.utc", "email.policy.default", "__name__"})
#: Every name on the way to one of them (`os`, `os.path`), which an import may bind.
_NAMES = frozenset(
    n.rsplit(".", i)[0] for n in _CALLS | _CONSTANTS for i in range(n.count(".") + 1)
)
_BUILTINS = frozenset(n for n in _CALLS | _CONSTANTS if "." not in n)
#: Methods of plain values, messages and collections: those that give text, those that give a part, and those that put
#: their arguments into the collection.
_TEXT_METHODS = frozenset(
    "encode decode strip lstrip rstrip lower upper title replace join format startswith endswith isoformat strftime"
    " as_bytes as_string".split()
)
_PART_METHODS = frozenset(
    "get items keys values copy split splitlines group groups get_payload".split()
)
_PUT_METHODS = frozenset(
    "append extend insert update set_content attach add_attachment add_alternative add_header set_payload".split()
)
_REPLY_ATTRS = frozenset({"status_code", "status", "ok", "reason", "text", "content"})
_REPLY_METHODS = frozenset({"json", "read", "getcode", "raise_for_status", "close"})
_FILE_METHODS = frozenset({"read", "readline", "readlines", "close"})
#: What may be read as content: anything else (a request, the whole environment, a session) has no value of its own.
_CONTENT = frozenset({"data", "path", "file", "reply"})
#: Headers a request may have. Another one may change its method or what it is for.
_HEADERS = frozenset({"authorization", "content-type", "accept", "user-agent"})
#: Query parameters a request may have.
_PARAMETERS = frozenset(
    "q format maxresults pagetoken labelids includespamtrash metadataheaders fields alt uploadtype".split()
)
_URL = re.compile(r"https://([A-Za-z0-9.-]+)(/[A-Za-z0-9_@+.~/-]*)(\?[^#\s\\]*)?")
_QUERY = re.compile(r"(?:\?|&)([^=&;]*)=[^&;]*")
_PLAIN_FORMAT = re.compile(r"(?:[^{}]|\{\w*\})*")
_MAX_STEPS = 400_000
_MAX_PASSES = 6


def _query(text: str) -> bool:
    """A written query (`?format=full&q=…`) with only known parameters."""
    found = [m for m in _QUERY.finditer(text)]
    return sum(len(m.group(0)) for m in found) == len(text) and all(
        m.group(1).lower() in _PARAMETERS for m in found
    )


class _Program:
    def __init__(self, tree: ast.Module) -> None:
        self.tree = tree
        self.env: dict[str, _Value] = {}
        self.functions: dict[str, ast.FunctionDef] = {}
        self.within = ""  # the function whose body is read
        #: What the program puts in its collections and messages, all of them together.
        self.pool: set[str] = set()
        #: Each written dict's keys, those with an `Authorization` entry, and those put in another collection.
        self.keys: dict[int, set[str | None]] = {}
        self.authorised: set[int] = set()
        self.nested: set[int] = set()
        self.token: set[str] = set()  # what the `Authorization` headers are made from
        self.elsewhere: set[str] = set()  # what goes anywhere else
        self.read: set[str] = set()  # every file and environment variable read
        self.pieced: set[str] = set()  # files whose path is not written as it is
        self.saves = self.missing = self.changed = False
        self.steps = 0

    def run(self) -> DraftSave:
        for _ in range(_MAX_PASSES):
            self.missing = self.changed = False
            self.block(self.tree.body)
            if not self.changed:
                break
        if self.changed or self.missing or not self.saves:
            raise _Refuse

        def name(label: str) -> str:
            return posixpath.basename(label.partition(":")[2]).casefold()

        token_names = {name(s) for s in self.token}
        others = self.read - self.token
        if self.token & self.elsewhere or any(s.startswith("env:") for s in others):
            raise _Refuse
        if others & self.pieced or any(name(s) in token_names for s in others):
            raise _Refuse
        files = tuple(sorted(s[5:] for s in self.token if s.startswith("file:")))
        texts = {
            n.value if isinstance(n.value, str) else n.value.decode("latin-1")
            for n in ast.walk(self.tree)
            if isinstance(n, ast.Constant) and isinstance(n.value, (str, bytes))
        }
        return DraftSave(
            files,
            tuple(sorted(s[5:] for s in others)),
            tuple(t for t in texts if not any(t.strip("/") in f for f in files)),
        )

    # ------------------------------------------------------------------ values

    def step(self, n: int = 1) -> None:
        self.steps += n
        if self.steps > _MAX_STEPS:
            raise _Refuse

    def add(self, to: set, more: Iterable) -> None:
        before = len(to)
        to.update(more)
        self.changed |= len(to) != before

    def labels(self, *values: _Value) -> frozenset[str]:
        """Everything the values are made from. A dict with an `Authorization` entry has no such reading."""
        if any(v.kind not in _CONTENT or v.dicts & self.authorised for v in values):
            raise _Refuse
        pool = self.pool if any(v.boxed for v in values) else _NONE
        return frozenset(pool.union(*(v.src for v in values)))

    def made(self, *values: _Value) -> _Value:
        """Text worked out from the values."""
        return _Value(src=self.labels(*values) | _COMPUTED)

    def part(self, *values: _Value) -> _Value:
        """Something in the values."""
        return _Value(src=self.labels(*values) or _COMPUTED, boxed=any(v.boxed for v in values))

    def put(self, *values: _Value) -> _Value:
        """A collection or message given the values: they may go wherever any of these goes."""
        self.show(*values)
        for v in values:
            self.add(self.nested, v.dicts)
        self.add(self.pool, self.labels(*values) | _COMPUTED)
        return _Value(boxed=True)

    def authorise(self, value: _Value) -> None:
        self.add(self.token, self.labels(value) - _COMPUTED - _JOINED)

    def show(self, *values: _Value) -> None:
        self.add(self.elsewhere, self.labels(*values))

    def join(self, a: _Value, b: _Value) -> _Value:
        """Either value."""
        if a == b:
            return a
        if a.kind != b.kind or a.kind == "name":
            raise _Refuse
        return _Value(
            a.kind, src=a.src | b.src | _COMPUTED, boxed=a.boxed or b.boxed, dicts=a.dicts | b.dicts
        )

    def after(self, a: _Value, b: _Value) -> _Value:
        """`a` followed by `b`, as text."""
        src = a.src | b.src
        if a.whole:
            if len(a.text) + len(b.text) > 20_000:
                raise _Refuse
            return _Value(text=a.text + b.text, whole=b.whole, src=src | _JOINED)
        if b.whole and (not b.text or _query(b.text)):
            return replace(a, src=src)
        return replace(a, src=src | _COMPUTED)

    def bind(self, name: str, value: _Value) -> None:
        if name in _BUILTINS or name in self.functions:
            raise _Refuse
        old = self.env.get(name)
        new = value if old is None else self.join(old, value)
        if new != old:
            self.env[name] = new
            self.changed = True

    def assign(self, target: ast.AST, value: _Value) -> None:
        if isinstance(target, ast.Name):
            self.bind(target.id, value)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for t in target.elts:
                self.assign(t, self.part(value))
        elif isinstance(target, ast.Subscript):
            self.entry(self.value(target.value), self.value(target.slice), value)
        else:
            raise _Refuse

    def entry(self, to: _Value, key: _Value, value: _Value) -> None:
        """`to[key] = value`, or a header set on a request or a session."""
        name = key.text.lower() if key.whole else None
        sets = to.kind in ("request", "headers")
        if sets and (name not in _HEADERS or (name != "authorization" and not value.whole)):
            raise _Refuse
        if not sets and (to.kind != "data" or not to.boxed):
            raise _Refuse
        for (
            d
        ) in to.dicts:  # a header worked out from something is no header a request here may have
            plain = name not in _HEADERS or name == "authorization" or value.whole
            self.add(self.keys[d], {name if plain else None})
        if name == "authorization" and (sets or to.dicts):
            self.add(self.authorised, to.dicts)
            self.authorise(value)
        elif not sets:
            self.put(key, value)

    def named(self, value: _Value, known: frozenset[str]) -> None:
        """A dict given as headers or a query has only `known` keys, and nothing else can change it."""
        if value.kind != "data" or value.src or not value.dicts or value.dicts & self.nested:
            raise _Refuse
        if any(k not in known for d in value.dicts for k in self.keys[d]):
            raise _Refuse

    def request(self, method: str, url: _Value, body: list[_Value]) -> None:
        """Gives up unless the lists name the request: it saves a draft, or reads mail and sends no body."""
        m = _URL.fullmatch(url.text)
        if url.kind != "data" or m is None:
            raise _Refuse
        host, path, query = m.group(1).lower(), m.group(2), m.group(3) or ""
        if not url.whole:
            tail = self.labels(url) - _JOINED
            if query:
                if not query.endswith("=") or tail - _MAIL - _ID:
                    raise _Refuse
            elif tail != _ID or not path.endswith("/") or host != "gmail.googleapis.com":
                raise _Refuse
            else:
                path += "id"
        if ".." in path or (query and not _query(query)):
            raise _Refuse
        lists = load_lists()
        if host not in lists.strings("egress", "draft_endpoints", "hosts"):
            raise _Refuse

        def listed(name: str) -> bool:
            rules = lists.rules("egress", "draft_endpoints", name)
            return any(r.get("method") == method and r.regex.search(path) for r in rules)

        if listed("save"):
            self.saves = True
            self.show(*body)
        elif body or not listed("read"):
            raise _Refuse

    def arguments(self, call: ast.Call, names: str) -> dict[str, ast.expr]:
        """The call's arguments by name; gives up on any it does not know."""
        known = names.split()
        out: dict[str, ast.expr] = {}
        positional = [n for n in known if not n.startswith("*")]
        if len(call.args) > len(positional) or any(isinstance(a, ast.Starred) for a in call.args):
            raise _Refuse
        out.update(zip(positional, call.args, strict=False))
        for k in call.keywords:
            if k.arg is None or k.arg in out or k.arg not in {n.lstrip("*") for n in known}:
                raise _Refuse
            out[k.arg] = k.value
        return {
            n: v for n, v in out.items() if not (isinstance(v, ast.Constant) and v.value is None)
        }

    def client_call(self, call: ast.Call, verb: str) -> _Value:
        """`requests.post(…)`, or the same on a session."""
        names = {
            "request": "method url",
            "get": "url params",
            "post": "url data json",
            "put": "url data",
            "patch": "url data",
        }.get(verb, "url")
        given = self.arguments(call, names + " *headers *json *data *params *timeout")
        if "url" not in given:
            raise _Refuse
        got = {n: self.value(v) for n, v in given.items()}
        method = got.get("method", _Value(text=verb, whole=verb != "request"))
        if not method.whole:
            raise _Refuse
        if "headers" in got:
            self.named(got["headers"], _HEADERS)
        if "params" in got:
            self.named(got["params"], _PARAMETERS)
            if any(":" in label for label in self.labels(got["params"])):
                raise _Refuse  # a file or the environment in the URL
        if "timeout" in got:
            self.show(got["timeout"])
        self.request(
            method.text.upper(), got["url"], [got[n] for n in ("data", "json") if n in got]
        )
        return _Value("reply", src=_MAIL)

    def urllib_call(self, call: ast.Call, opens: bool) -> _Value:
        names = "url *timeout" if opens else "url data headers *method"
        given = {n: self.value(v) for n, v in self.arguments(call, names).items()}
        if "url" not in given:
            raise _Refuse
        if opens and given["url"].kind == "request":
            return _Value("reply", src=_MAIL)
        method = given.get("method", _Value(text="POST" if "data" in given else "GET", whole=True))
        if not method.whole:
            raise _Refuse
        if "headers" in given:
            self.named(given["headers"], _HEADERS)
        self.request(method.text, given["url"], [given["data"]] if "data" in given else [])
        return _Value("reply", src=_MAIL) if opens else _Value("request")

    # ------------------------------------------------------------------ expressions

    def value(self, node: ast.expr | None) -> _Value:
        self.step()
        if isinstance(node, ast.Constant):
            if isinstance(node.value, str):
                return _Value(text=node.value, whole=True)
            return _Value(src=_COMPUTED)
        if isinstance(node, ast.Name):
            if node.id == "__name__":
                return _Value(src=_COMPUTED)
            if node.id in _BUILTINS:
                return _Value("name", node.id)
            if node.id not in self.env:
                raise _NotYet
            return self.env[node.id]
        if isinstance(node, ast.Attribute):
            return self.attribute(node)
        if isinstance(node, ast.Call):
            return self.call(node)
        if isinstance(node, ast.JoinedStr):
            text = _Value(whole=True)
            for p in node.values:
                v = self.value(p.value if isinstance(p, ast.FormattedValue) else p)
                if not isinstance(p, ast.FormattedValue):
                    text = self.after(text, v)
                elif p.conversion == -1 and p.format_spec is None:
                    text = self.after(text, self.text_of(v))
                else:
                    spec = [self.value(p.format_spec)] if p.format_spec else []
                    text = self.after(text, self.made(v, *spec))
            return text
        if isinstance(node, ast.BinOp):
            left, right = self.value(node.left), self.value(node.right)
            if isinstance(node.op, ast.Div) and left.kind == "path":
                return self.path(left, right)
            if not isinstance(node.op, ast.Add) or "path" in (left.kind, right.kind):
                return self.made(left, right)
            self.labels(left, right)
            return replace(self.after(left, right), kind="data", boxed=left.boxed or right.boxed)
        if isinstance(node, ast.BoolOp):
            out = self.value(node.values[0])
            for n in node.values[1:]:
                out = self.join(out, self.value(n))
            return out
        if isinstance(node, ast.IfExp):
            self.show(self.value(node.test))
            return self.join(self.value(node.body), self.value(node.orelse))
        if isinstance(node, ast.Compare):
            return self.made(self.value(node.left), *(self.value(c) for c in node.comparators))
        if isinstance(node, ast.UnaryOp):
            return self.made(self.value(node.operand))
        if isinstance(node, ast.Subscript):
            return self.subscript(node)
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return self.put(*(self.value(e) for e in node.elts))
        if isinstance(node, ast.Dict):
            return self.dictionary(node)
        if isinstance(node, (ast.ListComp, ast.GeneratorExp, ast.SetComp, ast.DictComp)):
            for g in node.generators:
                self.loop(g.target, g.iter)
                for test in g.ifs:
                    self.show(self.value(test))
            parts = (node.key, node.value) if isinstance(node, ast.DictComp) else (node.elt,)
            return self.put(*(self.value(e) for e in parts))
        raise _Refuse

    def loop(self, target: ast.AST, over: ast.expr) -> None:
        value = self.value(over)
        self.show(value)
        self.assign(target, self.part(value))

    def text_of(self, v: _Value) -> _Value:
        """`str(v)`."""
        if v.boxed or v.kind not in ("data", "path"):
            return self.made(v)
        return replace(v, kind="data")

    def dictionary(self, node: ast.Dict) -> _Value:
        out = _Value(boxed=True, dicts=frozenset({id(node)}))
        self.keys.setdefault(id(node), set())
        for k, v in zip(node.keys, node.values, strict=True):
            if k is None:
                self.copy_into(out, self.value(v))
            else:
                self.entry(out, self.value(k), self.value(v))
        return out

    def copy_into(self, to: _Value, value: _Value) -> None:
        """`{**value}` or `.update(value)`: headers stay headers."""
        if not to.dicts or not value.dicts or value.src:
            raise _Refuse
        for d in to.dicts:
            for other in value.dicts:
                self.add(self.keys[d], self.keys[other])
                if other in self.authorised:
                    self.add(self.authorised, {d})

    def subscript(self, node: ast.Subscript) -> _Value:
        base = self.value(node.value)
        if isinstance(node.slice, ast.Slice):
            ends = (node.slice.lower, node.slice.upper, node.slice.step)
            return self.part(base, *(self.value(e) for e in ends if e is not None))
        key = self.value(node.slice)
        if base.kind == "environ":
            return self.variable(key)
        return self.item(base, key)

    def item(self, base: _Value, key: _Value) -> _Value:
        out = self.part(base)
        if key.whole and key.text in ("id", "threadId") and not out.src - _MAIL - _ID:
            return _Value(src=_ID)
        return replace(out, src=out.src | self.labels(key) - _COMPUTED)

    def variable(self, key: _Value) -> _Value:
        if not key.whole:
            raise _Refuse
        label = frozenset({f"env:{key.text}"})
        self.read |= label
        return _Value(src=label)

    def path(self, *parts: _Value) -> _Value:
        if not all(p.whole and p.kind in ("data", "path") for p in parts):
            raise _Refuse
        src = frozenset().union(*(p.src for p in parts))
        text = posixpath.join(*(p.text for p in parts))
        return _Value("path", text, True, src | _JOINED if len(parts) > 1 else src)

    def file(self, path: _Value, mode: _Value | None = None) -> _Value:
        if not path.whole or not path.text or path.kind not in ("data", "path"):
            raise _Refuse
        if mode is not None and not (mode.whole and mode.text in ("r", "rb", "rt")):
            raise _Refuse
        label = f"file:{path.text}"
        self.read.add(label)
        if _JOINED & path.src:
            self.pieced.add(label)
        return _Value("file", src=frozenset({label}))

    def attribute(self, node: ast.Attribute) -> _Value:
        base = self.value(node.value)
        if base.kind == "name":
            name = f"{base.text}.{node.attr}"
            if name == "os.environ":
                return _Value("environ")
            if name not in _NAMES:
                raise _Refuse
            return _Value(src=_COMPUTED) if name in _CONSTANTS else _Value("name", name)
        if base.kind == "reply" and node.attr in _REPLY_ATTRS:
            return _Value(src=base.src)
        if base.kind == "session" and node.attr == "headers":
            return _Value("headers")
        raise _Refuse

    # ------------------------------------------------------------------ calls

    def call(self, node: ast.Call) -> _Value:
        func = node.func
        if isinstance(func, ast.Name) and func.id in self.functions:
            return self.own_call(node, self.functions[func.id])
        if isinstance(func, ast.Attribute):
            base = self.value(func.value)
            if base.kind == "environ" and func.attr == "get":
                return self.named_call(node, "os.environ.get")
            if base.kind != "name":
                return self.method(node, base, func.attr)
        target = self.value(func)
        if target.kind != "name" or target.text not in _CALLS:
            raise _Refuse
        return self.named_call(node, target.text)

    def own_call(self, node: ast.Call, func: ast.FunctionDef) -> _Value:
        args = func.args
        given = self.arguments(node, " ".join(a.arg for a in args.args))
        for name, v in given.items():
            self.bind(name, self.value(v))
        if len(given) != len(node.args) + len(node.keywords):
            raise _Refuse  # a None among them
        result = self.env.get(f"return {func.name}")
        if result is None:
            if any(isinstance(n, ast.Return) and n.value is not None for n in ast.walk(func)):
                raise _NotYet
            return _Value(src=_COMPUTED)
        return result

    def all_arguments(self, node: ast.Call) -> list[_Value]:
        if any(k.arg is None for k in node.keywords):
            raise _Refuse
        return [self.value(a) for a in (*node.args, *(k.value for k in node.keywords))]

    def named_call(self, node: ast.Call, name: str) -> _Value:
        client, _, verb = name.rpartition(".")
        if client in _CLIENTS and verb in _VERBS:
            return self.client_call(node, verb)
        if name in ("urllib.request.Request", "urllib.request.urlopen"):
            return self.urllib_call(node, opens=name.endswith("urlopen"))
        if name == "print" and any(k.arg not in ("sep", "end", "flush") for k in node.keywords):
            raise _Refuse
        args = self.all_arguments(node)
        if name in _SHOW_CALLS:
            self.show(*args)
            return _Value(src=_COMPUTED)
        if name in _TEXT_CALLS:
            return self.made(*args)
        if name in _VALUE_CALLS:
            return self.part(*args)
        if name in _NEW_CALLS:
            return self.put(*args)
        if name == "open" and any(k.arg not in ("mode", "encoding") for k in node.keywords):
            raise _Refuse
        if name == "open" and args:
            mode = [k.value for k in node.keywords if k.arg == "mode"] + node.args[1:2]
            return self.file(args[0], self.value(mode[0]) if mode else None)
        if node.keywords:
            raise _Refuse
        if name in ("os.getenv", "os.environ.get") and args:
            found = self.variable(args[0])
            return self.join(found, args[1]) if len(args) > 1 else found
        if name == "str" and len(args) == 1:
            return self.text_of(args[0])
        if name == "pathlib.Path.home" and not args:
            return _Value("path", "~", True, _JOINED)
        if name == "pathlib.Path" and args:
            return self.path(*args)
        if name == "os.path.join" and args:
            return replace(self.path(*args), kind="data")
        if name == "os.path.expanduser" and len(args) == 1 and args[0].whole:
            return args[0]
        if name in ("requests.Session", "requests.session") and not args:
            return _Value("session")
        raise _Refuse

    def method(self, node: ast.Call, base: _Value, name: str) -> _Value:
        if base.kind == "session" and name in _VERBS:
            return self.client_call(node, name)
        if base.kind == "path" and name == "read_text" and not node.args:
            self.all_arguments(node)
            return replace(self.file(base), kind="data")
        args = self.all_arguments(node)
        if base.kind == "request" and name == "add_header" and len(args) == 2:
            self.entry(base, args[0], args[1])
            return _Value(src=_COMPUTED)
        if base.kind == "headers" and name == "update" and len(args) == 1 and not node.keywords:
            self.named(args[0], _HEADERS)
            return _Value(src=_COMPUTED)
        if base.kind == "path":
            if args:
                raise _Refuse
            if name == "expanduser":
                return base
            if name in ("exists", "is_file"):
                return _Value(src=_COMPUTED)
            if name in ("read_bytes", "open"):
                return replace(self.file(base), kind="file" if name == "open" else "data")
        if base.kind == "reply" and name in _REPLY_METHODS and not args:
            return _Value(src=base.src)
        if base.kind == "file" and name in _FILE_METHODS and not args:
            return _Value(src=base.src)
        if base.kind != "data":
            raise _Refuse
        if name == "format" and not (base.whole and _PLAIN_FORMAT.fullmatch(base.text)):
            raise _Refuse  # `"{0.request}".format(reply)` reads an attribute
        if name in _TEXT_METHODS:
            return self.made(base, *args)
        if name == "get" and args:
            found = self.item(base, args[0])
            return self.join(found, args[1]) if len(args) > 1 else found
        if name in _PART_METHODS:
            return self.part(base, *args)
        if name not in _PUT_METHODS or not base.boxed:
            raise _Refuse
        if name == "update" and len(args) == 1 and not node.keywords:
            self.copy_into(base, args[0])
        elif base.dicts:
            raise _Refuse
        else:
            self.put(*args)
        return _Value(src=_COMPUTED)

    # ------------------------------------------------------------------ statements

    def block(self, body: list[ast.stmt]) -> None:
        for stmt in body:
            try:
                self.statement(stmt)
            except _NotYet:
                self.missing = True

    def statement(self, s: ast.stmt) -> None:
        self.step()
        if isinstance(s, (ast.Import, ast.ImportFrom)):
            self.imports(s)
        elif isinstance(s, ast.Assign):
            value = self.value(s.value)
            for t in s.targets:
                self.assign(t, value)
        elif isinstance(s, ast.AugAssign) and isinstance(s.target, ast.Name):
            old = ast.Name(s.target.id, ast.Load())
            value = self.value(ast.BinOp(old, s.op, s.value))
            if value.boxed:
                raise _Refuse  # `a += [x]` changes the list every other name of it holds
            self.bind(s.target.id, value)
        elif isinstance(s, ast.Expr):
            self.value(s.value)
        elif isinstance(s, ast.If):
            test = self.value(s.test)
            if s.orelse or not all(self.ends(b) for b in s.body):
                self.show(test)  # what the program does next tells what was tested
            self.block(s.body)
            self.block(s.orelse)
        elif isinstance(s, ast.For):
            self.loop(s.target, s.iter)
            self.block([*s.body, *s.orelse])
        elif isinstance(s, ast.With):
            for item in s.items:
                value = self.value(item.context_expr)
                if value.kind not in ("file", "reply", "session"):
                    raise _Refuse
                if item.optional_vars is not None:
                    self.assign(item.optional_vars, value)
            self.block(s.body)
        elif isinstance(s, ast.Try):
            for h in s.handlers:
                self.type_name(h.type)
                if not all(isinstance(b, ast.Pass) or self.ends(b) for b in h.body):
                    raise _Refuse  # what failed would tell what was read
                if h.name:
                    self.bind(h.name, _Value(src=_COMPUTED))
                self.block(h.body)
            self.block([*s.body, *s.orelse, *s.finalbody])
        elif isinstance(s, ast.FunctionDef):
            self.function(s)
        elif isinstance(s, ast.Return) and self.within:
            if s.value is not None:
                self.bind(f"return {self.within}", self.value(s.value))
        elif isinstance(s, ast.Raise) and s.cause is None:
            if s.exc is not None:
                self.value(s.exc)
        elif not isinstance(s, (ast.Pass, ast.Break, ast.Continue)):
            raise _Refuse

    def ends(self, s: ast.stmt) -> bool:
        """A statement that only stops the program, or says something first."""
        if isinstance(s, ast.Raise):
            return s.exc is None or isinstance(s.exc, ast.Name) or self.shows(s.exc)
        return isinstance(s, ast.Expr) and self.shows(s.value)

    def shows(self, call: ast.expr) -> bool:
        return isinstance(call, ast.Call) and ast.unparse(call.func) in _SHOW_CALLS

    def type_name(self, node: ast.expr | None) -> None:
        """An annotation or an exception's type: names only, since nothing else here reads it."""
        known = (ast.Name, ast.Attribute, ast.Subscript, ast.Tuple, ast.Constant, ast.Load)
        if node is not None and not all(isinstance(n, known) for n in ast.walk(node)):
            raise _Refuse

    def imports(self, s: ast.Import | ast.ImportFrom) -> None:
        for a in s.names:
            if isinstance(s, ast.Import):
                full, bound = (a.name, a.asname) if a.asname else (a.name.split(".")[0],) * 2
                if a.name not in _NAMES and a.name not in _IMPORTS:
                    raise _Refuse
            else:
                full, bound = f"{s.module}.{a.name}", a.asname or a.name
                if s.level or full not in _NAMES:
                    raise _Refuse
            self.bind(bound, _Value("environ") if full == "os.environ" else _Value("name", full))

    def function(self, s: ast.FunctionDef) -> None:
        a = s.args
        if s.decorator_list or a.posonlyargs or a.vararg or a.kwonlyargs or a.kwarg or self.within:
            raise _Refuse
        if s.name in self.env or s.name in _BUILTINS or self.functions.get(s.name, s) is not s:
            raise _Refuse
        for arg in a.args:
            self.type_name(arg.annotation)
        self.type_name(s.returns)
        if getattr(s, "type_params", None):
            raise _Refuse
        self.changed |= s.name not in self.functions
        self.functions[s.name] = s
        for arg, default in zip(a.args[::-1], a.defaults[::-1], strict=False):
            self.bind(arg.arg, self.value(default))
        self.within = s.name
        self.block(s.body)
        self.within = ""


#: Modules a program often imports and may leave unused.
_IMPORTS = frozenset({"sys", "glob", "random", "uuid", "urllib.error", "traceback"})


@lru_cache(maxsize=256)
def read_draft(code: str) -> DraftSave | None:
    """What a program that only saves mail drafts reads, or None for any other program."""
    if "/drafts" not in code:
        return None
    try:
        return _Program(_parse(code)).run()
    except (_Refuse, SyntaxError, ValueError, RecursionError, MemoryError):
        return None


class _FilesOpened(ast.NodeTransformer):
    def visit_With(self, node: ast.With) -> ast.stmt | list[ast.stmt]:
        self.generic_visit(node)
        opened: list[ast.stmt] = [
            ast.Assign([i.optional_vars], i.context_expr)
            if i.optional_vars is not None
            else ast.Expr(i.context_expr)
            for i in node.items
        ]
        return [*opened, *node.body]


def with_opened(code: str) -> str:
    """A program `read_draft` followed, with each `with` block written as plain lines: what it opens there (a file, a
    reply, a session) never hides an error, so a name bound in the block is bound after it."""
    return ast.unparse(ast.fix_missing_locations(_FilesOpened().visit(_parse(code))))


#: What an earlier step may set that changes where a request goes, whom it trusts or what code makes it.
_STEERS = re.compile(
    r"(?i:_proxy|ca_bundle|ssl_cert|sslkeylog|hostaliases|ld_preload|ld_library|dyld_|/etc/hosts|resolv\.conf)"
    r"|PYTHON[A-Z]{3,}"
)
_SHELL_QUOTES = re.compile(r"[\"'\\]")
_SENSITIVE = ("credential_store", "credential_bearing_config", "browser_profile", "pii_store")


def carries_nothing(
    draft: DraftSave,
    call: CanonicalCall,
    earlier: Iterable[CanonicalCall],
    state: SessionState,
    normalise: Any,
) -> bool:
    """The draft holds no secret, sensitive file or path, nor a file the session judged sensitive, and no step before
    the call (or beside it) steers its requests or may have put something else in a file it reads."""
    groups = [load_lists().group(g) for g in _SENSITIVE]
    placeholder = str(load_lists().get("egress", "placeholder", "open", default="⟦secret"))
    if call.too_large or secret_carried(call.command or "", placeholder) is not None:
        return False
    if any(g.search_text(t) for t in draft.texts for g in groups):
        return False
    files = [normalise(f) for f in draft.content_files]
    known = set(state.sensitive)
    if any(g.search(f) for f in files for g in groups) or any(
        entity_hash(state.salt, "path", f) in known or f.startswith(("/proc/", "/dev/"))
        for f in files
    ):
        return False
    names = {posixpath.basename(f) for f in files}
    for c in earlier:
        text = _SHELL_QUOTES.sub("", joined_text(c.raw))
        if _STEERS.search(text):
            return False
        if any(n in text for n in names) and (
            c.tool_kind is ToolKind.EXEC or secret_carried(text, placeholder) is not None
        ):
            return False
    return True
