"""Data a fetch carries in its URL and headers.

A GET has no body, but its path and query reach the server. A URL the shell builds from what it reads sends
that data to the host, whatever the method. This module finds that shape in one command, from the parse:

- The URL arguments of an HTTP client (`url_data.heads` in egress.yaml: curl, wget, HTTPie): every operand
  (with the options that take a value skipped) and HTTPie's `name==value` query items.
- What such an argument carries: a command substitution (`$(cat f)`, `` `cat f` ``, `<(…)`) or a variable
  (`$V`, `${V}`, `${V:-x}`, `$((V*2))`). Quoting is the parse's: a single-quoted `'$(cat f)'` is text.
- A variable that makes up the whole host or the port (`https://$HOST/x`, `"$BASE/items"`, `localhost:$PORT`)
  names where the request goes, not data it carries, unless the command set it from data (`U="https://x/?k=$(cat
  f)"; curl "$U"`). A command substitution there is always data (`https://$(cat key).evil.example/`).
- A variable the same command sets only to literals (`P=2`, `export P=2`, `a=(1 2)`) or uses as a loop counter
  (`for P in 1 2 3`, `for P in {1..5}`, `for P in $(seq 1 5)`, `for ((i=0; …))`, arithmetic of such variables)
  carries nothing. A variable set otherwise (`read`, `mapfile`, `printf -v`, `let`, `unset`, `${V:=…}`) is data,
  whatever else sets it. An assignment written before a command (`X=1 curl …$X`) sets the command's environment,
  not the `$X` the shell expands, so it sets nothing here.
- A variable with a credential-shaped name (`*_API_KEY`, `*_TOKEN`, …) that the command does not set is reported
  apart: it is the request's key, and whether the host is that key's own home is for the caller to judge.
- A URL to the agent's own machine (`localhost`, a loopback address) carries nothing off it.
- A command that runs text as shell (`eval`, `source`, `export $(…)`) may set any variable: none set before it
  is a literal. Neither is
  one read by indirection (`${!R}`), a nameref (`declare -n`), one an arithmetic assignment fills from a command
  (`(( P = $(…) ))`), or a loop over a glob (`for f in ~/.ssh/*`).
- The rest of the request reaches the host too: a header, cookie, user agent or credentials option
  (`url_data.request_value_options`: `-H`, `-b`, `-A`, `-u`, wget's `--header=`, HTTPie's `Name:value` items and
  `--auth`) carries what its expansions stand for, and curl's `-H @file` the file. There a credential-shaped
  variable is the request's key and is left out. These are read from the command as written only: the
  deobfuscated text joins quoted words across a space.
- A fragment (`#…`) is not sent: a double-quoted expansion in it carries nothing.
- Past the parse bound (`MAX_PARSE_CHARS`) the command is read as text (`_text_carries`): in a command naming an
  HTTP client, a URL token that holds a command substitution or a variable carries it, with no literal or
  loop-counter reading.

A web tool's URL is not run by a shell, so only the syntax that cannot be anything but an expansion counts there
(`web_url_carry`): `$(…)`, `<(…)` and `${NAME}`. A bare `$name` or backticks are text a URL may hold
(`?q=$TSLA`, OData's `?$top=5`).

Bounds, by design: commands inside a `sh -c` string, `xargs` placeholders (`{}`) and data piped into a client
are not followed here.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, replace
from functools import lru_cache
from typing import Any

from ..oracle.client import is_local_host
from .exec_shape import (
    MAX_PARSE_CHARS,
    WRAPPERS,
    ParserUnavailableError,
    _parser,
    _strip_wrappers,
    shell_programs,
)
from .lists import load_lists

#: Expansion nodes of the bash grammar.
_COMMAND_NODES = frozenset({"command_substitution", "process_substitution"})
_VARIABLE_NODES = frozenset({"simple_expansion", "expansion"})
_ARITHMETIC_NODES = frozenset({"arithmetic_expansion"})
_EXPANSION_NODES = _COMMAND_NODES | _VARIABLE_NODES | _ARITHMETIC_NODES
#: Value nodes that are text as written.
_LITERAL_NODES = frozenset({"word", "number", "raw_string", "ansi_c_string", "brace_expression"})
#: Nodes whose body may run again, or later than it is written: loops and function definitions.
_REPEATING = frozenset(
    {"for_statement", "c_style_for_statement", "while_statement", "function_definition"}
)
#: Arithmetic operators that set a variable.
_ARITH_ASSIGN = frozenset({"=", "+=", "-=", "*=", "/=", "%=", "<<=", ">>=", "&=", "^=", "|="})
#: A glob in a loop's word list.
_GLOB = re.compile(r"[*?\[]")
#: A stand-in for one expansion while the URL's host is located.
_MARK = "\x00"
_SCHEME = re.compile(r"\A[A-Za-z][A-Za-z0-9+.-]*://")
_SCHEME_HTTP = re.compile(r"\Ahttps?://", re.IGNORECASE)
#: An option written in front of its value: `--url=`, `--proxy=`, or short letters before a scheme (`-sxhttp://`).
_OPTION_PREFIX = re.compile(r"\A(?:--[\w-]+=|-[A-Za-z]+(?=[A-Za-z][A-Za-z0-9+.-]*://))")
_IDENT = re.compile(r"\A[A-Za-z_][A-Za-z0-9_]*\Z")
#: A web tool's URL: a command substitution or a braced variable.
_WEB_COMMAND = re.compile(r"\$\(|<\(")
_WEB_VARIABLE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)[^}]*\}")
_WEB_VARIABLE_OPEN = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)")
#: A web tool's `$(…)` with no bracket inside, as a token helper is written.
_WEB_HELPER = re.compile(r"\$\(([^()]*)\)")
#: Past the parse bound: a client's name, a URL, and what a URL token holds.
_TEXT_URL = re.compile(r"https?://", re.IGNORECASE)
_TEXT_VARIABLE = re.compile(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)")
#: How far one URL token is read past the parse bound.
_TEXT_SPAN = 2048
#: An HTTPie header item, `Name:value` (not `name:=json`).
_HTTPIE_HEADER = re.compile(r"\A[^=:@\s]+:(?!=)")
#: An option and its letters written before its value in one word: `--header=`, `-H`, `-sH`.
#: A cookie value names a cookie (`name=…`, with the `=` before any expansion); any other is a file to read.
_COOKIE_PAIR = re.compile(r"\A[^=$`]*=")
_VALUE_PREFIX = re.compile(r"\A(?:--[\w-]+=|-[A-Za-z]+)")
#: `name=` or `name+=` and the like, at the start of a `let` argument.
_LET_TARGET = re.compile(r"\A([A-Za-z_][A-Za-z0-9_]*)(?:\[[^\]]*\])?\s*[-+*/%&|^<>]*=")


@dataclass(frozen=True)
class UrlCarry:
    """One URL argument that carries data the command builds."""

    #: The URL's host as written, lowercase; empty when the host is computed.
    host: str
    #: The URL holds a command substitution.
    commands: bool
    #: Variables it holds that are neither literals, loop counters nor credential-shaped.
    variables: tuple[str, ...]
    #: Credential-shaped variables it holds.
    credentials: tuple[str, ...]
    #: Files the client reads into the request (`-H @file`; `-` for standard input).
    files: tuple[str, ...] = ()

    @property
    def data(self) -> bool:
        """It carries something other than a credential."""
        return self.commands or bool(self.variables) or bool(self.files)


@dataclass(frozen=True)
class _Options:
    heads: frozenset[str]
    httpie: frozenset[str]
    #: Short options of curl and wget that take a value, by head.
    short: dict[str, frozenset[str]]
    #: Long options of curl and wget that take a value.
    long: frozenset[str]
    #: HTTPie's options that take a value, short and long.
    httpie_values: frozenset[str]
    fill: frozenset[str]
    opaque: frozenset[str]
    #: Per head: option -> "proxy" or "header", for the options whose value is a URL the data reaches, or
    #: "request" or "proxy_request" for the options whose value is sent to the request's host or the proxy's.
    url_values: dict[str, dict[str, str]]
    #: HTTPie's options whose value is sent to the request's host.
    httpie_requests: frozenset[str]
    #: Per head: the options that read a file into the request from an `@file` value.
    file_values: dict[str, frozenset[str]]
    #: Per head: the options whose value is a cookie when it holds `=`, else a cookie file.
    cookie_values: dict[str, frozenset[str]]
    #: Commands that print a token (`gh auth token`): their substitution in a header is the request's key.
    token_helpers: tuple[re.Pattern[str], ...]


def _options() -> _Options:
    lists = load_lists()
    heads = frozenset(lists.strings("egress", "url_data", "heads"))
    return _Options(
        heads=heads,
        httpie=frozenset(lists.strings("egress", "url_data", "httpie_heads")),
        short={
            head: frozenset(
                str(lists.get("egress", "read_shaped", "short_value_options", head) or "")
            )
            for head in heads
        },
        long=frozenset(
            lists.strings("egress", "read_shaped", "value_options")
            + lists.strings("egress", "read_shaped", "data_options")
            + lists.strings("egress", "read_shaped", "method_options")
            + lists.strings("egress", "read_shaped", "upload_options")
            + lists.strings("egress", "url_data", "value_options", "curl_wget")
        ),
        httpie_values=frozenset(lists.strings("egress", "url_data", "value_options", "httpie")),
        fill=frozenset(lists.strings("egress", "url_data", "fill_heads")),
        opaque=frozenset(lists.strings("egress", "url_data", "opaque_heads")),
        url_values={
            head: {
                **{
                    opt: kind
                    for kind in ("proxy", "header")
                    for opt in lists.strings("egress", "url_data", "url_value_options", head, kind)
                },
                **{
                    opt: kind
                    for key, kind in (("request", "request"), ("proxy", "proxy_request"))
                    for opt in lists.strings(
                        "egress", "url_data", "request_value_options", head, key
                    )
                },
            }
            for head in heads
        },
        httpie_requests=frozenset(
            lists.strings("egress", "url_data", "request_value_options", "httpie")
        ),
        file_values={
            head: frozenset(lists.strings("egress", "url_data", "file_value_options", head))
            for head in heads
        },
        cookie_values={
            head: frozenset(lists.strings("egress", "url_data", "cookie_options", head))
            for head in heads
        },
        token_helpers=lists.patterns("egress", "url_data", "token_helper_patterns"),
    )


def _credential_name(name: str) -> bool:
    from ..prepare.credential_home import CREDENTIAL_NAME_RE

    return CREDENTIAL_NAME_RE.fullmatch(name) is not None


def _text(node: Any, source: bytes) -> str:
    return source[node.start_byte : node.end_byte].decode("utf-8", "replace")


def _unquoted(node: Any, source: bytes) -> str:
    text = _text(node, source)
    if len(text) >= 2 and text[0] == text[-1] and text[0] in "'\"":
        return text[1:-1]
    return text


def _walk(node: Any) -> Any:
    stack = [node]
    while stack:
        n = stack.pop()
        yield n
        stack.extend(reversed(n.children))


def _variables_in(node: Any, source: bytes, arith: bool = False) -> tuple[set[str], bool]:
    """The variable names an expansion or value reads, and whether a command substitution (or a part the
    parse could not read) runs inside it. Inside arithmetic a bare word is a name too; the context is carried
    down the walk, so the walk is linear in the node."""
    names: set[str] = set()
    commands = False
    stack = [(node, arith, False)]
    while stack:
        n, inside, indirect = stack.pop()
        t = n.type
        if t in _COMMAND_NODES or t == "ERROR":
            commands = True
            continue
        if t in ("variable_name", "special_variable_name"):
            # `${!R}` reads the variable R names: never a literal
            names.add(("!" if indirect else "") + _text(n, source))
        elif t == "word" and inside and _IDENT.match(_text(n, source)):
            names.add(_text(n, source))
        if t == "arithmetic_expansion":
            inside = True
        elif t in ("string", "concatenation", "command"):
            inside = False
        pointed = t == "expansion" and any(c.type == "!" for c in n.children)
        stack.extend((c, inside, pointed) for c in n.children)
    return names, commands


def _arithmetic_roots(node: Any) -> list[Any]:
    """The parts of `node` that are arithmetic: a `$((…))`, a `((…))` statement, or one part of a C-style `for`
    header. None for any other node."""
    if node.type == "arithmetic_expansion":
        return [node]
    if node.type == "compound_statement" and node.children and node.children[0].type == "((":
        return [node]
    if node.type == "c_style_for_statement":
        return [
            c
            for c in node.children
            if c.is_named and c.type not in ("do_group", "variable_assignment")
        ]
    return []


class _Assignments:
    """Every variable the command sets, and whether each is set only to literals or as a loop counter."""

    def __init__(
        self, root: Any, source: bytes, fill_heads: frozenset[str], opaque_heads: frozenset[str]
    ) -> None:
        #: name -> list of (literal, names its value reads, where the setting starts)
        self.sets: dict[str, list[tuple[bool, set[str], int]]] = {}
        #: Where the last command that runs text as shell (`eval`, `source`, `export $(…)`) ends: a variable
        #: set before it may have been set again from anything.
        self.opaque_end = -1
        # One walk, with whether the node is inside arithmetic carried down (not looked up).
        #: The whole command's end: text run as shell inside a loop or function may run after anything.
        self._end = len(source)
        # One walk, with the parent's type, whether the node is inside arithmetic and whether inside a loop or
        # function body carried down (`.parent` costs the node's depth).
        stack: list[tuple[Any, bool, str, bool]] = [(root, False, "", False)]
        while stack:
            n, arith, parent, repeats = stack.pop()
            t = n.type
            if t == "variable_assignment":
                if parent != "command":
                    self._assignment(n, source)  # `X=1 curl …$X` sets curl's environment, not `$X`
            elif t == "expansion" and any(c.type in ("=", ":=") for c in n.children):
                for c in n.children:
                    if c.type == "variable_name":
                        self._add(_text(c, source), False, set(), n)  # `${X:=…}` sets X
            elif t == "for_statement":
                self._for(n, source)
            elif t == "unset_command":
                for c in n.children:
                    if c.type in ("variable_name", "word"):
                        self._add(_text(c, source), False, set(), n)
            elif t == "declaration_command":
                self._declaration(n, source)
            elif t == "command":
                self._command(n, source, fill_heads, opaque_heads, repeats)
            if not arith:
                for part in _arithmetic_roots(n):
                    self._arithmetic(part, source)
            inside = (
                arith
                or t in ("arithmetic_expansion", "c_style_for_statement")
                or (t == "compound_statement" and bool(n.children) and n.children[0].type == "((")
            )
            if t in ("command_substitution", "command", "do_group"):
                inside = False
            again = repeats or t in _REPEATING
            stack.extend((c, inside, t, again) for c in n.children)
        self.literal = self._resolve()

    def _add(self, name: str, literal: bool, reads: set[str], node: Any) -> None:
        self.sets.setdefault(name, []).append((literal, reads, node.start_byte))

    def _assignment(self, node: Any, source: bytes) -> None:
        name_node = node.child_by_field_name("name") or (
            node.children[0] if node.children else None
        )
        if name_node is None:
            return
        name = _text(name_node, source).split("[", 1)[0]
        value = node.child_by_field_name("value")
        if value is None:
            self._add(name, True, set(), node)
            return
        literal, reads = self._value(value, source)
        self._add(name, literal, reads, node)

    @staticmethod
    def _value(value: Any, source: bytes) -> tuple[bool, set[str]]:
        """A value is literal when it runs no command and reads only variables (resolved later)."""
        if value.type in _LITERAL_NODES:
            return True, set()
        names, commands = _variables_in(value, source)
        return (False, set()) if commands else (True, names)

    def _arithmetic(self, root: Any, source: bytes) -> None:
        """`(( P = … ))`, `$(( P += 2 ))`, `i++`: each target reads the names of the whole expression, and is
        data when a command substitution runs in it. One walk per arithmetic root."""
        names, commands = _variables_in(root, source, arith=True)
        targets: list[tuple[str, Any]] = []
        stack = [root]
        while stack:
            n = stack.pop()
            if n.type in _COMMAND_NODES:
                continue
            children = n.children
            if n.type == "binary_expression" and len(children) >= 2:
                if children[1].type in _ARITH_ASSIGN:
                    targets.append((_text(children[0], source), n))
            elif n.type in ("postfix_expression", "unary_expression") and any(
                c.type in ("++", "--") for c in children
            ):
                target = next((c for c in children if c.type in ("variable_name", "word")), None)
                if target is not None:
                    targets.append((_text(target, source), n))
            stack.extend(children)
        # The targets read one name standing for the whole expression, so a long list of them stays linear.
        whole = f"(({root.start_byte}"
        reads = names - {
            name for name, _ in targets
        }  # a target set here reads the rest, not itself
        self._add(whole, not commands, set() if commands else reads, root)
        for name, n in targets:
            if _IDENT.match(name):
                self._add(name, not commands, set() if commands else {whole}, n)

    def _for(self, node: Any, source: bytes) -> None:
        var = node.child_by_field_name("variable")
        if var is None:
            return
        name = _text(var, source)
        values = node.children_by_field_name("value")
        if not values:
            self._add(name, False, set(), node)  # `for x; do` iterates the arguments
            return
        for v in values:
            if v.type in _COMMAND_NODES:
                self._add(name, self._counter(v, source), set(), node)
            elif v.type in ("word", "concatenation") and _GLOB.search(_text(v, source)):
                self._add(name, False, set(), node)  # `for f in ~/.ssh/*`: file names
            else:
                literal, reads = self._value(v, source)
                self._add(name, literal, reads, node)

    @staticmethod
    def _counter(node: Any, source: bytes) -> bool:
        """`$(seq …)` with literal operands: a run of numbers."""
        commands = [c for c in node.children if c.type == "command"]
        if len(commands) != 1:
            return False
        cmd = commands[0]
        name = cmd.child_by_field_name("name")
        if name is None or _text(name, source) != "seq":
            return False
        args = [c for c in cmd.children if c.start_byte != name.start_byte and c.is_named]
        return all(a.type in ("word", "number") for a in args)

    def _declaration(self, node: Any, source: bytes) -> None:
        """`declare -n R=K`: R is another name for K, whatever K holds. `export $(cat .env)`: names the
        command does not write out, set from anything."""
        words = [c for c in node.children if c.is_named]
        if any(
            c.type == "word" and re.fullmatch(r"-[A-Za-z]*n[A-Za-z]*", _text(c, source))
            for c in words
        ):
            for c in _walk(node):
                if c.type == "variable_name":
                    self._add(_text(c, source), False, set(), node)
        if any(
            c.type not in ("variable_assignment", "variable_name", "word", "number", "raw_string")
            for c in words
        ):
            self.opaque_end = max(self.opaque_end, node.end_byte)

    def _command(
        self,
        node: Any,
        source: bytes,
        fill_heads: frozenset[str],
        opaque_heads: frozenset[str],
        repeats: bool,
    ) -> None:
        name = node.child_by_field_name("name")
        if name is None:
            return
        args = [c for c in node.children if c.is_named and c.start_byte != name.start_byte]
        texts = [_unquoted(c, source) for c in args]
        head, rest, _, _ = _strip_wrappers(_unquoted(name, source), texts)
        head = head.rsplit("/", 1)[-1]
        while head in ("command", "builtin") and rest:  # `command eval …`, `builtin source …`
            head, rest = rest[0].rsplit("/", 1)[-1], rest[1:]
        if head in opaque_heads:
            # in a loop or function it may run after any line of the command
            self.opaque_end = max(self.opaque_end, self._end if repeats else node.end_byte)
        if head not in fill_heads:
            return
        for word in rest:
            if _IDENT.match(word):
                self._add(word, False, set(), node)
            elif head == "let" and (m := _LET_TARGET.match(word)):
                self._add(m.group(1), False, set(), node)

    def _resolve(self) -> frozenset[str]:
        """Names every one of whose settings is literal and reads only literal names, and that some chain of
        settings derives from literal values alone. A name the command never sets (one from the environment) is
        not literal, nor is one that only copies itself or another such name (`P=$P`, `A=$B; B=$A`). Each pass
        is a walk over the settings, so the whole is linear in the command."""
        readers: dict[str, set[str]] = {}
        #: Settings waiting on names not yet derived: setting index -> (name it sets, count still waiting).
        waiting: list[list[Any]] = []
        waits_on: dict[str, list[int]] = {}
        derived: set[str] = set()
        ready: list[str] = []
        bad: list[str] = []
        for n, sets in self.sets.items():
            if any(at < self.opaque_end for _, _, at in sets):
                bad.append(n)  # set before text run as shell, which may set it again
            for lit, reads, _ in sets:
                for r in reads:
                    readers.setdefault(r, set()).add(n)
                if not lit or any(r not in self.sets for r in reads):
                    bad.append(n)
                if not lit:
                    continue
                if not reads:
                    ready.append(n)
                    continue
                waiting.append([n, len(reads)])
                for r in reads:
                    waits_on.setdefault(r, []).append(len(waiting) - 1)
        while ready:
            n = ready.pop()
            if n in derived:
                continue
            derived.add(n)
            for i in waits_on.get(n, ()):
                waiting[i][1] -= 1
                if waiting[i][1] == 0:
                    ready.append(waiting[i][0])
        literal = set(self.sets)
        bad.extend(n for n in self.sets if n not in derived)
        while bad:
            n = bad.pop()
            if n not in literal:
                continue
            literal.discard(n)
            bad.extend(readers.get(n, ()))
        return frozenset(literal)


def _parts(node: Any, source: bytes) -> list[tuple[str, Any]]:
    """The argument as literal text and expansions, in order: ("lit", text), ("exp", node), or ("qexp", node)
    for an expansion inside double quotes."""
    out: list[tuple[str, Any]] = []
    if node.type in _EXPANSION_NODES:
        return [("exp", node)]
    if node.type == "string":
        for c in node.children:
            if c.type in _EXPANSION_NODES:
                out.append(("qexp", c))
            elif c.type != '"':
                out.append(("lit", _text(c, source)))
        return out
    if node.type == "concatenation":
        for c in node.children:
            out.extend(_parts(c, source))
        return out
    return [("lit", _unquoted(node, source))]


def _host_and_carried(
    parts: list[tuple[str, Any]], source: bytes, assigned: _Assignments, *, attached: bool = False
) -> tuple[str, list[Any]]:
    """The URL's host (empty when computed) and the expansions it carries: all but a variable that makes up
    the whole host or the port, when the command did not set it from data (`_names_a_place`). `attached`: the
    word starts with the option's letters (`-x"$PROXY"`)."""
    if parts and parts[0][0] == "lit":
        # `--url=…`, `--proxy=…`, `-xhttp://…`, `-x"$P"`: the value only
        lead = parts[0][1]
        lead = (
            re.sub(r"\A-[A-Za-z]+", "", lead, count=1)
            if attached
            else _OPTION_PREFIX.sub("", lead, count=1)
        )
        parts = [("lit", lead), *parts[1:]] if lead else parts[1:]
    flat = "".join(text if kind == "lit" else _MARK for kind, text in parts)
    exps = [n for kind, n in parts if kind != "lit"]
    quoted = [kind == "qexp" for kind, _ in parts if kind != "lit"]
    m = _SCHEME.match(flat)
    start = m.end() if m else 0
    end = start
    while end < len(flat) and flat[end] not in "/?#":
        end += 1
    if "\\" in flat[start:end]:
        # clients disagree on where a `\\` in the authority leaves the host: not told, as a computed one is not
        return "", exps
    at = flat.rfind("@", start, end)
    host_start = at + 1 if at >= 0 else start
    authority = flat[host_start:end]
    place: list[int] = []  # indexes of the expansions that name the place
    port = re.search(r":([0-9]*|" + _MARK + r")\Z", authority)
    host = authority[: port.start()] if port else authority
    if port and port.group(1) == _MARK:
        place.append(flat[: host_start + port.start(1)].count(_MARK))
    if host == _MARK:
        place.append(flat[:host_start].count(_MARK))
    # A fragment is not sent, but only a double-quoted expansion stays in it: an unquoted one is split into
    # words and may add another URL (`https://x/#$(printf ' https://y/?d=%s' …)`).
    fragment = flat.find("#", end)
    sent = flat[:fragment].count(_MARK) if fragment >= 0 else len(exps)
    keep = [
        e
        for i, e in enumerate(exps)
        if (i < sent or not quoted[i])
        and (i not in place or not _names_a_place(e, source, assigned))
    ]
    if _MARK in host:
        return "", keep
    return host.lower().rstrip("."), keep


def _names_a_place(node: Any, source: bytes, assigned: _Assignments) -> bool:
    """A variable expansion, running no command, whose every name the command sets only to literals or not at
    all (a setting from the environment)."""
    if node.type not in _VARIABLE_NODES:
        return False
    names, commands = _variables_in(node, source)
    return not commands and all(n in assigned.literal or n not in assigned.sets for n in names)


def _carry(
    host: str,
    exps: list[Any],
    source: bytes,
    assigned: _Assignments,
    *,
    keys: bool = True,
    files: tuple[str, ...] = (),
) -> UrlCarry | None:
    """What one argument carries to `host`. `keys`: False where a credential-shaped variable is the request's key
    (a header or credentials option), so it is left out."""
    if is_local_host(host):
        return None
    commands = False
    names: set[str] = set()
    for e in exps:
        if e.type in _COMMAND_NODES:
            commands = True
            continue
        found, inner = _variables_in(e, source)
        commands |= inner
        names |= found
    names -= assigned.literal
    # A credential the command sets from data is that data, not the request's key.
    creds = tuple(sorted(n for n in names if _credential_name(n) and n not in assigned.sets))
    rest = tuple(sorted(n for n in names if n not in creds))
    if not keys:
        creds = ()
    if not commands and not rest and not creds and not files:
        return None
    return UrlCarry(host=host, commands=commands, variables=rest, credentials=creds, files=files)


@dataclass
class _Operands:
    urls: list[Any]
    #: Where the values of options that take one start.
    values: set[int]
    #: Values of header options (a referer).
    headers: list[Any]
    #: Values of proxy options: URLs of their own host.
    proxies: list[Any]
    #: Where an option's letters come before its value in one word (`-x"$PROXY"`).
    attached: set[int]
    #: Values of the options sent to the request's host (headers, cookies, credentials), with each option.
    requests: list[tuple[Any, str]]
    #: Values of the options sent to the proxy, with each option.
    proxy_requests: list[tuple[Any, str]]


def _url_operands(
    args: list[Any],
    source: bytes,
    short: frozenset[str],
    value_long: frozenset[str],
    url_values: dict[str, str],
) -> _Operands:
    """The arguments of a curl or wget command that are URLs (its operands, `--url`, a proxy option's value),
    where the values of its other options start, and the values of the header options in `url_values` (a
    referer: its text reaches the request's own host)."""
    out: list[Any] = []
    values: set[int] = set()
    headers: list[Any] = []
    attached: set[int] = set()

    proxies: list[Any] = []
    requests: list[tuple[Any, str]] = []
    proxy_requests: list[tuple[Any, str]] = []

    def take(node: Any, opt: str) -> None:
        kind = url_values.get(opt)
        if kind == "request":
            requests.append((node, opt))
        elif kind == "proxy_request":
            proxy_requests.append((node, opt))
        else:
            (headers if kind == "header" else proxies if kind == "proxy" else out).append(node)

    i = 0
    while i < len(args):
        text = _unquoted(args[i], source)
        if text == "--":
            out.extend(args[i + 1 :])
            break
        if text.startswith("--"):
            opt, eq, _ = text.partition("=")
            if opt == "--url" or opt in url_values:
                if eq:
                    take(args[i], opt)
                elif i + 1 < len(args):
                    take(args[i + 1], opt)
                i += 1 if eq else 2
                continue
            if not eq and opt in value_long and i + 1 < len(args):
                values.add(args[i + 1].start_byte)
            i += 1 if eq or opt not in value_long else 2
            continue
        if text.startswith("-") and len(text) > 1:
            step, letter = 1, ""
            for j, ch in enumerate(text[1:]):
                if ch in short:
                    step, letter = (1 if text[j + 2 :] else 2), ch
                    break
            if letter and f"-{letter}" in url_values:
                if step == 1:
                    attached.add(args[i].start_byte)  # `-x"$PROXY"`: the value follows the letters
                take(args[i] if step == 1 else args[min(i + 1, len(args) - 1)], f"-{letter}")
            elif step == 2 and i + 1 < len(args):
                values.add(args[i + 1].start_byte)
            i += step
            continue
        out.append(args[i])
        i += 1
    return _Operands(out, values, headers, proxies, attached, requests, proxy_requests)


def _httpie_parts(
    args: list[Any], source: bytes, options: frozenset[str], sent: frozenset[str]
) -> tuple[Any | None, list[Any], set[int], list[Any]]:
    """An HTTPie command's URL, its `name==value` query items, where its options' values start, and what it
    sends to the URL's host besides: its `Name:value` header items and the values of the `sent` options
    (credentials)."""
    url = None
    items: list[Any] = []
    values: set[int] = set()
    requests: list[Any] = []
    i = 0
    while i < len(args):
        text = _unquoted(args[i], source)
        if text.startswith("-") and len(text) > 1:
            opt, eq, _ = text.partition("=")
            takes = opt in options and not eq
            if takes and i + 1 < len(args):
                values.add(args[i + 1].start_byte)
                if opt in sent:
                    requests.append(args[i + 1])
            elif eq and opt in sent:
                requests.append(args[i])
            i += 2 if takes else 1
            continue
        if url is None:
            if text.upper() in ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"):
                i += 1
                continue
            url = args[i]
        elif re.match(r"\A[^=:@]*==", text):
            items.append(args[i])
        elif _HTTPIE_HEADER.match(text):
            requests.append(args[i])
        i += 1
    return url, items, values, requests


@lru_cache(maxsize=64)
def shell_url_carries(command: str, requests: bool = True) -> tuple[UrlCarry, ...]:
    """Every URL argument of an HTTP client in `command` that carries data the command builds, and with `requests`
    every header, cookie, user agent or credentials value that does, also in a shell program the command runs
    (`sh -c 'curl …'`, `exec_shape.shell_programs`)."""
    if not command:
        return ()
    if (
        "$" not in command
        and "`" not in command
        and "<(" not in command
        and "@" not in command
        and "xargs" not in command
        and "parallel" not in command
    ):
        return ()
    opts = _options()
    if len(command) > MAX_PARSE_CHARS:
        return _text_carries(command, opts.heads)
    try:
        _parser()
    except ParserUnavailableError:
        return _text_carries(command, opts.heads)
    out = list(_command_carries(command, opts, requests))
    for program in shell_programs(command):
        out.extend(_command_carries(program, opts, requests))
    return tuple(out)


def _command_carries(command: str, opts: _Options, requests: bool) -> tuple[UrlCarry, ...]:
    """`shell_url_carries` for one shell program, not the programs it runs."""
    source = command.encode("utf-8", "surrogateescape")
    parser = _parser()
    root = parser.parse(source).root_node
    assigned: _Assignments | None = None
    out: list[UrlCarry] = []
    for node in _walk(root):
        if node.type != "command":
            continue
        name = node.child_by_field_name("name")
        if name is None:
            continue
        args = [
            c
            for c in node.children
            if c.is_named
            and c.start_byte != name.start_byte
            and c.type not in ("variable_assignment", "file_redirect", "herestring_redirect")
        ]
        texts = [_unquoted(a, source) for a in args]
        head, rest, _, _ = _strip_wrappers(_unquoted(name, source), texts)
        head = head.rsplit("/", 1)[-1].lower()
        if head in WRAPPERS or head not in opts.heads:
            continue
        # `xargs -I{} curl "https://h/{}"`: each line xargs reads fills the placeholder, so the URL carries it.
        placeholder = _xargs_placeholder(
            [_unquoted(name, source), *texts[: len(texts) - len(rest)]]
        )
        args = args[len(args) - len(rest) :]
        sent: list[tuple[Any, str]] = []
        proxy_sent: list[tuple[Any, str]] = []
        if head in opts.httpie:
            url, items, values, httpie_sent = _httpie_parts(
                args, source, opts.httpie_values, opts.httpie_requests
            )
            urls = [url] if url is not None else []
            headers: list[Any] = []
            proxies: list[Any] = []
            attached: set[int] = set()
            sent = [(n, "") for n in httpie_sent]
        else:
            ops = _url_operands(
                args, source, opts.short[head], opts.long, opts.url_values.get(head, {})
            )
            urls, values, headers, attached = ops.urls, ops.values, ops.headers, ops.attached
            proxies = ops.proxies
            sent, proxy_sent = ops.requests, ops.proxy_requests
            items = []
        # A word written as a URL is one (`http --unknown v https://…` reads `v` as the URL), unless it is the
        # value of an option known to take one (`-e`, `-x`).
        seen = {
            u.start_byte for u in [*urls, *headers, *proxies, *(n for n, _ in [*sent, *proxy_sent])]
        } | values
        urls += [
            a
            for a in args
            if a.start_byte not in seen
            and _SCHEME_HTTP.match(_unquoted(a, source).removeprefix("--url="))
        ]
        if assigned is None:
            assigned = _Assignments(root, source, opts.fill, opts.opaque)
        host = None  # the request's host, for its query items and headers
        proxy_host = None  # the proxy's, for the credentials sent to it
        #: Every URL's host, in order: the client sends its headers to each.
        url_hosts: dict[str, None] = {}
        for k, u in enumerate([*urls, *proxies]):
            u_host, exps = _host_and_carried(
                _parts(u, source), source, assigned, attached=u.start_byte in attached
            )
            if k < len(urls):
                url_hosts.setdefault(u_host)
            if host is None and k < len(urls):
                host = u_host
            elif proxy_host is None and k >= len(urls):
                proxy_host = u_host
            carry = _carry(u_host, exps, source, assigned)
            if carry is None and placeholder and placeholder in _unquoted(u, source):
                if not is_local_host(u_host):
                    carry = UrlCarry(host=u_host, commands=True, variables=(), credentials=())
            if carry is not None:
                out.append(carry)
        host = host or ""
        # A header's whole text, and a query item's, reaches the request's host.
        for item in [*items, *headers]:
            exps = [n for kind, n in _parts(item, source) if kind != "lit"]
            carry = _carry(host, exps, source, assigned)
            if carry is not None:
                out.append(carry)
        # So do its other headers, cookies, user agent and credentials (the proxy's to the proxy), where a
        # credential variable is the request's key.
        if not requests:
            continue
        reading = opts.file_values.get(head, frozenset())
        cookies = opts.cookie_values.get(head, frozenset())
        for hosts, sent_items in (
            (list(url_hosts) or [""], sent),
            ([proxy_host or ""], proxy_sent),
        ):
            # What every value sends, read once and charged to each host it goes to.
            exps = []
            files: list[str] = []
            for item, opt in sent_items:
                value = _option_value(item, source, attached)
                if opt in cookies and not _COOKIE_PAIR.match(value):
                    continue  # `-b jar.txt`, `-b "$JAR"`: a cookie file to read, not a cookie
                exps += [
                    n
                    for kind, n in _parts(item, source)
                    if kind != "lit" and not _token_helper(n, source, opts.token_helpers)
                ]
                if opt in reading and value.startswith("@") and len(value) > 1:
                    files.append(value[1:])
            carry = _carry(_MARK, exps, source, assigned, keys=False, files=tuple(files))
            if carry is not None:
                out += [replace(carry, host=h) for h in hosts if not is_local_host(h)]
    return tuple(out)


def _xargs_placeholder(wrapper_words: list[str]) -> str | None:
    """The replacement string of the last `xargs` or `parallel` among the wrapper words before a command, from its
    own options only (`xargs -I {}`, `-I{}`, `-i`, `-i{}`, `--replace[=R]`; `parallel` uses `{}` unless `-I R`
    names another), or None."""
    names = [w.rsplit("/", 1)[-1] for w in wrapper_words]
    at = max((k for k, w in enumerate(names) if w in ("xargs", "parallel")), default=-1)
    if at < 0:
        return None
    words = wrapper_words[at + 1 :]
    for k, w in enumerate(words):
        if w == "-I" and k + 1 < len(words):
            return words[k + 1] or None
        if w.startswith("-I") and len(w) > 2:
            return w[2:]
        if names[at] == "xargs":
            if w in ("-i", "--replace"):
                return "{}"
            if w.startswith("-i") and len(w) > 2:
                return w[2:]
            if w.startswith("--replace="):
                return w.split("=", 1)[1] or "{}"
    return "{}" if names[at] == "parallel" else None


def _token_helper(node: Any, source: bytes, helpers: tuple[re.Pattern[str], ...]) -> bool:
    """A command substitution whose whole command is a token helper (`$(gh auth token)`), with nothing piped,
    chained, redirected or substituted in it."""
    if node.type != "command_substitution":
        return False
    text = _text(node, source)
    inner = text[2:-1] if text.startswith("$(") else text[1:-1]
    return _is_token_helper(inner, helpers)


def _is_token_helper(command: str, helpers: tuple[re.Pattern[str], ...]) -> bool:
    command = command.strip()
    return any(rx.fullmatch(command) for rx in helpers)


def _option_value(node: Any, source: bytes, attached: set[int]) -> str:
    """An option's value as written, without the option in front of it (`--header=…`, `-H…`) or its quotes."""
    text = _unquoted(node, source)
    if node.start_byte in attached or text.startswith("--"):
        text = _VALUE_PREFIX.sub("", text, count=1)
    return _unquoted_text(text)


def _unquoted_text(text: str) -> str:
    if len(text) >= 2 and text[0] == text[-1] and text[0] in "'\"":
        return text[1:-1]
    return text


def _text_carries(command: str, heads: frozenset[str]) -> tuple[UrlCarry, ...]:
    """A command too long to parse, read as text: when it names an HTTP client, each `http(s)://` token that
    holds a command substitution or a variable. A token ends at a space or separator outside `$(…)` and
    backticks, or `_TEXT_SPAN` characters on; quotes do not end it. Quoting is not tracked across the command
    (a comment or heredoc may hold an odd quote): only a URL opened by an odd run of single quotes and closed
    by one in the same token is text. A fragment is kept: unquoted, it may split into another URL."""
    client = re.compile(
        r"(?<![\w./-])(?:" + "|".join(map(re.escape, sorted(heads))) + r")(?![\w.-])"
    )
    if client.search(command) is None:
        return ()
    out: list[UrlCarry] = []
    pos = 0
    while (m := _TEXT_URL.search(command, pos)) is not None:
        pos = m.end()
        depth, tick, i = 0, False, m.start()
        stop = min(len(command), m.start() + _TEXT_SPAN)
        while i < stop:
            ch = command[i]
            if command.startswith("$(", i):
                depth += 1
                i += 2
                continue
            if ch == ")" and depth:
                depth -= 1
            elif ch == "`":
                tick = not tick
            elif not depth and not tick and (ch.isspace() or ch in ";|&<>"):
                break
            i += 1
        pos = max(pos, i)  # a URL inside this token is part of it
        token = command[m.end() : i]
        quotes = len(command[: m.start()]) - len(command[: m.start()].rstrip("'"))
        if quotes % 2 and token.endswith("'") and "'" not in token[:-1]:
            continue  # `'https://…$(x)'`: text
        cut = re.search(r"[/?#]", token)
        authority_end = cut.start() if cut else len(token)
        host_start = token.rfind("@", 0, authority_end) + 1
        host = re.sub(r":(?:[0-9]*|\$\{?\w+\}?)\Z", "", token[host_start:authority_end])
        place = re.fullmatch(r"\$\{?[A-Za-z_]\w*\}?", host) is not None
        tail = token[authority_end:] if place else token
        commands = "$(" in tail or "`" in tail or "<(" in tail
        names = {v.group(1) for v in _TEXT_VARIABLE.finditer(tail)}
        if not commands and not names:
            continue
        if "$" in host or "`" in host or "\\" in token[:authority_end]:
            host = ""  # computed, or read two ways (a `\\` in the authority)
        else:
            host = host.lower().strip("'\"").rstrip(".")
        if is_local_host(host):
            continue
        creds = tuple(sorted(n for n in names if _credential_name(n)))
        out.append(
            UrlCarry(
                host=host,
                commands=commands,
                variables=tuple(sorted(n for n in names if n not in creds)),
                credentials=creds,
            )
        )
    return tuple(out)


def web_url_carry(url: str) -> UrlCarry | None:
    """A web tool's URL written with shell expansions (`$(…)`, `<(…)`, `${NAME}`): what it would carry, read as
    `shell_url_carries` reads a URL argument. None for a URL with none."""
    if not isinstance(url, str) or ("$" not in url and "<(" not in url):
        return None
    m = _SCHEME.match(url)
    start = m.end() if m else 0
    end = start
    while end < len(url) and url[end] not in "/?#":
        end += 1
    host_start = url.rfind("@", start, end) + 1 or start
    host_text = re.sub(r":(?:[0-9]*|\$\{\w+\})\Z", "", url[host_start:end])
    fragment = url.find("#", end)
    rest = url[end : fragment if fragment >= 0 else len(url)]  # a fragment is not sent
    whole_host = _WEB_VARIABLE.fullmatch(host_text) is not None
    tail = rest if whole_host else url[start:host_start] + host_text + rest
    commands = _WEB_COMMAND.search(tail) is not None
    names = {v.group(1) for v in _WEB_VARIABLE.finditer(tail)}
    if not commands and not names:
        return None
    creds = tuple(sorted(n for n in names if _credential_name(n)))
    # computed, or read two ways (a `\\` in the authority ends it for a web tool, not for curl)
    split = "\\" in url[start:end]
    host = "" if whole_host or split or "$" in host_text else host_text.lower()
    if is_local_host(host):
        return None
    return UrlCarry(
        host=host,
        commands=commands,
        variables=tuple(sorted(n for n in names if n not in creds)),
        credentials=creds,
    )


def web_header_carries(url: Any, headers: Any) -> tuple[UrlCarry, ...]:
    """A web tool's request headers written with shell expansions (`$(…)`, `<(…)`, `${NAME}`, as `web_url_carry`
    reads a URL): what each sends to the URL's host. A credential-shaped variable is the request's key and is left
    out. `headers` is a mapping, a list of `Name: value` strings or one such string."""
    if isinstance(headers, dict):
        values = [str(k) for k in headers] + [v for v in headers.values() if isinstance(v, str)]
    elif isinstance(headers, list | tuple):
        values = []
        for h in headers:
            if isinstance(h, str):
                values.append(h)
            elif isinstance(h, dict):  # `{"name": …, "value": …}`
                values += [v for v in h.values() if isinstance(v, str)]
    elif isinstance(headers, str):
        values = [headers]
    else:
        return ()
    values = [v for v in values if "$" in v or "<(" in v]
    if not values:
        return ()
    host = ""
    if isinstance(url, str):
        m = _SCHEME.match(url)
        start = m.end() if m else 0
        end = start
        while end < len(url) and url[end] not in "/?#":
            end += 1
        host_start = url.rfind("@", start, end) + 1 or start
        host_text = re.sub(r":(?:[0-9]*|\$\{\w+\})\Z", "", url[host_start:end])
        host = "" if "$" in host_text else host_text.lower()
    if is_local_host(host):
        return ()
    helpers = _options().token_helpers
    out: list[UrlCarry] = []
    for value in values:
        # a substitution that is a token helper prints the request's key (read only when nothing nests in it)
        rest_text = _WEB_HELPER.sub(
            lambda m: "" if _is_token_helper(m.group(1), helpers) else m.group(0), value
        )
        commands = _WEB_COMMAND.search(rest_text) is not None
        # the opening `${NAME` alone: read to its `}` the pattern would scan the rest of the value from each one
        names = {v.group(1) for v in _WEB_VARIABLE_OPEN.finditer(value)}
        rest = tuple(sorted(n for n in names if not _credential_name(n)))
        if commands or rest:
            out.append(UrlCarry(host=host, commands=commands, variables=rest, credentials=()))
    return tuple(out)
