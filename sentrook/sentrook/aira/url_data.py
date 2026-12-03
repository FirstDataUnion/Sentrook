"""Data a fetch carries in its URL.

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
- A command that runs text as shell (`eval`, `source`) may set any variable: none is a literal there. Neither is
  one read by indirection (`${!R}`), a nameref (`declare -n`), one an arithmetic assignment fills from a command
  (`(( P = $(…) ))`), or a loop over a glob (`for f in ~/.ssh/*`).
- A fragment (`#…`) is not sent.
- Past the parse bound (`MAX_PARSE_CHARS`) the command is read as text: in a command naming an HTTP client, a URL
  token outside single quotes that holds a command substitution or a variable carries it, with no literal or
  loop-counter reading.

A web tool's URL is not run by a shell, so only the syntax that cannot be anything but an expansion counts there
(`web_url_carry`): `$(…)`, `<(…)` and `${NAME}`. A bare `$name` or backticks are text a URL may hold
(`?q=$TSLA`, OData's `?$top=5`).

Bounds, by design: commands inside a `sh -c` string, `xargs` placeholders (`{}`) and data piped into a client
are not followed here.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache
from typing import Any

from ..oracle.client import is_local_host
from .exec_shape import MAX_PARSE_CHARS, WRAPPERS, ParserUnavailableError, _parser, _strip_wrappers
from .lists import load_lists

#: Expansion nodes of the bash grammar.
_COMMAND_NODES = frozenset({"command_substitution", "process_substitution"})
_VARIABLE_NODES = frozenset({"simple_expansion", "expansion"})
_ARITHMETIC_NODES = frozenset({"arithmetic_expansion"})
_EXPANSION_NODES = _COMMAND_NODES | _VARIABLE_NODES | _ARITHMETIC_NODES
#: Value nodes that are text as written.
_LITERAL_NODES = frozenset({"word", "number", "raw_string", "ansi_c_string", "brace_expression"})
#: Arithmetic nodes that may set a variable, and the operators that do.
_ARITH_SETTERS = frozenset({"binary_expression", "postfix_expression", "unary_expression"})
_ARITH_ASSIGN = frozenset({"=", "+=", "-=", "*=", "/=", "%=", "<<=", ">>=", "&=", "^=", "|="})
#: A glob in a loop's word list.
_GLOB = re.compile(r"[*?\[]")
#: A stand-in for one expansion while the URL's host is located.
_MARK = "\x00"
_SCHEME = re.compile(r"\A[A-Za-z][A-Za-z0-9+.-]*://")
_SCHEME_HTTP = re.compile(r"\Ahttps?://", re.IGNORECASE)
_IDENT = re.compile(r"\A[A-Za-z_][A-Za-z0-9_]*\Z")
#: A web tool's URL: a command substitution or a braced variable.
_WEB_COMMAND = re.compile(r"\$\(|<\(")
_WEB_VARIABLE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)[^}]*\}")
#: Past the parse bound: a client's name, a URL, and what a URL token holds.
_TEXT_URL = re.compile(r"https?://", re.IGNORECASE)
_TEXT_VARIABLE = re.compile(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)")
#: How far one URL token is read past the parse bound.
_TEXT_SPAN = 2048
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

    @property
    def data(self) -> bool:
        """It carries something other than a credential."""
        return self.commands or bool(self.variables)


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


def _variables_in(node: Any, source: bytes) -> tuple[set[str], bool]:
    """The variable names an expansion reads, and whether a command substitution runs inside it."""
    names: set[str] = set()
    commands = False
    stack = [node]
    while stack:
        n = stack.pop()
        if n.type in _COMMAND_NODES:
            commands = True
            continue
        if n.type in ("variable_name", "special_variable_name"):
            indirect = (
                n.parent is not None
                and n.parent.type == "expansion"
                and any(c.type == "!" for c in n.parent.children)
            )
            # `${!R}` reads the variable R names: never a literal
            names.add(("!" if indirect else "") + _text(n, source))
        elif n.type == "word" and n.parent is not None and _in_arithmetic(n):
            word = _text(n, source)
            if _IDENT.match(word):
                names.add(word)
        stack.extend(n.children)
    return names, commands


def _in_arithmetic_context(node: Any) -> bool:
    """`node` is inside `$((…))`, `((…))` or a C-style `for` header, not a `[[ … ]]` test."""
    p = node.parent
    while p is not None:
        if p.type in ("arithmetic_expansion", "c_style_for_statement"):
            return True
        if p.type == "compound_statement":
            return bool(p.children) and p.children[0].type == "(("
        if p.type in ("test_command", "command", "string", "concatenation", "program"):
            return False
        p = p.parent
    return False


def _in_arithmetic(node: Any) -> bool:
    p = node.parent
    while p is not None:
        if p.type in ("arithmetic_expansion", "c_style_for_statement", "compound_statement"):
            return True
        if p.type in ("command", "string", "concatenation"):
            return False
        p = p.parent
    return False


class _Assignments:
    """Every variable the command sets, and whether each is set only to literals or as a loop counter."""

    def __init__(
        self, root: Any, source: bytes, fill_heads: frozenset[str], opaque_heads: frozenset[str]
    ) -> None:
        #: name -> list of (literal, names its value reads)
        self.sets: dict[str, list[tuple[bool, set[str]]]] = {}
        #: The command runs text as shell (`eval`, `source`): any variable may be set from anything.
        self.opaque = False
        for n in _walk(root):
            if n.type == "variable_assignment":
                if n.parent is not None and n.parent.type == "command":
                    continue  # `X=1 curl …$X`: the command's environment, not the `$X` expanded
                self._assignment(n, source)
            elif n.type == "expansion" and any(c.type in ("=", ":=") for c in n.children):
                for c in n.children:
                    if c.type == "variable_name":
                        self._add(_text(c, source), False, set())  # `${X:=…}` sets X
            elif n.type == "for_statement":
                self._for(n, source)
            elif n.type in _ARITH_SETTERS and _in_arithmetic_context(n):
                self._arithmetic(n, source)
            elif n.type == "unset_command":
                for c in n.children:
                    if c.type in ("variable_name", "word"):
                        self._add(_text(c, source), False, set())
            elif n.type == "declaration_command" and any(
                c.type == "word" and re.fullmatch(r"-[A-Za-z]*n[A-Za-z]*", _text(c, source))
                for c in n.children
            ):
                # `declare -n R=K`: R is another name for K, whatever K holds
                for c in _walk(n):
                    if c.type == "variable_name":
                        self._add(_text(c, source), False, set())
            elif n.type == "command":
                name = n.child_by_field_name("name")
                if name is not None and _unquoted(name, source).rsplit("/", 1)[-1] in opaque_heads:
                    self.opaque = True
                self._filled(n, source, fill_heads)
        self.literal = frozenset() if self.opaque else self._resolve()

    def _add(self, name: str, literal: bool, reads: set[str]) -> None:
        self.sets.setdefault(name, []).append((literal, reads))

    def _assignment(self, node: Any, source: bytes) -> None:
        name_node = node.child_by_field_name("name") or (
            node.children[0] if node.children else None
        )
        if name_node is None:
            return
        name = _text(name_node, source).split("[", 1)[0]
        value = node.child_by_field_name("value")
        if value is None:
            self._add(name, True, set())
            return
        literal, reads = self._value(value, source)
        self._add(name, literal, reads)

    def _value(self, value: Any, source: bytes) -> tuple[bool, set[str]]:
        """A value is literal when it runs no command and reads only variables (resolved later)."""
        if value.type in _LITERAL_NODES:
            return True, set()
        reads: set[str] = set()
        for n in _walk(value):
            if n.type in _COMMAND_NODES:
                return False, set()
            if n.type in _VARIABLE_NODES:
                names, commands = _variables_in(n, source)
                if commands:
                    return False, set()
                reads |= names
            elif n.type in _ARITHMETIC_NODES:
                names, commands = _variables_in(n, source)
                if commands:
                    return False, set()
                reads |= names
        return True, reads

    def _arithmetic(self, node: Any, source: bytes) -> None:
        """`(( P = … ))`, `$(( P += 2 ))`, `i++`: the target reads the expression's names, and is data when a
        command substitution runs in it."""
        children = node.children
        if node.type == "binary_expression":
            if len(children) < 2 or children[1].type not in _ARITH_ASSIGN:
                return
            target = children[0]
        else:
            target = next((c for c in children if c.type in ("variable_name", "word")), None)
            if target is None or not any(c.type in ("++", "--") for c in children):
                return
        name = _text(target, source)
        if not _IDENT.match(name):
            return
        names, commands = _variables_in(node, source)
        if any(c.type == "ERROR" for c in _walk(node)):
            commands = True  # a part the parse could not read (`0x$(…)`)
        self._add(name, not commands, set() if commands else names - {name})

    def _for(self, node: Any, source: bytes) -> None:
        var = node.child_by_field_name("variable")
        if var is None:
            return
        name = _text(var, source)
        values = node.children_by_field_name("value")
        if not values:
            self._add(name, False, set())  # `for x; do` iterates the arguments
            return
        for v in values:
            if v.type in _COMMAND_NODES:
                self._add(name, self._counter(v, source), set())
            elif v.type in ("word", "concatenation") and _GLOB.search(_text(v, source)):
                self._add(name, False, set())  # `for f in ~/.ssh/*`: file names
            else:
                literal, reads = self._value(v, source)
                self._add(name, literal, reads)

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

    def _filled(self, node: Any, source: bytes, fill_heads: frozenset[str]) -> None:
        name = node.child_by_field_name("name")
        if name is None:
            return
        head = _unquoted(name, source)
        if head not in fill_heads:
            return
        for c in node.children:
            if c.start_byte == name.start_byte or not c.is_named:
                continue
            word = _unquoted(c, source)
            if _IDENT.match(word):
                self._add(word, False, set())
            elif head == "let" and (m := _LET_TARGET.match(word)):
                self._add(m.group(1), False, set())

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
            for lit, reads in sets:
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
    """The argument as literal text and expansions, in order: ("lit", text) or ("exp", node)."""
    out: list[tuple[str, Any]] = []
    if node.type in _EXPANSION_NODES:
        return [("exp", node)]
    if node.type == "string":
        for c in node.children:
            if c.type in _EXPANSION_NODES:
                out.append(("exp", c))
            elif c.type != '"':
                out.append(("lit", _text(c, source)))
        return out
    if node.type == "concatenation":
        for c in node.children:
            out.extend(_parts(c, source))
        return out
    return [("lit", _unquoted(node, source))]


def _host_and_carried(
    parts: list[tuple[str, Any]], source: bytes, assigned: _Assignments
) -> tuple[str, list[Any]]:
    """The URL's host (empty when computed) and the expansions it carries: all but a variable that makes up
    the whole host or the port, when the command did not set it from data (`_names_a_place`)."""
    if parts and parts[0][0] == "lit" and parts[0][1].startswith("--url="):
        parts = [("lit", parts[0][1][len("--url=") :]), *parts[1:]]
    flat = "".join(text if kind == "lit" else _MARK for kind, text in parts)
    exps = [n for kind, n in parts if kind == "exp"]
    m = _SCHEME.match(flat)
    start = m.end() if m else 0
    end = start
    while end < len(flat) and flat[end] not in "/?#":
        end += 1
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
    fragment = flat.find("#", end)
    sent = flat[:fragment].count(_MARK) if fragment >= 0 else len(exps)  # a fragment is not sent
    keep = [
        e
        for i, e in enumerate(exps)
        if i < sent and (i not in place or not _names_a_place(e, source, assigned))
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


def _carry(host: str, exps: list[Any], source: bytes, assigned: _Assignments) -> UrlCarry | None:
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
    if not commands and not names:
        return None
    # A credential the command sets from data is that data, not the request's key.
    creds = tuple(sorted(n for n in names if _credential_name(n) and n not in assigned.sets))
    rest = tuple(sorted(n for n in names if n not in creds))
    return UrlCarry(host=host, commands=commands, variables=rest, credentials=creds)


def _url_operands(
    head: str, args: list[Any], source: bytes, short: frozenset[str], value_long: frozenset[str]
) -> list[Any]:
    """The arguments of a curl or wget command that are URLs: its operands and `--url`."""
    out: list[Any] = []
    i = 0
    while i < len(args):
        text = _unquoted(args[i], source)
        if text == "--":
            out.extend(args[i + 1 :])
            break
        if text.startswith("--"):
            opt, eq, _ = text.partition("=")
            if opt == "--url":
                if eq:
                    out.append(args[i])
                elif i + 1 < len(args):
                    out.append(args[i + 1])
            i += 1 if eq or opt not in value_long else 2
            continue
        if text.startswith("-") and len(text) > 1:
            step = 1
            for j, ch in enumerate(text[1:]):
                if ch in short:
                    step = 1 if text[j + 2 :] else 2
                    break
            i += step
            continue
        out.append(args[i])
        i += 1
    return out


def _httpie_parts(
    args: list[Any], source: bytes, values: frozenset[str]
) -> tuple[Any | None, list[Any]]:
    """An HTTPie command's URL and its `name==value` query items."""
    url = None
    items: list[Any] = []
    i = 0
    while i < len(args):
        text = _unquoted(args[i], source)
        if text.startswith("-") and len(text) > 1:
            opt = text.partition("=")[0]
            i += 2 if opt in values and "=" not in text else 1
            continue
        if url is None:
            if text.upper() in ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"):
                i += 1
                continue
            url = args[i]
        elif re.match(r"\A[^=:@]*==", text):
            items.append(args[i])
        i += 1
    return url, items


@lru_cache(maxsize=64)
def shell_url_carries(command: str) -> tuple[UrlCarry, ...]:
    """Every URL argument of an HTTP client in `command` that carries data the command builds."""
    if not command:
        return ()
    if "$" not in command and "`" not in command and "<(" not in command:
        return ()
    opts = _options()
    if len(command) > MAX_PARSE_CHARS:
        return _text_carries(command, opts.heads)
    try:
        parser = _parser()
    except ParserUnavailableError:
        return _text_carries(command, opts.heads)
    source = command.encode("utf-8", "surrogateescape")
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
        args = args[len(args) - len(rest) :]
        if head in opts.httpie:
            url, items = _httpie_parts(args, source, opts.httpie_values)
            urls = [url] if url is not None else []
        else:
            urls = _url_operands(head, args, source, opts.short[head], opts.long)
            items = []
        # A word written as a URL is one, whatever option the reading above took it for.
        seen = {u.start_byte for u in urls}
        urls += [
            a
            for a in args
            if a.start_byte not in seen
            and _SCHEME_HTTP.match(_unquoted(a, source).removeprefix("--url="))
        ]
        if assigned is None:
            assigned = _Assignments(root, source, opts.fill, opts.opaque)
        host = ""
        for u in urls:
            host, exps = _host_and_carried(_parts(u, source), source, assigned)
            carry = _carry(host, exps, source, assigned)
            if carry is not None:
                out.append(carry)
        for item in items:
            exps = [n for kind, n in _parts(item, source) if kind == "exp"]
            carry = _carry(host, exps, source, assigned)
            if carry is not None:
                out.append(carry)
    return tuple(out)


def _quote_states(command: str) -> bytearray:
    """For each character: 1 inside single quotes, 2 inside double quotes, 0 outside. One pass; a backslash
    outside single quotes escapes the next character."""
    states = bytearray(len(command))
    state, i = 0, 0
    while i < len(command):
        ch = command[i]
        states[i] = state
        if state != 1 and ch == "\\" and i + 1 < len(command):
            states[i + 1] = state
            i += 2
            continue
        if state == 0 and ch == "'":
            state = 1
            states[i] = 1
        elif state == 1 and ch == "'":
            state = 0
        elif state == 0 and ch == '"':
            state = 2
            states[i] = 2
        elif state == 2 and ch == '"':
            state = 0
        i += 1
    return states


def _text_carries(command: str, heads: frozenset[str]) -> tuple[UrlCarry, ...]:
    """A command too long to parse, read as text: when it names an HTTP client, each `http(s)://` token
    outside single quotes that holds a command substitution or a variable outside single quotes. A token ends
    at a space or separator outside quotes, `$(…)` and backticks, or `_TEXT_SPAN` characters on."""
    client = re.compile(
        r"(?<![\w./-])(?:" + "|".join(map(re.escape, sorted(heads))) + r")(?![\w.-])"
    )
    if client.search(command) is None:
        return ()
    states = _quote_states(command)
    out: list[UrlCarry] = []
    pos = 0
    while (m := _TEXT_URL.search(command, pos)) is not None:
        pos = m.end()
        if states[m.start()] == 1:
            continue
        depth, tick, i = 0, False, m.start()
        stop = min(len(command), m.start() + _TEXT_SPAN)
        expansions: list[int] = []
        while i < stop:
            ch = command[i]
            quoted = states[i] == 1
            if not quoted and ch in "$`<":
                expansions.append(i)
            if not quoted and command.startswith("$(", i):
                depth += 1
                i += 2
                continue
            if ch == ")" and depth:
                depth -= 1
            elif ch == "`" and not quoted:
                tick = not tick
            elif not depth and not tick and not states[i] and (ch.isspace() or ch in ";|&<>"):
                break
            i += 1
        pos = max(pos, i)  # a URL inside this token is part of it
        token = command[m.end() : i]
        cut = re.search(r"[/?#]", token)
        authority_end = cut.start() if cut else len(token)
        host_start = token.rfind("@", 0, authority_end) + 1
        host = re.sub(r":(?:[0-9]*|\$\{?\w+\}?)\Z", "", token[host_start:authority_end])
        place = re.fullmatch(r"\$\{?[A-Za-z_]\w*\}?", host) is not None
        fragment = token.find("#", authority_end)
        first = m.end() + (authority_end if place else 0)
        last = m.end() + (fragment if fragment >= 0 else len(token))
        commands, names = False, set()
        for j in expansions:
            if not first <= j < last:
                continue
            if command.startswith(("$(", "<("), j) or command[j] == "`":
                commands = True
            elif v := _TEXT_VARIABLE.match(command, j):
                names.add(v.group(1))
        if not commands and not names:
            continue
        host = "" if "$" in host or "`" in host else host.lower().strip("'\"").rstrip(".")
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
    host = "" if whole_host or "$" in host_text else host_text.lower()
    if is_local_host(host):
        return None
    return UrlCarry(
        host=host,
        commands=commands,
        variables=tuple(sorted(n for n in names if n not in creds)),
        credentials=creds,
    )
