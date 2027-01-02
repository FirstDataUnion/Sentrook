"""A shell command that runs one script and nothing else, and whether a `script` grant covers it.

The owner can trust a script they know, called a certain way: `grant script ~/tools/report.py --args "send --to
me@example.test *"`. `read` answers with the script's path and its arguments only for a command that can do nothing but
run that script:

    [cd DIR &&] [python|python3|bash|sh] SCRIPT [ARG ...] [2>&1 | 2>/dev/null] [| head|tail [-n N]]

Anything else (a second command, another redirect or pipe, a substitution, a variable other than a leading `$HOME/`, a
glob, a variable set in front, an interpreter given by its path or with options) is not such a run, and `read` answers
None. `DIR` is a full path or under `~/`, and no path holds a `..`. Quotes are read as the shell reads them, so a quoted argument may hold any text the shell would pass on as it is.

`args_match` compares the arguments with the grant's: a `*` alone stands for any arguments, none included, further
options too; a `*` inside a word stands for any text. Without `args` the grant covers the script with no arguments.

The plugin decides the same way before it says the script is unchanged (`PendingCall.trusted_by`), and both check
`integrations/fixtures/script-grants/commands.json`. The scanner trusts the plugin for what only the
machine shows, the files and the shell: it checks the grant and the command itself (`trusted_run`).
"""

from __future__ import annotations

import posixpath
import re
from typing import Any

from ..planir.models import PlanIR, ProviderKind, ToolKind
from .grants import lapse, script_ok

MAX_COMMAND_CHARS = 20_000
MAX_WORDS = 400

_INTERPRETER = re.compile(r"python(?:3(?:\.\d{1,2})?)?|bash|sh")
_COUNT = re.compile(r"\d{1,7}")
#: What the shell would act on in a word written without quotes.
_ACTIVE = frozenset("\n\r;&|<>()$`\\*?[]{}#!")
_OPERATORS = ("&&", "2>&1", "2>/dev/null", "|")
#: Calls that may be in the same batch: they neither run anything nor change a file.
_QUIET_SIBLINGS = frozenset({ToolKind.FILE_READ, ToolKind.WEB_FETCH})


def _words(command: str) -> list[tuple[str, str]] | None:
    """The command's words as (kind, text): `op` for one of `_OPERATORS`, `home` for a word that starts with an
    unquoted `~/` or a `$HOME/` (the text after it), else `word`. None for anything outside the grammar."""
    out: list[tuple[str, str]] = []
    i, n = 0, len(command)
    while i < n:
        if command[i] in " \t":
            i += 1
            continue
        op = next((o for o in _OPERATORS if command.startswith(o, i)), None)
        if op is not None:
            after = i + len(op)
            if after < n and command[after] not in " \t" and op not in ("&&", "|"):
                return None
            out.append(("op", op))
            i = after
            continue
        kind, text = "word", []
        if command.startswith("~", i):
            if not command.startswith("~/", i):
                return None
            kind, i = "home", i + 2
        elif command.startswith("$HOME/", i):
            kind, i = "home", i + 6
        elif command.startswith('"$HOME/', i):
            kind = "home"
            command = command[:i] + '"' + command[i + 7 :]
            n = len(command)
        while i < n and command[i] not in " \t":
            c = command[i]
            if c == "'":
                end = command.find("'", i + 1)
                if end < 0:
                    return None
                text.append(command[i + 1 : end])
                i = end + 1
            elif c == '"':
                i += 1
                while i < n and command[i] != '"':
                    c = command[i]
                    if c in "$`":
                        return None
                    if c == "\\" and i + 1 < n and command[i + 1] in '"\\$`':
                        i += 1
                        c = command[i]
                    elif c == "\\" and i + 1 < n and command[i + 1] == "\n":
                        return None
                    text.append(c)
                    i += 1
                if i >= n:
                    return None
                i += 1
            elif c in _ACTIVE:
                if any(command.startswith(o, i) for o in ("&&", "|")):
                    break
                return None
            else:
                text.append(c)
                i += 1
        out.append((kind, "".join(text)))
        if len(out) > MAX_WORDS:
            return None
    return out


def _place(word: tuple[str, str], home: str | None, base: str | None) -> str | None:
    kind, text = word
    if kind == "home":
        if not home or not home.startswith("/"):
            return None
        text = f"{home.rstrip('/')}/{text}"
    elif not text.startswith("/"):
        if not text or not base or not base.startswith("/"):
            return None
        text = f"{base.rstrip('/')}/{text}"
    if ".." in text.split("/"):
        return None  # through a link, `..` leads somewhere the text does not show
    return "/" + posixpath.normpath(text).lstrip("/")


def _shortened(words: list[tuple[str, str]]) -> bool:
    """`head` or `tail`, with at most a line count."""
    texts = [t for k, t in words if k == "word"]
    if len(texts) != len(words) or not texts or texts[0] not in ("head", "tail"):
        return False
    opts = texts[1:]
    if not opts:
        return True
    if len(opts) == 2:
        return opts[0] == "-n" and bool(_COUNT.fullmatch(opts[1]))
    return len(opts) == 1 and bool(_COUNT.fullmatch(opts[0].removeprefix("-n").lstrip("-")))


def read(command: Any, home: str | None, cwd: str | None = None) -> tuple[str, list[str]] | None:
    """The script `command` runs (absolute, normalised) and its arguments, when running it is all the command does."""
    if not isinstance(command, str) or len(command) > MAX_COMMAND_CHARS or "\x00" in command:
        return None
    words = _words(command.strip(" \t\r\n"))
    if not words:
        return None
    base = cwd
    if words[0] == ("word", "cd"):
        if len(words) < 4 or words[1][0] == "op" or words[2] != ("op", "&&"):
            return None
        if words[1][1].startswith("-"):
            return None
        base = _place(words[1], home, None)
        if base is None:
            return None
        words = words[3:]
    if ("op", "|") in words:
        at = words.index(("op", "|"))
        if not _shortened(words[at + 1 :]):
            return None
        words = words[:at]
    if words and words[-1] in (("op", "2>&1"), ("op", "2>/dev/null")):
        words = words[:-1]
    if not words or any(k == "op" for k, _ in words):
        return None
    if words[0][0] == "word" and _INTERPRETER.fullmatch(words[0][1]):
        shell = not words[0][1].startswith("python")
        words = words[1:]
        if not words or words[0][1].startswith("-"):
            return None
        if words[0][1].endswith((".sh", ".bash") if not shell else ".py"):
            return None  # another language's script: it would not run as written
    elif words[0][0] == "word" and ("/" not in words[0][1] or "=" in words[0][1]):
        return None
    script = _place(words[0], home, base)
    if script is None:
        return None
    # `~/x` and `$HOME/x` are compared as the script receives them
    args = [t if k == "word" else f"{(home or '').rstrip('/')}/{t}" for k, t in words[1:]]
    return script, args


def split_args(pattern: str | None) -> list[str] | None:
    """A grant's `args` as words: quotes group a word, and nothing else is special but `*`. None when a quote is left
    open."""
    out: list[str] = []
    cur: list[str] | None = None
    quote = ""
    for c in pattern or "":
        if quote:
            if c == quote:
                quote = ""
            else:
                cur.append(c)  # type: ignore[union-attr]
        elif c in "'\"":
            quote = c
            cur = cur if cur is not None else []
        elif c.isspace():
            if cur is not None:
                out.append("".join(cur))
                cur = None
        else:
            cur = cur if cur is not None else []
            cur.append(c)
    if quote:
        return None
    if cur is not None:
        out.append("".join(cur))
    return out


def _word_match(pattern: str, word: str) -> bool:
    parts = pattern.split("*")
    if len(parts) == 1:
        return pattern == word
    first, last = parts[0], parts[-1]
    if len(word) < len(first) + len(last) or not word.startswith(first) or not word.endswith(last):
        return False
    at, end = len(first), len(word) - len(last)
    for part in parts[1:-1]:
        found = word.find(part, at, end)
        if found < 0:
            return False
        at = found + len(part)
    return True


def args_match(pattern: str | None, args: list[str], home: str | None = None) -> bool:
    want = split_args(pattern)
    if want is None:
        return False
    for i, w in enumerate(want):
        for prefix in ("~/", "$HOME/"):
            if home and w.startswith(prefix):
                want[i] = f"{home.rstrip('/')}/{w[len(prefix) :]}"
    # one row per pattern word: which prefixes of the arguments it can end at
    ends = {0}
    for w in want:
        if w == "*":
            ends = set(range(min(ends), len(args) + 1))
        else:
            ends = {e + 1 for e in ends if e < len(args) and _word_match(w, args[e])}
        if not ends:
            return False
    return len(args) in ends


def trusted_run(planir: PlanIR, pending: Any, siblings: list[Any]) -> str | None:
    """The ref of the `script` grant that covers the pending call, or None. The plugin names it
    (`PendingCall.trusted_by`) when the files in the script's folder are as the owner trusted them and the shell it
    runs in would run them as it did then. The rest is checked here: the grant was sent and applies, the host's own
    shell tool runs that script and nothing else, with arguments the grant allows, and no call beside it runs a command
    or changes a file."""
    ref = planir.pending_call.trusted_by
    if not ref or planir.is_self_edit or pending.tool_kind is not ToolKind.EXEC:
        return None
    if planir.pending_call.provider.kind is not ProviderKind.HOST or pending.tool == "execute_code":
        return None
    grant = next((g for g in planir.grants if g.grant_ref == ref and g.kind == "script"), None)
    if grant is None or lapse(grant, planir) is not None:
        return None
    home = planir.host.home
    script = script_ok(grant.pattern, home=home)
    found = read(pending.command, home, pending.get("cwd"))
    if script is None or found is None or found[0] != script:
        return None
    if not args_match(grant.args, found[1], home):
        return None
    if any(s.tool_kind not in _QUIET_SIBLINGS for s in siblings):
        return None
    return ref
