"""The one file a shell command reads, when reading that file is all the command does.

A folder the owner trusts vouches for a file the agent read with the host's file-read tool, and also for the same
read done in the shell: `cat F`, `head F`, `tail F` (with an optional line count), `sed -n 'N,Mp' F`, optionally
after `cd D &&` or `cd D;`, optionally with `2>/dev/null`. Anything else (a second command, a pipe, a redirect, a
glob, a substitution, a variable other than a leading `$HOME/`, a flag that changes what is printed) is not such a
read, and `shell_read_path` answers None.

The grammar is deliberately small and the same in the scanner and both plugins (`integrations/fixtures/folders/
shell-reads.json`): the plugin attests a shell read only when its output is the file's text, and the scanner accepts
the attestation only for a command that can have printed nothing but that file.
"""

from __future__ import annotations

import posixpath
import re

#: Characters of a word written without quotes. No glob, variable, substitution, redirect or separator character.
_BARE = re.compile(r"[A-Za-z0-9_./~+,@%=:-]+")
#: A count of lines.
_COUNT = re.compile(r"[0-9]{1,7}")
#: A `sed -n` program that prints a line or a range of lines.
_SED_PRINT = re.compile(r"[0-9]{1,7}(,([0-9]{1,7}|\$))?p")
#: Characters never allowed inside quotes: what the shell expands there, what ends the quote, and control characters.
_QUOTE_BAD = re.compile(r"[`\\\"'\x00-\x1f\x7f]")


def _tokens(command: str) -> list[tuple[str, bool]] | None:
    """The command's words as (text, quoted), with `&&` and `;` as separator words, or None when it holds anything
    outside the grammar."""
    out: list[tuple[str, bool]] = []
    s = command.strip(" \t")
    i = 0
    while i < len(s):
        c = s[i]
        if c in " \t":
            i += 1
            continue
        if s.startswith("&&", i):
            out.append(("&&", False))
            i += 2
            continue
        if c == ";":
            out.append((";", False))
            i += 1
            continue
        if s.startswith("2>/dev/null", i) and (i + 11 == len(s) or s[i + 11] in " \t;"):
            out.append(("2>/dev/null", False))
            i += 11
            continue
        if c in "'\"":
            end = s.find(c, i + 1)
            if end < 0:
                return None
            body = s[i + 1 : end]
            # Inside double quotes the shell still expands `$`; inside single quotes nothing is expanded.
            if _QUOTE_BAD.search(body) or (c == '"' and "$" in body):
                return None
            if end + 1 < len(s) and s[end + 1] not in " \t;&":
                return None  # a quote joined to more text
            out.append((body, True))
            i = end + 1
            continue
        if s.startswith("$HOME", i):
            j = i + len("$HOME")
            m = _BARE.match(s, j)
            rest = m.group(0) if m else ""
            if rest and not rest.startswith("/"):
                return None
            word, i = "$HOME" + rest, j + len(rest)
        else:
            m = _BARE.match(s, i)
            if m is None:
                return None
            word, i = m.group(0), m.end()
        if i < len(s) and s[i] not in " \t;&":
            return None
        if word.startswith("=") or "=~" in word or ":~" in word:
            return None  # the shell expands these (`a=~/x`, zsh's `=cmd`): the word is not the path it spells
        out.append((word, False))
    return out


def _place(word: tuple[str, bool], home: str) -> str | None:
    """A word naming a place: an absolute path, or one under the home folder (`~/`, `$HOME/`, written without
    quotes). A relative path is returned as it is; None for a `~user` or `~` alone."""
    text, quoted = word
    if not text:
        return None
    if not quoted:
        if text.startswith("~/"):
            return home.rstrip("/") + text[1:]
        if text.startswith("$HOME/"):
            return home.rstrip("/") + text[len("$HOME") :]
        if text.startswith("~") or text.startswith("$"):
            return None
    return text


def _read_operand(seg: list[tuple[str, bool]]) -> tuple[str, bool] | None:
    """The file operand of a reading segment, or None when the segment is not one of the grammar's reads."""
    if seg and seg[-1] == ("2>/dev/null", False):
        seg = seg[:-1]
    if not seg or seg[0][1]:
        return None
    head, args = seg[0][0], seg[1:]
    if any(not q and w in ("&&", ";", "2>/dev/null") for w, q in args):
        return None
    if head == "cat":
        return args[0] if len(args) == 1 and not args[0][0].startswith("-") else None
    if head in ("head", "tail"):
        if len(args) == 1:
            opts, file = [], args[0]
        elif len(args) == 2:
            opts, file = [args[0]], args[1]
        elif len(args) == 3:
            opts, file = [args[0], args[1]], args[2]
        else:
            return None
        words = [w for w, q in opts if not q]
        if len(words) != len(opts):
            return None
        ok = (
            not words
            or (len(words) == 2 and words[0] == "-n" and _COUNT.fullmatch(words[1]))
            or (
                len(words) == 1
                and (
                    (words[0].startswith("-n") and _COUNT.fullmatch(words[0][2:]))
                    or (words[0].startswith("--lines=") and _COUNT.fullmatch(words[0][8:]))
                    or (words[0].startswith("-") and _COUNT.fullmatch(words[0][1:]))
                )
            )
        )
        return file if ok and not file[0].startswith("-") else None
    if head == "sed":
        if len(args) != 3 or args[0] != ("-n", False) or not _SED_PRINT.fullmatch(args[1][0]):
            return None
        return args[2] if not args[2][0].startswith("-") else None
    return None


def shell_read_path(command: str | None, home: str | None) -> str | None:
    """The file `command` reads (absolute, normalised), when the command is a plain read of that one file in the
    grammar above, else None. Without a home folder, only absolute paths resolve."""
    if not isinstance(command, str) or not command.strip():
        return None
    if any(c in command for c in "\n\r"):
        return None
    toks = _tokens(command)
    if not toks:
        return None
    home = home or ""
    segs: list[list[tuple[str, bool]]] = [[]]
    seps: list[str] = []
    for w in toks:
        if not w[1] and w[0] in ("&&", ";"):
            seps.append(w[0])
            segs.append([])
        else:
            segs[-1].append(w)
    if len(segs) > 2 or any(not s for s in segs):
        return None
    base: str | None = None
    if len(segs) == 2:
        cd = segs[0]
        if len(cd) != 2 or cd[0] != ("cd", False):
            return None
        base = _place(cd[1], home) if home or cd[1][0].startswith("/") else None
        if base is None or not base.startswith("/"):
            return None
    operand = _read_operand(segs[-1])
    if operand is None:
        return None
    if not home and not operand[1] and operand[0].startswith(("~", "$")):
        return None
    path = _place(operand, home)
    if path is None or path.endswith("/"):
        return None
    if not path.startswith("/"):
        if base is None:
            return None
        path = f"{base.rstrip('/')}/{path}"
    return posixpath.normpath(path)
