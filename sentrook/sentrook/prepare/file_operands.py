"""The files a shell command's file-taking commands name, resolved where each command runs.

An agent names files relative to where it works: `cat notes/a.md`, `cd notes && cat a.md`, `curl -T report.pdf …`.
The generic path scan (`entities.paths_in`) finds only paths that start with `/`, `~`, `$HOME` or `./`, and resolves
a `./` against the call's cwd whatever a `cd` before it did. This reads a command as the shell splits it and takes the
operands of commands known to take files (`_SPECS`, plus `tar`, `zip`, `unzip`, `rsync`, `scp`, `curl`, `wget`,
`psql` and the scripts a shell or interpreter runs) and every redirection target, each resolved against the
directory its command runs in:

- the call's cwd, else the workspace; a `cd DIR` (or `pushd DIR`, `popd`) moves the commands after it, not one in
  a subshell `( … )`, a pipeline or the background, which runs on its own;
- a `cd` into a directory the command computes (`cd $DIR`, `cd -`) leaves later relative operands unresolved;
- a word the shell computes (`$F`, `$(…)`), a glob, `-` (a stream) and a remote `host:path` are not files here;
- only the commands below take files: a word of another command (`git push origin/main`, `echo 1/2`,
  `npm i @acme/x`) stays a word.

Each operand carries its role (read from, written to, run) and what a file grant must allow for it (`action`).
Heredoc bodies are text, not commands. One pass over the command, so a long one stays linear."""

from __future__ import annotations

import posixpath
import re
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from functools import lru_cache

from .entities import Role, normalise_path, resolve_token

_SOURCE, _DEST, _RUN = Role.DATA_SOURCE, Role.DATA_DESTINATION, Role.EXECUTABLE


@dataclass(frozen=True)
class FileOperand:
    """A file a command names: as written (`raw`), resolved (`path`), its role, what a file grant must allow for it
    (`read`, `write`, `edit`, `delete` or `exec`), where it is in the command, and whether a `cd` moved the directory
    it resolved in away from the call's own (`cwd`)."""

    raw: str
    path: str
    role: Role
    action: str
    start: int
    end: int
    moved: bool
    cwd: str  # the directory it was resolved in
    head: str  # the command that names it ("" for a redirection)
    possible: bool = (
        False  # resolved where the command runs only if a `cd` before it failed or was skipped
    )


# --------------------------------------------------------------------------- lexing


@dataclass
class _Word:
    text: str  # as the shell reads it, quotes removed; `$HOME` kept for `resolve_token`
    start: int
    end: int
    computed: bool  # holds an expansion the scanner cannot know
    redirect: str | None = None  # the redirection operator this word is the target of


@dataclass
class _Segment:
    words: list[_Word] = field(default_factory=list)
    sep_before: str = ""
    sep_after: str = ""
    opens: int = 0  # subshells `(` opened before it
    closes: int = 0  # subshells `)` closed after it


_OPERATOR = re.compile(r"<<<|<<-|<<|<>|<&|>>|>&|>\||<|>")
_NAME = re.compile(r"[A-Za-z_]\w*|[0-9@*#?$!-]")
_HEREDOC_WORD = re.compile(r"[ \t]*('[^'\n]*'|\"[^\"\n]*\"|\\?[^\s;&|<>()]+)")
_SEPARATORS = ("&&", "||", "|&", ";;", "|", ";", "&", "\n")


def _close_paren(text: str, i: int) -> int:
    """The index after the `)` closing the `(` at `i`, skipping quoted text; the end if none."""
    depth, n = 0, len(text)
    while i < n:
        c = text[i]
        if c == "\\":
            i += 2
            continue
        if c == "'":
            j = text.find("'", i + 1)
            i = n if j < 0 else j + 1
            continue
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return n


def _lex(text: str) -> list[_Segment]:
    """The simple commands of `text` as the shell splits them, with each word's span."""
    segs: list[_Segment] = [_Segment()]
    buf: list[str] = []
    start: int | None = None
    computed = False
    pending: str | None = None
    heredocs: list[tuple[str, bool]] = []
    i, n = 0, len(text)

    def flush(end: int) -> None:
        nonlocal buf, start, computed, pending
        if start is not None:
            segs[-1].words.append(_Word("".join(buf), start, end, computed, pending))
            pending = None
        buf, start, computed = [], None, False

    def begin(at: int) -> None:
        nonlocal start
        if start is None:
            start = at

    def skip_heredocs(at: int) -> int:
        """`at` is the start of the line after a heredoc's opener: past every pending heredoc's body."""
        for word, dash in heredocs:
            while at < n:
                end = text.find("\n", at)
                end = n if end < 0 else end
                line = text[at:end]
                at = end + 1
                if (line.lstrip("\t") if dash else line) == word:
                    break
        heredocs.clear()
        return min(at, n)

    while i < n:
        c = text[i]
        if c == "\\":
            if text.startswith("\\\n", i):
                i += 2
                continue
            begin(i)
            buf.append(text[i + 1 : i + 2])
            i += 2
        elif c == "'":
            begin(i)
            j = text.find("'", i + 1)
            j = n if j < 0 else j
            buf.append(text[i + 1 : j])
            i = j + 1
        elif c == '"':
            begin(i)
            i += 1
            while i < n and text[i] != '"':
                d = text[i]
                if d == "\\" and i + 1 < n:
                    buf.append(text[i + 1])
                    i += 2
                elif d == "$" and _home_at(text, i):
                    buf.append("$HOME")
                    i += _home_at(text, i)
                elif d == "$" and text.startswith("$(", i):
                    computed = True
                    i = _close_paren(text, i + 1)
                elif d == "$" and (text.startswith("${", i) or _NAME.match(text, i + 1)):
                    computed = True
                    i += 1
                elif d == "`":
                    computed = True
                    j = text.find("`", i + 1)
                    i = n if j < 0 else j + 1
                else:
                    buf.append(d)
                    i += 1
            i += 1
        elif c == "$":
            begin(i)
            home = _home_at(text, i)
            if home:
                buf.append("$HOME")
                i += home
            elif text.startswith("$(", i):
                computed = True
                i = _close_paren(text, i + 1)
            elif text.startswith("${", i):
                computed = True
                j = text.find("}", i)
                i = n if j < 0 else j + 1
            elif m := _NAME.match(text, i + 1):
                computed = True
                i = m.end()
            else:
                buf.append(c)
                i += 1
        elif c == "`":
            begin(i)
            computed = True
            j = text.find("`", i + 1)
            i = n if j < 0 else j + 1
        elif c == "#" and start is None:
            j = text.find("\n", i)
            i = n if j < 0 else j
        elif c in "<>" and text.startswith(("<(", ">("), i):
            begin(i)
            computed = True
            i = _close_paren(text, i + 1)
        elif c in "<>" or text.startswith("&>", i):
            if start is not None and "".join(buf).isdigit() and not computed:
                buf, start = [], None  # a descriptor number (`2>`)
            flush(i)
            if text.startswith("&>", i):
                op = "&>>" if text.startswith("&>>", i) else "&>"
            else:
                m = _OPERATOR.match(text, i)
                op = m.group() if m else c
            i += len(op)
            if op in ("<<", "<<-"):
                m = _HEREDOC_WORD.match(text, i)
                if m:
                    heredocs.append((m.group(1).strip("'\"\\"), op == "<<-"))
                    i = m.end()
            else:
                pending = op
        elif c in ";|&\n":
            flush(i)
            sep = next(s for s in _SEPARATORS if text.startswith(s, i))
            segs[-1].sep_after = sep
            segs.append(_Segment(sep_before=sep))
            i += len(sep)
            if heredocs and sep == "\n":
                i = skip_heredocs(i)
        elif c == "(" and start is not None:
            computed = True  # an array (`a=(x y)`) or a glob group: its `)` closes no subshell
            i = _close_paren(text, i)
        elif c == "(":
            if segs[-1].words:
                flush(i)  # `f()`, `$((…))` arithmetic left over: nothing here is a file
                segs[-1].words.clear()
            segs[-1].opens += 1
            i += 1
        elif c == ")":
            flush(i)
            segs[-1].closes += 1
            i += 1
        elif c.isspace():
            flush(i)
            i += 1
        else:
            begin(i)
            buf.append(c)
            i += 1
    flush(n)
    return [s for s in segs if s.words or s.opens or s.closes]


def _home_at(text: str, i: int) -> int:
    """The length of a `$HOME` or `${HOME}` at `i` that ends there (not `$HOMEDIR`); 0 if none."""
    if text.startswith("${HOME}", i):
        return 7
    if text.startswith("$HOME", i) and not re.match(r"\w", text[i + 5 : i + 6]):
        return 5
    return 0


# --------------------------------------------------------------------------- what each command takes


@dataclass(frozen=True)
class _Spec:
    """How a command names files. Every operand has `role`, except the first `skip` (a pattern, a mode) and, when
    there are two or more, the last, which has `last`. `valued` options take a value that is not a file; `files`
    options take a file with the given role and action; after a `stops` option nothing is a file (`-c`, `-e`);
    a `pattern` option supplies what the first operand would (`grep -e`), so no operand is skipped. `first`:
    only the first operand is a file (a script; the rest are its arguments)."""

    role: Role | None
    action: str = "read"
    skip: int = 0
    last: tuple[Role, str] | None = None
    valued: frozenset[str] = frozenset()
    files: Mapping[str, tuple[Role, str]] = field(default_factory=dict)
    stops: frozenset[str] = frozenset()
    pattern: frozenset[str] = frozenset()
    first: bool = False


def _fs(words: str) -> frozenset[str]:
    return frozenset(words.split())


_READ = _Spec(_SOURCE)
_SCRIPT_SHELL = _Spec(_RUN, "exec", first=True, valued=_fs("-o +o -O +O"), stops=_fs("-c -s -i"))
_PYTHON = _Spec(_RUN, "exec", first=True, valued=_fs("-W -X -Q"), stops=_fs("-c -m -"))
_SCRIPT_EVAL = _Spec(
    _RUN,
    "exec",
    first=True,
    valued=_fs("-r --require --import --loader -I -M -C"),
    stops=_fs("-e -E -p --eval --print -n"),
)
_DELETE = _Spec(_DEST, "delete")
_WRITE = _Spec(_DEST, "write")
_MODE_FIRST = _Spec(_DEST, "write", skip=1, valued=_fs("--from"))
_GREP = _Spec(
    _SOURCE,
    skip=1,
    valued=_fs(
        "-A -B -C -m --max-count -d -D --directories --devices --label --context --before-context "
        "--after-context --exclude --include --exclude-dir --color --colour -e --regexp"
    ),
    pattern=_fs("-e --regexp -f --file"),
    files={"-f": (_SOURCE, "read"), "--file": (_SOURCE, "read")},
)
_RG = _Spec(
    _SOURCE,
    skip=1,
    valued=_fs(
        "-A -B -C -m --max-count -g --glob --iglob -t --type -T --type-not -M --max-columns -j --threads "
        "--max-depth -d --type-add -E --encoding -r --replace --context --before-context --after-context "
        "--color --colors -e --regexp"
    ),
    pattern=_fs("-e --regexp -f --file"),
    files={"-f": (_SOURCE, "read"), "--file": (_SOURCE, "read")},
)
_SED = _Spec(
    _SOURCE,
    skip=1,
    valued=_fs("-l --line-length -e --expression"),
    pattern=_fs("-e --expression -f --file"),
    files={"-f": (_SOURCE, "read"), "--file": (_SOURCE, "read")},
)
_AWK = _Spec(
    _SOURCE,
    skip=1,
    valued=_fs("-F -v --field-separator --assign"),
    pattern=_fs("-f --file"),
    files={"-f": (_SOURCE, "read"), "--file": (_SOURCE, "read")},
)
_JQ = _Spec(
    _SOURCE,
    skip=1,
    valued=_fs("--indent --arg --argjson --slurpfile --rawfile --args --jsonargs"),
    pattern=_fs("-f --from-file"),
    files={"-f": (_SOURCE, "read"), "--from-file": (_SOURCE, "read")},
)
_COPY = _Spec(
    _SOURCE,
    last=(_DEST, "write"),
    valued=_fs("-S --suffix -m --mode -o --owner -g --group"),
    files={"-t": (_DEST, "write"), "--target-directory": (_DEST, "write")},
)
_MOVE = _Spec(
    _DEST,
    "delete",
    last=(_DEST, "write"),
    valued=_fs("-S --suffix"),
    files={"-t": (_DEST, "write"), "--target-directory": (_DEST, "write")},
)

#: Commands whose operands are files, by name. `tar`, `zip`, `unzip`, `rsync`, `scp`, `curl`, `wget` and `psql`
#: are read by their own functions below.
_SPECS: dict[str, _Spec] = {
    **dict.fromkeys(
        "cat tac less more strings wc nl md5sum sha1sum sha224sum sha256sum sha384sum sha512sum shasum cksum "
        "b2sum file diff cmp bat zcat gzip gunzip bzip2 bunzip2 xz unxz".split(),
        _READ,
    ),
    "head": _Spec(_SOURCE, valued=_fs("-n -c --lines --bytes")),
    "tail": _Spec(_SOURCE, valued=_fs("-n -c --lines --bytes --pid -s --sleep-interval")),
    "sort": _Spec(
        _SOURCE,
        valued=_fs(
            "-k --key -t --field-separator -S --buffer-size -T --temporary-directory --parallel"
        ),
        files={"-o": (_DEST, "write"), "--output": (_DEST, "write")},
    ),
    "uniq": _Spec(_SOURCE, valued=_fs("-f -s -w --skip-fields --skip-chars --check-chars")),
    "cut": _Spec(_SOURCE, valued=_fs("-d -f -b -c --delimiter --fields --bytes --characters")),
    "base64": _Spec(
        _SOURCE,
        valued=_fs("-w -b --wrap --break"),
        files={"-i": (_SOURCE, "read"), "--input": (_SOURCE, "read"), "-o": (_DEST, "write")},
    ),
    "xxd": _Spec(_SOURCE, valued=_fs("-l -s -c -g -o -n -len -seek -cols -groupsize")),
    "od": _Spec(_SOURCE, valued=_fs("-A -t -N -j -w")),
    "hexdump": _Spec(_SOURCE, valued=_fs("-n -s -e"), files={"-f": (_SOURCE, "read")}),
    **dict.fromkeys(("grep", "egrep", "fgrep"), _GREP),
    "rg": _RG,
    "sed": _SED,
    **dict.fromkeys(("awk", "gawk", "mawk", "nawk"), _AWK),
    "jq": _JQ,
    **dict.fromkeys(("cp", "install"), _COPY),
    "mv": _MOVE,
    "ln": _Spec(_DEST, "write", valued=_fs("-S --suffix"), files={"-t": (_DEST, "write")}),
    **dict.fromkeys(("rm", "rmdir", "unlink", "shred", "srm"), _DELETE),
    "touch": _Spec(_DEST, "write", valued=_fs("-d -t --date"), files={"-r": (_SOURCE, "read")}),
    "mkdir": _Spec(_DEST, "write", valued=_fs("-m --mode")),
    "truncate": _Spec(_DEST, "write", valued=_fs("-s --size"), files={"-r": (_SOURCE, "read")}),
    "tee": _WRITE,
    **dict.fromkeys(("chmod", "chown", "chgrp"), _MODE_FIRST),
    **dict.fromkeys(("sh", "bash", "zsh", "dash", "ksh"), _SCRIPT_SHELL),
    **dict.fromkeys(("source", "."), _Spec(_RUN, "exec", first=True)),
    **dict.fromkeys(("node", "perl", "ruby"), _SCRIPT_EVAL),
}
_PYTHON_HEAD = re.compile(r"python(?:[23](?:\.\d+)?)?")

#: Commands that run the command after them; their options are skipped to find it.
_RUNNERS = frozenset(
    "sudo doas nohup time env exec command timeout nice ionice stdbuf builtin".split()
)
_RUNNER_VALUED = _fs("-u -g -C -p -D -n -c -s -k --user --group --signal --kill-after -U -h --host")
_DURATION = re.compile(r"\d+(?:\.\d+)?[smhd]?")
_ASSIGNMENT = re.compile(r"[A-Za-z_]\w*=")
_KEYWORDS = _fs("! { } if then elif else fi do done while until")
_GLOB = re.compile(r"[*?[]")
_REMOTE = re.compile(r"\A(?:[\w.-]+@)?[\w.-]+:(?!//)|\A\w+://")
_NOT_A_FILE = re.compile(r"[0-9.,:/+-]*")


def _file_word(w: _Word) -> bool:
    """`w` can name a file here: not computed, not a glob, not a stream or an option (`-`, `+o`), not a remote
    `host:path` or URL, and with a letter in it (`1/2`, `5`, `600`, `..` are not files)."""
    t = w.text
    return not (
        w.computed
        or not t
        or t.startswith(("-", "+"))
        or _GLOB.search(t)
        or _NOT_A_FILE.fullmatch(t)
        or _REMOTE.match(t)
    )


# --------------------------------------------------------------------------- reading one command


_Take = tuple[
    _Word, str | None, Role, str
]  # word, the file it names (None: the word itself), role, action


def _options(args: list[_Word], spec: _Spec) -> tuple[list[_Word], list[_Take], bool]:
    """The operands of a command, the files its options name, and whether a pattern option was given."""
    operands: list[_Word] = []
    takes: list[_Take] = []
    patterned = False
    i = 0
    ended = False
    while i < len(args):
        w = args[i]
        t = w.text
        i += 1
        if ended or not t.startswith("-") or t == "-":
            operands.append(w)
            if spec.first:
                break
            continue
        if t == "--":
            ended = True
            continue
        name, eq, value = t.partition("=")
        if name in spec.stops or (not eq and t in spec.stops):
            return [], takes, True
        if name in spec.pattern:
            patterned = True
        if name in spec.files:
            role, action = spec.files[name]
            if eq:
                takes.append((w, value, role, action))
            elif i < len(args):
                takes.append((args[i], None, role, action))
                i += 1
            continue
        if not eq and len(t) > 2 and t[:2] in spec.files and not t.startswith("--"):
            role, action = spec.files[t[:2]]
            takes.append((w, t[2:], role, action))
            if t[:2] in spec.pattern:
                patterned = True
            continue
        if eq:
            continue
        if name in spec.valued:
            i += 2 if name in ("--arg", "--argjson", "--slurpfile", "--rawfile") else 1
            if name in ("--slurpfile", "--rawfile") and i - 1 < len(args):
                takes.append((args[i - 1], None, _SOURCE, "read"))
            continue
        if t[:2] in spec.valued and len(t) == 2:
            i += 1
    return operands, takes, patterned


def _generic(head: str, args: list[_Word], spec: _Spec) -> list[_Take]:
    operands, takes, patterned = _options(args, spec)
    if spec.first:
        return takes + [(w, None, spec.role, spec.action) for w in operands[:1] if spec.role]
    skip = 0 if patterned else spec.skip
    if spec is _MODE_FIRST and any(a.text.startswith("--reference") for a in args):
        skip = 0
    operands = [w for w in operands if w.text][skip:]
    if spec.last and len(operands) >= 2 and not any(t[2] is _DEST for t in takes):
        role, action = spec.last
        takes.append((operands[-1], None, role, action))
        operands = operands[:-1]
    action = spec.action
    if head == "sed" and any(_in_place(a.text) for a in args):
        action = "edit"  # `sed -i` rewrites the files it is given
    if spec.role is not None:
        takes += [(w, None, spec.role, action) for w in operands]
    return takes


def _in_place(flag: str) -> bool:
    return flag.startswith("--in-place") or (
        flag.startswith("-") and not flag.startswith("--") and "i" in flag[1:3]
    )


_TAR_VALUED = _fs(
    "-b --blocking-factor -H --format -I --use-compress-program --exclude --owner --group --mode -N "
    "--newer --strip-components --transform --xform --label -V"
)


def _tar(args: list[_Word]) -> list[_Take]:
    """`tar`: the archive (`-f`, written when the command creates or appends, read otherwise), the directory it
    extracts into (`-C`), the list of files it archives (`-T`). Its operands are what it archives, or the members
    it extracts (names inside the archive, not files here)."""
    words = list(args)
    if words and re.fullmatch(r"[A-Za-z]+", words[0].text) and re.search(r"[ctxru]", words[0].text):
        w = words[0]  # the old form, `tar czf out.tgz dir`
        words[0] = _Word("-" + w.text, w.start, w.end, w.computed)
    mode: list[str] = []
    archive: list[_Take] = []
    into: list[_Take] = []
    lists: list[_Take] = []
    operands: list[_Word] = []
    by_letter = {"f": archive, "C": into, "T": lists}
    by_long = {"--file": "f", "--directory": "C", "--files-from": "T"}
    i = 0
    while i < len(words):
        w = words[i]
        t = w.text
        i += 1
        if not t.startswith("-") or t == "-":
            operands.append(w)
            continue
        if t.startswith("--"):
            name, eq, value = t.partition("=")
            letter = by_long.get(name)
            if letter and eq:
                by_letter[letter].append((w, value, _SOURCE, "read"))
            elif letter and i < len(words):
                by_letter[letter].append((words[i], None, _SOURCE, "read"))
                i += 1
            elif name in ("--create", "--append", "--update", "--extract", "--get", "--list"):
                mode.append(
                    {"--create": "c", "--append": "r", "--update": "u", "--list": "t"}.get(
                        name, "x"
                    )
                )
            elif not eq and name in _TAR_VALUED:
                i += 1
            continue
        letters = t[1:]
        mode.append(letters)
        for k, letter in enumerate(letters):
            if letter in by_letter:
                rest = letters[k + 1 :]
                if rest and letter != "f":
                    by_letter[letter].append((w, rest, _SOURCE, "read"))
                elif i < len(words):
                    by_letter[letter].append((words[i], None, _SOURCE, "read"))
                    i += 1
                break
            if letter in "bHINV":
                i += 1
                break
    letters = "".join(mode)
    creates = bool(re.search(r"[cru]", letters)) and "x" not in letters
    out: list[_Take] = list(lists)
    for w, named, _, _ in archive[-1:]:
        out.append((w, named, _DEST, "write") if creates else (w, named, _SOURCE, "read"))
    if creates:
        out += [(w, None, _SOURCE, "read") for w in operands]
    elif "x" in letters:
        out += [(w, named, _DEST, "write") for w, named, _, _ in into]
    return out


def _zip(args: list[_Word]) -> list[_Take]:
    """`zip ARCHIVE FILES…`: the archive is written, the files read; `-x`/`-i` patterns end the files."""
    operands: list[_Word] = []
    i = 0
    while i < len(args):
        t = args[i].text
        if t in ("-x", "-i", "--exclude", "--include"):
            break
        if t.startswith("-") and t != "-":
            i += 2 if t in ("-P", "--password", "-b", "-n", "-Z", "-O", "--out", "-t", "-tt") else 1
            continue
        operands.append(args[i])
        i += 1
    if not operands:
        return []
    return [(operands[0], None, _DEST, "write")] + [
        (w, None, _SOURCE, "read") for w in operands[1:]
    ]


def _unzip(args: list[_Word]) -> list[_Take]:
    """`unzip ARCHIVE [MEMBERS…] [-d DIR]`: the archive is read, the directory written; members are names inside."""
    out: list[_Take] = []
    archive_seen = False
    i = 0
    while i < len(args):
        t = args[i].text
        i += 1
        if t == "-d" and i < len(args):
            out.append((args[i], None, _DEST, "write"))
            i += 1
        elif t in ("-x",):
            break
        elif t == "-P":
            i += 1
        elif t.startswith("-"):
            continue
        elif not archive_seen:
            out.append((args[i - 1], None, _SOURCE, "read"))
            archive_seen = True
    return out


_RSYNC_VALUED = _fs(
    "-e --rsh -f --filter --exclude --include --password-file -T --temp-dir --log-file --port --chmod --chown "
    "--bwlimit -M --remote-option --partial-dir --backup-dir --suffix --compare-dest --link-dest --copy-dest -B "
    "--block-size --timeout --contimeout --info --debug --out-format --iconv --exclude-from --include-from "
    "--files-from --rsync-path --max-size --min-size"
)
_SCP_VALUED = _fs("-P -i -o -F -c -l -S -J -D -X")


def _copy_remote(args: list[_Word], valued: frozenset[str]) -> list[_Take]:
    """`rsync` and `scp`: the local operands. With the last one remote, the others are sent (read); with it local,
    it is written and the local others read."""
    operands: list[_Word] = []
    i = 0
    while i < len(args):
        t = args[i].text
        i += 1
        if t.startswith("-") and t != "-":
            if "=" not in t and t in valued:
                i += 1
            continue
        operands.append(args[i - 1])
    if len(operands) < 2:
        return [(w, None, _SOURCE, "read") for w in operands if not _REMOTE.match(w.text)]
    *sources, dest = operands
    out: list[_Take] = [(w, None, _SOURCE, "read") for w in sources if not _REMOTE.match(w.text)]
    if not _REMOTE.match(dest.text):
        out.append((dest, None, _DEST, "write"))
    return out


_CURL_DATA = _fs("-d --data --data-binary --data-ascii --data-urlencode --json")


#: curl's options that name a file, with its role and what a grant must allow for it.
_CURL_FILES = {
    "-T": (_SOURCE, "read"),
    "--upload-file": (_SOURCE, "read"),
    "-K": (_SOURCE, "read"),
    "--config": (_SOURCE, "read"),
    "-o": (_DEST, "write"),
    "--output": (_DEST, "write"),
}
_CURL_FORM = _fs("-F --form")


def _curl(args: list[_Word]) -> list[_Take]:
    """`curl`: a file it uploads (`-T`), sends as a body (`-d @f`, `--data-urlencode name@f`), in a form
    (`-F name=@f`, `-F name=<f`) or reads its options from (`-K`), and one it writes (`-o`). Its operands are
    URLs."""
    out: list[_Take] = []
    i = 0
    while i < len(args):
        w = args[i]
        t = w.text
        i += 1
        if t.startswith("--"):
            name, eq, value = t.partition("=")
        elif t.startswith("-") and len(t) > 2:
            name, eq, value = t[:2], "=", t[2:]  # `-Tfile`, `-d@body.json`
        else:
            name, eq, value = t, "", ""
        known = name in _CURL_FILES or name in _CURL_DATA or name in _CURL_FORM
        if not known:
            continue
        target = w
        if not eq:
            if i >= len(args):
                break
            target, value = args[i], args[i].text
            i += 1
        named = value if target is w else None
        if name in _CURL_FILES:
            out.append((target, named, *_CURL_FILES[name]))
        elif name in _CURL_DATA:
            at = value.find("@")
            if at == 0 or (at > 0 and name == "--data-urlencode"):
                out.append((target, value[at + 1 :], _SOURCE, "read"))
        else:
            _, _, field_value = value.partition("=")
            if field_value[:1] in ("@", "<"):
                out.append((target, field_value[1:].split(";", 1)[0], _SOURCE, "read"))
    return out


def _wget(args: list[_Word]) -> list[_Take]:
    """`wget`: the file it writes (`-O`), posts (`--post-file`) or reads its URLs from (`-i`)."""
    flags = {
        "-O": (_DEST, "write"),
        "--output-document": (_DEST, "write"),
        "--post-file": (_SOURCE, "read"),
        "--body-file": (_SOURCE, "read"),
        "-i": (_SOURCE, "read"),
        "--input-file": (_SOURCE, "read"),
    }
    return _flag_files(args, flags)


def _psql(args: list[_Word]) -> list[_Take]:
    """`psql`: the script it runs (`-f`) and the files it writes its output (`-o`) or log (`-L`) to."""
    flags = {
        "-f": (_SOURCE, "read"),
        "--file": (_SOURCE, "read"),
        "-o": (_DEST, "write"),
        "--output": (_DEST, "write"),
        "-L": (_DEST, "write"),
        "--log-file": (_DEST, "write"),
    }
    return _flag_files(args, flags)


def _flag_files(args: list[_Word], flags: Mapping[str, tuple[Role, str]]) -> list[_Take]:
    out: list[_Take] = []
    i = 0
    while i < len(args):
        w = args[i]
        t = w.text
        i += 1
        name, eq, value = t.partition("=")
        if name in flags and eq:
            out.append((w, value, *flags[name]))
        elif t in flags and i < len(args):
            out.append((args[i], None, *flags[t]))
            i += 1
        elif not t.startswith("--") and t[:2] in flags and len(t) > 2:
            out.append((w, t[2:], *flags[t[:2]]))
    return out


def _command_takes(words: list[_Word]) -> tuple[str, list[_Word], list[_Take]]:
    """The command's name (past runners and assignments), its arguments, and the files it names."""
    i, runner = 0, ""
    while i < len(words):
        t = words[i].text
        if t in _KEYWORDS and not runner:
            i += 1
        elif t in _RUNNERS:
            runner = t
            i += 1
        elif runner and t.startswith("-"):
            i += 2 if t in _RUNNER_VALUED else 1
        elif runner == "timeout" and _DURATION.fullmatch(t):
            runner, i = "", i + 1
        elif _ASSIGNMENT.match(t):
            i += 1
        else:
            break
    if i >= len(words) or words[i].computed:
        return "", [], []
    head = posixpath.basename(words[i].text) if "/" in words[i].text else words[i].text
    args = words[i + 1 :]
    if head in _SPECS:
        return head, args, _generic(head, args, _SPECS[head])
    if _PYTHON_HEAD.fullmatch(head):
        return head, args, _generic(head, args, _PYTHON)
    reader = {
        "tar": _tar,
        "zip": _zip,
        "unzip": _unzip,
        "curl": _curl,
        "wget": _wget,
        "psql": _psql,
    }.get(head)
    if reader is not None:
        return head, args, reader(args)
    if head == "rsync":
        return head, args, _copy_remote(args, _RSYNC_VALUED)
    if head == "scp":
        return head, args, _copy_remote(args, _SCP_VALUED)
    return head, args, []


def _redirect_takes(words: list[_Word]) -> list[_Take]:
    out: list[_Take] = []
    for w in words:
        op = w.redirect
        if op in (">", ">>", ">|", "&>", "&>>") or (op == ">&" and not w.text.isdigit()):
            out.append((w, None, _DEST, "write"))
        elif op in ("<", "<>"):
            out.append((w, None, _SOURCE, "read"))
            if op == "<>":
                out.append((w, None, _DEST, "write"))
    return out


# --------------------------------------------------------------------------- the walk


def file_operands(
    command: str, *, home: str | None, workspace_root: str | None, cwd: str | None
) -> tuple[FileOperand, ...]:
    """The files `command` names as operands of file-taking commands and redirections (`_file_operands`), read
    once per command: preparation asks again for every path entity a command has."""
    return _file_operands(command or "", home, workspace_root, cwd)


@lru_cache(maxsize=64)
def _file_operands(
    command: str, home: str | None, workspace_root: str | None, cwd: str | None
) -> tuple[FileOperand, ...]:
    """The files `command` names as operands of file-taking commands and redirections, relative ones resolved where
    each command runs (see the module): once for each directory it may run in. Absolute and `~/` ones are kept too,
    with `moved` False. A relative one is left out where the directory is unknown."""
    base = cwd or workspace_root
    start = normalise_path(base, home=home, workspace_root=workspace_root) if base else None
    out: list[FileOperand] = []
    for places, others, words in _walk(
        command or "", start, home=home, workspace_root=workspace_root
    ):
        plain = [w for w in words if w.redirect is None]
        head, _, takes = _command_takes(plain)
        redirects = _redirect_takes(words)
        for i, (w, named, role, action) in enumerate([*takes, *redirects]):
            raw = w.text if named is None else named
            word = w if named is None else _Word(raw, w.start, w.end, w.computed)
            if not _file_word(word):
                continue
            # Where it is resolved: where the command runs when every `cd` before it worked, and (`possible`)
            # anywhere else it may run.
            where: list[tuple[str | None, bool]] = []
            if _anchored(raw):
                where = [(start, False)]
            else:
                if None not in places:
                    where += [(p, False) for p in sorted(p for p in places if p is not None)]
                if None not in others:
                    where += [(p, True) for p in sorted(p for p in others if p is not None)]
            for place, possible in where:
                path, _ = resolve_token(raw, place or "/", home=home, workspace_root=workspace_root)
                if path in ("/dev/null", "/dev/stdin", "/dev/stdout", "/dev/stderr"):
                    continue
                moved = place != start and not _anchored(raw)
                by = head if i < len(takes) else ""
                out.append(
                    FileOperand(
                        raw, path, role, action, w.start, w.end, moved, place or "/", by, possible
                    )
                )
    return tuple(out)


#: The most directories a command is followed in at once; past it, where it runs is not known.
_MAX_PLACES = 4
#: Words before a builtin that still run it (`builtin cd`, `command cd`).
_BUILTIN_PREFIXES = frozenset({"builtin", "command"})


def _walk(
    command: str, start: str | None, *, home: str | None, workspace_root: str | None
) -> Iterator[tuple[frozenset[str | None], frozenset[str | None], list[_Word]]]:
    """Each simple command's words with the directories it runs in when every `cd` before it worked, and the others
    it may run in (None: one the scan cannot know).

    A `cd` moves the commands joined to it by `&&`. A command after any other separator (`;`, a newline, `||`, `&`)
    runs where the `cd` went, or, if the `cd` failed or an `if`, `||` or `&&` skipped it, where it started: that
    directory is kept as another it may run in. A `popd` goes back where its `pushd` started. A `cd` in a pipeline or
    the background, or in a subshell for the commands after the subshell, moves nothing. A `cd` the scan cannot
    follow (`cd $DIR`, `cd -`, `cd a b`), `eval` and a sourced script make the directory unknown."""
    Places = frozenset[str | None]
    here: Places = frozenset({start})
    maybe: Places = frozenset()
    fallback: Places = frozenset()  # where the current `&&` list was before its `cd`s
    stack: list[tuple[Places, Places, Places]] = []
    pushed: list[tuple[Places, Places]] = []
    for seg in _lex(command):
        stack.extend([(here, maybe, fallback)] * seg.opens)
        if seg.sep_before == "||" and fallback:
            # runs when the list before failed: at its `cd` (where it started) or later (where it went)
            here, maybe, fallback = fallback, (maybe | here) - fallback, frozenset()
        elif seg.sep_before != "&&":
            maybe, fallback = (maybe | fallback) - here, frozenset()
        own = seg.sep_before in ("|", "|&") or seg.sep_after in ("|", "|&", "&")
        plain = [w for w in seg.words if w.redirect is None]
        while plain and (plain[0].text in _KEYWORDS or plain[0].text in _BUILTIN_PREFIXES):
            plain = plain[1:]
        head = plain[0].text if plain else ""
        if head in ("cd", "pushd", "popd"):
            if not own and head == "popd":
                # back where its `pushd` started, whether or not that `pushd` worked
                here, maybe = pushed.pop() if pushed else (frozenset({None}), frozenset())
                fallback = frozenset()
            elif not own:
                to = frozenset(_cd_target(plain[1:], c, home, workspace_root) for c in here)
                if head == "pushd":
                    pushed.append((here, maybe))
                here, fallback = to, fallback | here
        else:
            yield here, maybe - here, seg.words
            if head in ("eval", "source", ".") and not own:
                # what it runs may change directory: where the next command runs is not known
                here, maybe = frozenset({None}), frozenset()
        if len(here) > _MAX_PLACES:
            here = frozenset({None})
        if len(maybe | fallback) > _MAX_PLACES:
            maybe, fallback = frozenset({None}), frozenset()
        for _ in range(seg.closes):
            if stack:
                here, maybe, fallback = stack.pop()


def _cd_target(
    args: list[_Word], cwd: str | None, home: str | None, workspace_root: str | None
) -> str | None:
    """Where `cd ARGS` run in `cwd` goes; None when the scan cannot know."""
    operands = [w for w in args if not w.text.startswith("-") or w.text == "-"]
    if not operands:
        return normalise_path(home, home=home, workspace_root=None) if home else None
    first = operands[0]
    if len(operands) > 1 or first.computed or first.text == "-":
        return None
    if cwd is None and not _anchored(first.text):
        return None
    return resolve_token(first.text, cwd or "/", home=home, workspace_root=workspace_root)[0]


def _anchored(raw: str) -> bool:
    return raw.startswith(("/", "~", "$HOME"))
