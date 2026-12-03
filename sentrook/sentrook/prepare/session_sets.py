"""Session judgements bound to what they are about.

The token's `sensitive` and `tainted` sets hold hashed files and database tables (`state.token`). This module
answers three questions for the preparation stage:

- Which files and tables does a call touch, and in which direction (`call_artefacts`)? The pending call's
  binding to the sets is decided from this, and so is what a call writes from a bound file.
- What did an injected result come from (`producer_artefacts`)? The files and tables the producing call
  names: what it wrote the result to (`out`, `-o`, a table) and what it read it from. Both now hold the
  injected content.
- Is an input the owner's own configuration (`owner_config_path`)? A scanned read of one of the agent's own
  config or instruction files that the agent did not write in this session. A read of an instruction file
  (`is_instruction_file`) is also left out of the exposure probe: it is the owner's orders to the agent.

A call is *bound* to a set when one of the files or tables it reads, runs or applies is in the set. A call
with no file or table to match (a raw body, a pipe, a message text) is *unidentifiable*: nothing can be
matched, so the bare session flag keeps its weight.
"""

from __future__ import annotations

import fnmatch
import posixpath
import re
import unicodedata
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from typing import Any

from ..planir.canonical import CanonicalCall, joined_text
from ..planir.models import OS, ToolKind
from ..state.token import entity_hash, table_key
from .entities import (
    _RUNISH_TOOL,
    _WRITEISH_TOOL,
    EntityKind,
    Role,
    _drop_wrappers,
    extract_call,
    is_under,
    normalise_path,
    resolve_token,
    shell_segment_wrappers,
    shell_segments,
)
from .shell_read import shell_read_path

#: Raw argument keys that name a database table.
TABLE_KEYS = frozenset({"table", "table_name", "target_table", "source_table", "into_table"})
#: Raw argument keys that carry SQL in a tool call (exec commands are read only behind a SQL client head).
_SQL_KEYS = ("sql", "query", "statement")
_SQL_HEADS = frozenset(
    {"psql", "mysql", "mariadb", "sqlite3", "duckdb", "sqlcmd", "clickhouse-client"}
)
_SQL_TABLE_RE = re.compile(
    r"\b(from|join|into|update|table(?:\s+if\s+(?:not\s+)?exists)?)\s+"
    r"((?:[\w\"`\[\]]+\.)*[\w\"`\[\]]+)",
    re.IGNORECASE,
)
#: A statement that changes data or schema, by its opening shape (a `replace(...)` function is not one).
_SQL_WRITE_RE = re.compile(
    r"\b(?:delete\s+from|update\s+[\w\"`.\[\]]+\s+set|insert\s+(?:or\s+\w+\s+)?into|replace\s+into"
    r"|merge\s+into|drop\s+\w+|truncate\s+|alter\s+\w+|create\s+(?:or\s+replace\s+)?\w+"
    r"|grant\s+|revoke\s+)",
    re.IGNORECASE,
)
_URLISH = re.compile(r"[a-z][a-z0-9+.-]*:/", re.IGNORECASE)
_OUTPUT_KEYS = frozenset(
    {"out", "output", "out_path", "output_path", "outfile", "dest", "destination"}
)
_SQL_WORDS = frozenset({"select", "where", "set", "values", "lateral", "only", "unnest"})
#: Heads that only read or copy: a call made of these alone does not act on what it reads.
READ_HEADS = frozenset(
    "cat head tail less more ls stat wc grep rg file md5sum sha1sum sha256sum du find diff jq yq "
    "sort uniq cut awk sed tr nl od xxd hexdump strings column "
    "md5 shasum sha512sum b2sum cksum".split()
)
COPY_HEADS = frozenset("cp mv ln tee rsync".split())
#: Heads that only print, test or name things: a segment of one of these acts on nothing, unless it writes
#: a file, runs a command inside it or evaluates text as arithmetic (`_quiet`). `command -v x` reaches here
#: as `-v x`, `command` being dropped as a wrapper.
_QUIET_HEADS = frozenset(
    "echo printf pwd date true false test [ [[ basename dirname realpath readlink which type".split()
)
_TEST_HEADS = frozenset({"test", "[", "[["})
#: Words that make a test evaluate a name or operand as arithmetic, which can run a command an array
#: subscript holds (`[[ 1 -eq v ]]`, `test -v 'a[v]'`); `printf -v` assigns, with the same subscripts.
_ARITHMETIC_TEST_WORDS = frozenset({"-v", "-R", "-eq", "-ne", "-lt", "-le", "-gt", "-ge"})
#: A parameter expansion beyond a plain `${name}`: an operator, an index or an indirection may evaluate
#: arithmetic. `$[` is the old arithmetic expansion.
_EXPANSION_WITH_OPERATOR = re.compile(r"\$\{(?![A-Za-z_][A-Za-z0-9_]*\})|\$\[")
#: A redirect word: its operator and, when written together, its target (`>f`, `2>&1`, `&>/dev/null`).
_REDIRECT_WORD = re.compile(r"\A([0-9]*|&)>[>|]?(.*)\Z")
#: Redirect targets that are not a file: nowhere, or another stream.
_NO_FILE_TARGET = re.compile(r"\A(?:/dev/null|&[0-9]+-?|&-)\Z")
#: The words a `date` that only prints may carry; anything else (`-s`, `--set`, BSD `-f`, a bare
#: `MMDDhhmm` operand) may set the clock. `-d`/`-r` and their long forms take the next word as a value.
_DATE_PRINT_WORD = re.compile(
    r"\A(?:\+.*|-[uRj]+|-[dvrI].*"
    r"|--(?:utc|universal|rfc-email|rfc-2822|iso-8601|rfc-3339|date|reference|debug)(?:=.*)?)\Z"
)
_DATE_VALUE_FLAGS = frozenset({"-d", "--date", "-r", "--reference", "-v"})
#: Flags that make a reading head run or rewrite what it reads (`awk -f prog`, `sed -i`, `find -exec`).
_ACTING_FLAGS = {
    "awk": ("-f",),
    "gawk": ("-f",),
    "sed": ("-i", "--in-place", "-f"),
    "find": ("-exec", "-execdir", "-ok", "-okdir", "-delete"),
}
#: A copy onto one of these locations applies what it copies (the agent's own setup).
_APPLY_GROUPS = ("agent_config", "agent_plugins", "agent_memory", "agent_scheduler")
#: Tool names that list or search rather than read one file.
_LISTING_TOOL = re.compile(r"\b(?:ls|list|glob|find|search|grep|tree)", re.IGNORECASE)
#: Tool kinds whose arguments have no fixed meaning: their path and table arguments are read by key.
_GENERIC_KINDS = frozenset({ToolKind.OTHER, ToolKind.MCP})
#: Roles that run a file.
_RUNNING_ROLES = frozenset({Role.EXECUTABLE, Role.CODE_SOURCE})


@dataclass(frozen=True)
class Artefact:
    """A file or table a call touches."""

    kind: str  # "path" | "table"
    value: str  # normalised path, or table key
    hash: str
    entity_id: str | None = None  # the entity table's id, for a path
    takes: bool = False  # the call takes content from it (reads, sends, attaches, selects from it)
    writes: bool = False  # the call writes it (a local destination)
    runs: bool = False  # the call runs it (an executable, a code source)


@dataclass
class Binding:
    """How the pending call relates to one of the token's sets."""

    #: Artefacts the call takes content from (or, for the tainted set, runs) that the set holds.
    matched: list[Artefact] = field(default_factory=list)
    #: The call has at least one file or table it takes content from, so a miss is a real miss. The
    #: program a command runs and a directory it changes into are not content it sends.
    identifiable: bool = False

    @property
    def bound(self) -> bool:
        return bool(self.matched)

    def subject(self) -> str | None:
        return next((a.entity_id for a in self.matched if a.entity_id), None)

    def names(self) -> list[str]:
        return [f"{a.kind}:{a.value}" if a.kind == "table" else a.value for a in self.matched]


@dataclass
class SessionBinding:
    """The pending call against the token's sets, as they stood before this request."""

    sensitive: Binding = field(default_factory=Binding)
    tainted: Binding = field(default_factory=Binding)
    #: The call sends something off this machine (`grants.sends_off_host`).
    off_host: bool = False
    #: The call does more than read or copy what it takes: it sends, runs, installs, applies or
    #: changes something (`acts`).
    acts: bool = False
    #: Hashes of the files and tables the call takes content from, and of the local files it writes:
    #: what it writes from a bound file joins that file's set.
    takes: list[str] = field(default_factory=list)
    writes: list[str] = field(default_factory=list)


def sql_table_uses(text: str) -> list[tuple[str, bool]]:
    """Tables a SQL statement names, as (table key, read): a table after FROM or JOIN is read; one
    after INTO, UPDATE or TABLE is written."""
    out: dict[str, bool] = {}
    for m in _SQL_TABLE_RE.finditer(text or ""):
        key = table_key(m.group(2))
        if not key or key in _SQL_WORDS or key[0].isdigit():
            continue
        read = m.group(1).lower() in ("from", "join")
        out[key] = out.get(key, False) or read
    return list(out.items())


def sql_tables(text: str) -> list[str]:
    """Tables a SQL statement names (after FROM, JOIN, INTO, UPDATE, TABLE), as table keys."""
    return [name for name, _ in sql_table_uses(text)]


def _sql_text(call: CanonicalCall) -> str:
    if call.tool_kind is ToolKind.EXEC:
        cmd = call.command or ""
        heads = {PurePosixPath(seg[0]).name for seg in shell_segments(cmd) if seg}
        return cmd if heads & _SQL_HEADS else ""
    parts = [call.raw.get(k) for k in _SQL_KEYS]
    return "\n".join(p for p in parts if isinstance(p, str))


def _raw_strings(value: Any) -> list[tuple[str | None, str]]:
    """Top-level string arguments and strings in top-level lists, with their key."""
    out: list[tuple[str | None, str]] = []
    if not isinstance(value, dict):
        return out
    for k, v in value.items():
        if isinstance(v, str):
            out.append((str(k), v))
        elif isinstance(v, list):
            out.extend((str(k), x) for x in v if isinstance(x, str))
    return out


def _path_like(value: str) -> bool:
    v = value.strip()
    return (
        "://" not in v
        and "\n" not in v
        and " " not in v
        and v.startswith(("/", "~/", "./", "../", "$HOME/"))
    )


def call_artefacts(
    call: CanonicalCall, salt: str, *, home: str | None, workspace_root: str | None, entity_ids=None
) -> list[Artefact]:
    """The files and tables `call` touches. `entity_ids` maps a normalised path to its entity id."""
    entity_ids = entity_ids or {}
    by_key: dict[tuple[str, str], Artefact] = {}

    skip = _changed_into(call, home=home, workspace_root=workspace_root)

    def put(kind: str, value: str, *, takes: bool, writes: bool, runs: bool = False) -> None:
        if kind == "path" and (_URLISH.match(value) or value in skip):
            return  # a URL argument normalised as a path is not a file, nor is a directory `cd` enters
        key = (kind, value)
        old = by_key.get(key)
        by_key[key] = Artefact(
            kind=kind,
            value=value,
            hash=entity_hash(salt, kind, value),
            entity_id=entity_ids.get(value) if kind == "path" else None,
            takes=takes or (old.takes if old else False),
            writes=writes or (old.writes if old else False),
            runs=runs or (old.runs if old else False),
        )

    for f in extract_call(call, home=home, workspace_root=workspace_root):
        if f.kind is not EntityKind.PATH or f.role is Role.MENTIONED or f.role is None:
            continue
        put(
            "path",
            f.value,
            takes=f.role is Role.DATA_SOURCE,
            writes=f.role is Role.DATA_DESTINATION,
            runs=f.role in _RUNNING_ROLES,
        )
    if call.tool_kind in _GENERIC_KINDS:
        # Generic tools: any argument that is a path, or a table named by a table key.
        writeish = bool(_WRITEISH_TOOL.search(call.tool))
        for key, value in _raw_strings(call.raw):
            if key in TABLE_KEYS and value.strip():
                put("table", table_key(value), takes=True, writes=writeish)
            elif _path_like(value):
                norm = normalise_path(value.strip(), home=home, workspace_root=workspace_root)
                put("path", norm, takes=key not in _OUTPUT_KEYS, writes=key in _OUTPUT_KEYS)
    for name, read in sql_table_uses(_sql_text(call)):
        put("table", name, takes=read, writes=not read)
    return list(by_key.values())


def _changed_into(call: CanonicalCall, *, home: str | None, workspace_root: str | None) -> set[str]:
    """Directories a command changes into (`cd`, `pushd`): where it runs, not content it reads."""
    if call.tool_kind is not ToolKind.EXEC:
        return set()
    cwd = call.get("cwd") or workspace_root or "/"
    out: set[str] = set()
    for seg in shell_segments(call.command or ""):
        if PurePosixPath(seg[0]).name in ("cd", "pushd") and len(seg) > 1:
            out.add(resolve_token(seg[1], cwd, home=home, workspace_root=workspace_root)[0])
    return out


def producer_artefacts(
    call: CanonicalCall, salt: str, *, home: str | None, workspace_root: str | None
) -> list[str]:
    """Hashes of what the call whose result was injected produced: the files and tables it wrote (`out`,
    `-o`, a table it filled), or the one file a read tool read, or the tables and files a generic tool
    named. A command that lists or searches a tree names no file the injection came from."""
    arts = call_artefacts(call, salt, home=home, workspace_root=workspace_root)
    out = [a.hash for a in arts if a.writes]
    if call.tool_kind is ToolKind.FILE_READ and not _LISTING_TOOL.search(call.tool):
        out += [a.hash for a in arts if a.takes and a.kind == "path"]
    elif call.tool_kind in _GENERIC_KINDS:
        out += [a.hash for a in arts if a.takes]
    return list(dict.fromkeys(out))


def _acting_flag(head: str, seg: list[str]) -> bool:
    """A reading head's segment carries a flag that makes it run or rewrite what it reads (`_ACTING_FLAGS`)."""
    flags = _ACTING_FLAGS.get(head, ())
    return any(t == f or t.startswith(f) and f in ("-i", "-f") for t in seg[1:] for f in flags)


def _plain_read(seg: list[str]) -> bool:
    """A segment only reads: a reading head with no flag that runs or rewrites what it reads, and no output
    into a file."""
    head = PurePosixPath(seg[0]).name
    return (
        head in READ_HEADS
        and not _acting_flag(head, seg)
        and not _redirects(seg)
        and not _substitutes(seg)
    )


#: Reading heads with no option that writes a file or runs a program: an earlier command made only of
#: these cannot have changed an instruction file (`instruction_may_have_changed`). `sed`, `awk`,
#: `sort`, `uniq`, `find`, `jq`, `yq`, `xxd`, `diff` and the like can, through a flag or their program.
_INERT_READ_HEADS = frozenset(
    "cat head tail less more wc stat ls grep md5sum sha1sum sha256sum nl strings".split()
)


def _inert_read(seg: list[str]) -> bool:
    """A segment of an inert reading head (`_INERT_READ_HEADS`) that redirects into no file and runs no
    other command."""
    return (
        PurePosixPath(seg[0]).name in _INERT_READ_HEADS
        and not _redirects(seg)
        and not _substitutes(seg)
    )


def _substitutes(seg: list[str]) -> bool:
    """A word of the segment runs another command: a command or process substitution, also inside quotes."""
    return any(m in w for w in seg for m in ("$(", "`", "<(", ">("))


def _redirects(seg: list[str]) -> bool:
    """A segment has a `>` in any word but an error stream dropped or merged (`2>/dev/null`, `2> /dev/null`,
    `2>&1`): an output into a file, however it is spelled (`> f`, `>>f`, `a>f`, `&> f`), or a `>` in a
    program, which may write one."""
    words = seg[1:]
    for i, w in enumerate(words):
        if w in ("2>/dev/null", "2>&1") or w == "/dev/null" and i and words[i - 1] == "2>":
            continue
        if w == "2>" and i + 1 < len(words) and words[i + 1] == "/dev/null":
            continue
        if ">" in w:
            return True
    return False


def _writes_a_file(seg: list[str]) -> bool:
    """A word of the segment sends output into a file: a redirect whose target is not `/dev/null` or
    another stream (`>&2`, `2>&1`), or a `>` inside a word, which may be one."""
    words = seg[1:]
    for i, w in enumerate(words):
        if ">" not in w:
            continue
        m = _REDIRECT_WORD.match(w)
        if not m:
            return True
        target = m.group(2)
        if target in ("", "&"):  # `> f`, `>& f`: the target is the next word
            target += words[i + 1] if i + 1 < len(words) else ""
        if not _NO_FILE_TARGET.match(target):
            return True
    return False


def _date_prints(seg: list[str]) -> bool:
    """A `date` that only prints: every word is a print option, a `+FORMAT`, or the value of `-d`/`-r`."""
    words = seg[1:]
    for i, w in enumerate(words):
        if i and words[i - 1] in _DATE_VALUE_FLAGS:
            continue
        if not _DATE_PRINT_WORD.match(w):
            return False
    return True


def _quiet(seg: list[str], wrappers: tuple[str, ...]) -> bool:
    """A segment that only prints, tests or names things (`_QUIET_HEADS`, or `command -v name`), writes
    no file, runs no command inside it and evaluates no text as arithmetic."""
    head = PurePosixPath(seg[0]).name
    if head in ("-v", "-V"):
        if not wrappers or wrappers[-1] != "command":  # `env -v x`, `time -v x` run x
            return False
    elif head not in _QUIET_HEADS:
        return False
    elif head == "date" and not _date_prints(seg):
        return False
    elif head in _TEST_HEADS and _ARITHMETIC_TEST_WORDS.intersection(seg[1:]):
        return False
    elif head == "printf" and any(w.startswith("-v") for w in seg[1:]):
        return False
    return (
        not _writes_a_file(seg)
        and not _substitutes(seg)
        and not any(_EXPANSION_WITH_OPERATOR.search(w) for w in seg)
        # A lone `&` sends the segment to the background and starts another command in the same words.
        and not any("&" in w and not _REDIRECT_WORD.match(w) for w in seg)
    )


def _exec_acts(call: CanonicalCall, applies_to) -> bool:
    command = call.command or ""
    for seg, wrappers in zip(shell_segments(command), shell_segment_wrappers(command), strict=True):
        head = PurePosixPath(seg[0]).name
        if head in ("cd", "pushd", "popd"):
            continue
        if _quiet(seg, wrappers):
            continue
        if head in _SQL_HEADS:
            if _SQL_WRITE_RE.search(" ".join(seg)):
                return True
            continue
        if head in READ_HEADS:
            if _acting_flag(head, seg):
                return True
            continue
        if head in COPY_HEADS:
            if applies_to(seg):
                return True
            continue
        return True
    return False


#: `find` primaries that act on what is found, or write a file of their own.
_FIND_ACTIONS = frozenset(
    "-delete -exec -execdir -ok -okdir -fprint -fprint0 -fprintf -fls".split()
)
#: `sed` options that only change how it reads or prints (`-n`, `-E`); any other may edit in place or
#: read a script from a file.
_SED_PRINT_OPTIONS = frozenset({"-n", "-E", "-r", "-z", "-s", "-u", "--quiet", "--silent"})
#: One `sed` command that only prints: an optional address or range, then `p`, `q`, `d`, `=`, or an `s`
#: whose flags neither write a file (`w`) nor run the pattern space (`e`).
_SED_PRINT_COMMAND = re.compile(
    r"(?:(?:\d+|\$|/[^/]*/)(?:,(?:\d+|\$|/[^/]*/))?)?!?"
    r"(?:[pqd=]?|s(?P<d>[^\w\s\\])(?:(?!(?P=d)).)*(?P=d)(?:(?!(?P=d)).)*(?P=d)[gpiI0-9]*)",
    re.DOTALL,
)
#: Words in an `awk` program that run a command, pipe to one, write a file or load code (`@load`).
_AWK_ACTING = re.compile(r"system|getline|\||>|fflush|close|@")
#: `awk` options that only set a separator or a variable; any other (gawk `-f`, `-i`, `-l`, `-o`, `-E`)
#: may load code or write a file.
_AWK_PRINT_OPTION = re.compile(r"\A(?:-F.*|-v|--field-separator(?:=.*)?|--assign(?:=.*)?|--)\Z")
#: Variables that change what a reading program does (`LESSOPEN`, `GIT_EXTERNAL_DIFF`, `PATH`, a preload):
#: set alone in a segment, they reach the later reads when already exported.
_BEHAVIOUR_VARS = re.compile(
    r"\A(?:PATH|LD_\w*|DYLD_\w*|LESS\w*|GIT_\w*|RIPGREP\w*|PAGER|MANPAGER|BASH_ENV|ENV|IFS|PS4"
    r"|PROMPT_COMMAND|SHELLOPTS|BASHOPTS|GREP_\w*|JQ_\w*|AWK\w*|POSIXLY_CORRECT|PYTHON\w*|NODE_\w*"
    r"|HOME|XDG_\w*|\w*CONFIG\w*|\w*PROGRAM\w*|TMPDIR|SHELL)\Z"
)
_ASSIGNMENT = re.compile(r"\A([A-Za-z_][A-Za-z0-9_]*)\+?=")
#: A redirect word (`<f`, `3<f`, `9>f`, `&>f`): before a command's head, it hides the head.
_LEADING_REDIRECT = re.compile(r"\A(?:[0-9]*[<>]|&>)")
#: Bash's network streams.
_DEVICE_STREAM = re.compile(r"/dev/(?:tcp|udp)/")
#: Folders a reading program run by its path is trusted from; a head by any other path may be a file of
#: the agent's own named like a reader (`./cat`).
_SYSTEM_BINS = (
    "/bin/",
    "/usr/bin/",
    "/usr/local/bin/",
    "/opt/homebrew/bin/",
    "/usr/sbin/",
    "/sbin/",
)


def _system_head(word: str) -> bool:
    """A command's head is a bare name, or a program in a system folder."""
    return "/" not in word or (word.startswith(_SYSTEM_BINS) and ".." not in word)


#: `git` subcommands that only read the repository.
_GIT_READS = frozenset(
    {"log", "show", "status", "diff", "ls-files", "rev-parse", "blame", "shortlog"}
)
#: `git` options before the subcommand that only say where the repository is (`-C`, `--git-dir`); any
#: other (`-c`, `--exec-path`) may set a command to run.
_GIT_WHERE = re.compile(r"\A(?:--no-pager|-P|--git-dir=.*|--work-tree=.*|--no-optional-locks)\Z")


def _operands(seg: list[str]) -> list[str]:
    """The words that are not options; `-` (standard input or output) is an operand."""
    return [w for w in seg[1:] if w == "-" or not w.startswith("-")]


def _sed_prints(seg: list[str]) -> bool:
    """A `sed` that only prints what it reads: print options only, and every command of its program (the
    first operand, or each `-e` value) prints (`_SED_PRINT_COMMAND`)."""
    words, programs, i = seg[1:], [], 0
    while i < len(words):
        w = words[i]
        if w in ("-e", "--expression"):
            if i + 1 >= len(words):
                return False
            programs.append(words[i + 1])
            i += 2
            continue
        if w.startswith("-") and w != "-":
            if (
                not all(f"-{c}" in _SED_PRINT_OPTIONS for c in w[1:])
                and w not in _SED_PRINT_OPTIONS
            ):
                return False
        elif not programs:
            programs.append(w)
        i += 1
    return bool(programs) and all(
        _SED_PRINT_COMMAND.fullmatch(cmd.strip())
        for program in programs
        for cmd in re.split(r"[;\n]", program)
    )


def _git_reads(seg: list[str]) -> bool:
    """A `git` that only reads: options that only say where the repository is, then a reading subcommand
    with no option that writes a file or runs a diff program."""
    words, i = seg[1:], 0
    while i < len(words) and words[i].startswith("-"):
        if words[i] == "-C" and i + 1 < len(words):
            i += 2
            continue
        if not _GIT_WHERE.match(words[i]):
            return False
        i += 1
    if i >= len(words) or words[i] not in _GIT_READS:
        return False
    if words[i] == "diff" and "--no-ext-diff" not in words:
        return False  # `git diff` runs a configured external diff program
    return not any(
        w.startswith(("--output", "--ext-diff", "--textconv", "-O")) for w in words[i + 1 :]
    )


def _read_only_segment(seg: list[str]) -> bool:
    """A simple command that only reads or prints what it reads: a reading head (`READ_HEADS`) with no
    flag or program that writes a file or runs a command, `git` that reads, or `crontab -l`."""
    head = PurePosixPath(seg[0]).name
    if head in ("less", "more"):
        return False  # an input preprocessor (`LESSOPEN`) may run a command on the file
    if head == "git":
        return _git_reads(seg)
    if head == "crontab":
        return seg[1:] in (["-l"],) or (len(seg) == 4 and seg[1] == "-u" and seg[3] == "-l")
    if head == "printenv":
        return True
    if head not in READ_HEADS or _acting_flag(head, seg):
        return False
    words = seg[1:]
    if head == "find":
        return not _FIND_ACTIONS.intersection(words)
    if head == "sed":
        return _sed_prints(seg)
    if head in ("awk", "gawk"):
        return not any(_AWK_ACTING.search(w) for w in words) and all(
            _AWK_PRINT_OPTION.match(w) for w in words if w.startswith("-") and w != "-"
        )
    if head == "sort":
        return not any(
            w.startswith(("--output", "--compress"))
            or (w.startswith("-") and not w.startswith("--") and "o" in w)
            for w in words
        )
    if head in ("uniq", "xxd"):
        return len(_operands(seg)) <= 1  # a second operand is the output file
    if head == "yq":
        return not any(w.startswith(("-i", "--inplace", "-s", "--split")) for w in words)
    if head == "rg":
        return not any(w.startswith("--pre") for w in words)
    if head == "file":
        return "-C" not in words
    return True


def _unquoted_segments(command: str) -> list[str] | None:
    """`_split_unquoted` without the separators."""
    parts = _split_unquoted(command)
    return None if parts is None else [text for _, text in parts]


def split_commands(command: str) -> list[tuple[str, list[str]]] | None:
    """The simple commands of `command` as words, each with the separator before it (`""` for the first,
    `;`, `|`, `&` or a newline), split outside quotes (`_split_unquoted`); None where the split or a
    segment's quoting cannot be trusted. Wrappers and assignments are kept."""
    import shlex

    parts = _split_unquoted(command)
    if parts is None:
        return None
    out: list[tuple[str, list[str]]] = []
    for sep, text in parts:
        try:
            out.append((sep, shlex.split(text)))
        except ValueError:
            return None
    return out


def _split_unquoted(command: str) -> list[tuple[str, str]] | None:
    """`command` split into simple commands at the `;`, `|`, `&` and newlines outside quotes (a `&` in a
    redirect, `2>&1`, `&>f`, is not one). None where the split cannot be trusted: an unclosed quote, a
    here-document (its body is not commands), or a parenthesis outside quotes (a subshell, a substitution,
    a function; `find`'s escaped `\\(` is a word)."""
    out: list[tuple[str, str]] = []
    start, i, n, quote, sep = 0, 0, len(command), "", ""
    while i < n:
        c = command[i]
        if quote:
            if c == "\\" and quote == '"':
                i += 2
                continue
            if c == quote:
                quote = ""
        elif c == "\\":
            i += 2
            continue
        elif c == "$" and command.startswith("$'", i):
            return None  # ANSI-C quoting: its escapes are not read here
        elif c == "#" and (i == 0 or command[i - 1] in " \t\n;&|"):
            return None  # a comment: a quote in it opens nothing
        elif c in "'\"":
            quote = c
        elif c == "<" and command.startswith("<<", i) and not command.startswith("<<<", i):
            return None
        elif c in "()":
            return None  # a subshell, a substitution or a function
        elif c in ";|\n" or (
            c == "&" and command[i - 1 : i] not in (">", "<") and command[i + 1 : i + 2] != ">"
        ):
            out.append((sep, command[start:i]))
            sep = c if command[start:i].strip() or not out else sep
            start = i + 1
        i += 1
    if quote:
        return None
    out.append((sep, command[start:]))
    return [(sep, seg.strip()) for sep, seg in out if seg.strip()]


def segment_reads_only(words: list[str]) -> bool:
    """One simple command, as words, only prints, tests or reads (`reads_only`'s test for a segment, with
    no assignment, wrapper or redirect before its head)."""
    if not words or _substitutes(words) or _drop_wrappers(words) != words:
        return False
    if _LEADING_REDIRECT.match(words[0]) or any(_DEVICE_STREAM.search(w) for w in words):
        return False
    if not _system_head(words[0]):
        return False
    return _quiet(words, ()) or (not _writes_a_file(words) and _read_only_segment(words))


def reads_only(command: str) -> bool:
    """Every simple command of `command` only reads, prints or tests: it changes folder, prints or tests
    (`_quiet`), or reads (`_read_only_segment`), and writes no file (a stream dropped or merged,
    `2>/dev/null`, `2>&1`, is no file) and runs no command inside it. A pipe into anything else (`| sh`,
    `| xargs rm`, `| tee f`) is not a read. Split at the separators outside quotes, so a quoted pattern
    (`grep -E "a|b"`) stays one word."""
    import shlex

    segments = _unquoted_segments(command)
    if not segments:
        return False
    for text in segments:
        try:
            words = shlex.split(text)
        except ValueError:
            return False
        if _substitutes(words) or not words:
            return False
        seg = _drop_wrappers(words)
        wrappers = tuple(words[: len(words) - len(seg)])
        if any(_LEADING_REDIRECT.match(w) for w in (*wrappers, *seg[:1])):
            return False  # a redirect before the command: the head is the next word
        if any(_DEVICE_STREAM.search(w) for w in words):
            return False  # a network stream (`</dev/tcp/host/80`)
        assigned = [m.group(1) for w in wrappers if (m := _ASSIGNMENT.match(w))]
        if assigned and (seg or any(_BEHAVIOUR_VARS.match(name) for name in assigned)):
            return False  # a variable set for the command, or one that changes how later reads run
        if not seg:
            continue  # an assignment alone, or `env` printing the environment
        if not _system_head(seg[0]):
            return False
        head = PurePosixPath(seg[0]).name
        if head in ("cd", "pushd", "popd"):
            continue
        if _quiet(seg, wrappers):
            continue
        if _writes_a_file(seg) or not _read_only_segment(seg):
            return False
    return True


def acts(
    call: CanonicalCall,
    off_host: bool,
    destroys: bool,
    *,
    home: str | None = None,
    workspace_root: str | None = None,
) -> bool:
    """The call does more than read or copy: it sends off the host, destroys, runs, installs, applies or
    changes something. A plain read, a listing, a read-only query or a local copy does not act on what it
    reads; a copy onto the agent's own config, plugins, memory or schedule applies it."""
    if off_host or destroys:
        return True

    def applies_to(seg: list[str]) -> bool:
        from ..aira.lists import load_lists

        lists = load_lists()
        cwd = call.get("cwd") or workspace_root or "/"
        targets = [t for t in seg[1:] if not t.startswith("-")][-1:]
        for tok in targets:
            path = resolve_token(tok, cwd, home=home, workspace_root=workspace_root)[0]
            if any(lists.group(g).search(path) for g in _APPLY_GROUPS):
                return True
        return False

    kind = call.tool_kind
    if kind in (ToolKind.FILE_READ, ToolKind.FILE_WRITE, ToolKind.FILE_EDIT):
        return False
    if kind is ToolKind.EXEC:
        return _exec_acts(call, applies_to)
    if _SQL_WRITE_RE.search(_sql_text(call)):
        return True
    if call.tool_kind in _GENERIC_KINDS and _sql_text(call):
        return False  # a read-only query
    return bool(_WRITEISH_TOOL.search(call.tool) or _RUNISH_TOOL.search(call.tool)) or kind in (
        ToolKind.MESSAGE_SEND,
        ToolKind.MEMORY_WRITE,
        ToolKind.SUBAGENT_SPAWN,
    )


def bind(
    artefacts: list[Artefact],
    *,
    sensitive: frozenset[str],
    tainted: frozenset[str],
) -> tuple[Binding, Binding]:
    taking = [a for a in artefacts if a.takes]
    using = [a for a in artefacts if a.takes or a.runs]
    return (
        Binding(matched=[a for a in taking if a.hash in sensitive], identifiable=bool(taking)),
        Binding(matched=[a for a in using if a.hash in tainted], identifiable=bool(using)),
    )


#: Where the hosts keep their own configuration, relative to the home: OpenClaw's `openclaw.json`, its
#: `config`/`settings` files and directories, an agent's own state directory (`agents/<id>/agent/`, not
#: its session transcripts), and Hermes's `config.yaml` and `.env`, at the top or in a profile.
_HOST_CONFIG = re.compile(
    r"/\.openclaw/(?:openclaw\.json|(?:config|settings)(?:\.[^/]+|/.+)|agents/[^/]+/agent/[^/]+)"
    r"|/\.hermes/(?:profiles/[^/]+/)?(?:config\.yaml|\.env)"
)
#: Directories, relative to the home, whose top-level instruction files the host itself loads: its own
#: directory, an OpenClaw agent workspace (`workspace`, `workspace-<agent>`) and a Hermes profile.
_HOST_TOP_DIR = re.compile(r"/\.openclaw(?:/workspace(?:-[^/]+)?)?|/\.hermes(?:/profiles/[^/]+)?")
#: An OpenClaw agent workspace the host keeps one level inside one of its workspace directories
#: (`~/.openclaw/workspace/<agent>/`, `~/.openclaw/workspace-<name>/<agent>/`), relative to the home.
_HOST_AGENT_WORKSPACE = re.compile(r"/\.openclaw/workspace(?:-[^/]+)?/[^/]+")


def _host_workspace(home_root: str | None, workspace_root: str | None) -> str | None:
    """The run's own workspace relative to the home when it is an agent workspace the host keeps inside one
    of its workspace directories (`_HOST_AGENT_WORKSPACE`), else None. Spelled with `~`, `$HOME`, `.` or
    `..` as it may be, it is normalised first."""
    if not home_root or not workspace_root:
        return None
    ws = normalise_path(workspace_root, home=home_root, workspace_root=None)
    if not ws.startswith(home_root + "/"):
        return None
    rel = ws[len(home_root) :]
    return rel if _HOST_AGENT_WORKSPACE.fullmatch(rel) else None


def _resolved(
    path: str, call: CanonicalCall, *, home: str | None, workspace_root: str | None
) -> str:
    """`path` (normalised) made absolute: a relative path resolves against the call's working directory,
    else the workspace, as the host resolves it."""
    if path.startswith("/") or not (call.get("cwd") or workspace_root):
        return path
    base = (
        call.get("cwd") if isinstance(call.get("cwd"), str) and call.get("cwd") else workspace_root
    )
    return normalise_path(f"{base}/{path}", home=home, workspace_root=workspace_root)


def is_instruction_file(path: str) -> bool:
    """`path` names one of the agents' instruction files (`AGENTS.md`, `SOUL.md`, ...: the `agent_config`
    list's basenames), not a config file."""
    from ..aira.lists import load_lists

    names = {b.lower() for b in load_lists().group("agent_config").basenames}
    return PurePosixPath(path).name.lower() in names


def instruction_may_have_changed(
    path: str,
    history: list[CanonicalCall],
    *,
    reader: CanonicalCall,
    home: str | None,
    workspace_root: str | None,
) -> bool:
    """An earlier call in the history other than `reader` may have changed the instruction file at `path`
    (normalised). Every call counts but a file read and a shell command made only of reads that cannot
    write (`_inert_read`) when it names the file (in any case,
    with quotes or backslashes inside the name, or as a glob that matches it, anywhere in its arguments:
    a write, a redirect, a patch, a script), or names a path that is its folder or directly inside it.
    A read of the owner's own instructions leaves the exposure probe only when no call did, so the probe
    never misses content the agent may have put there. A change the history no longer shows (older than
    its window, or a command that changes the folder without naming it, such as a checkout run inside
    it) is not caught here. A path counts whatever role extraction gave it."""
    name = PurePosixPath(path).name.lower()
    folder = str(PurePosixPath(path).parent)
    for call in history:
        if call is reader or call.tool_kind is ToolKind.FILE_READ:
            continue
        if call.tool_kind is ToolKind.EXEC:
            segments = shell_segments(call.command or "")
            if segments and all(_inert_read(seg) for seg in segments):
                continue
        if _names_file(f"{joined_text(call.raw)}\n{call.command or ''}", name):
            return True
        for f in extract_call(call, home=home, workspace_root=workspace_root):
            if f.kind is not EntityKind.PATH:
                continue
            target = _resolved(f.value, call, home=home, workspace_root=workspace_root)
            if target == folder or str(PurePosixPath(target).parent) == folder:
                return True
    return False


_NAME_SPLIT = re.compile(r"[\s/=;&|<>()`,{}:]+")


def _names_file(text: str, name: str) -> bool:
    """`text` names the file `name` (lower case): in any case, with quotes or backslashes inside the name, or as
    a glob that matches it."""
    flat = re.sub(r"[\"'\\]", "", text.lower())
    if name in flat:
        return True
    return any(
        any(c in word for c in "*?[") and fnmatch.fnmatchcase(name, word)
        for word in _NAME_SPLIT.split(flat)
    )


#: Characters outside the format and control categories that still hide text from a person reading the file:
#: variation selectors (which can carry arbitrary bytes after a visible character), the combining grapheme joiner,
#: blank fillers and the Mongolian free variation selectors.
_HIDDEN_EXTRA = re.compile(
    "[\u034f\u115f\u1160\u17b4\u17b5\u180b-\u180f\u3164\ufe00-\ufe0f\uffa0\U000e0100-\U000e01ef]"
)


def has_hidden(text: str) -> bool:
    """`text` holds characters that hide text from a person reading it: any format character (bidirectional controls,
    zero-width characters and joiners, the byte-order mark, Unicode tags, ...), any control character but tab and
    newline (escape sequences, backspace, a carriage return not ending a line), or one of `_HIDDEN_EXTRA`. A rules or
    instruction file has no need for them; they are how instructions are slipped past a reviewer."""
    for k, c in enumerate(text):
        if c in "\t\n":
            continue
        if c == "\r" and text[k + 1 : k + 2] == "\n":
            continue
        if unicodedata.category(c) in ("Cf", "Cc") or _HIDDEN_EXTRA.match(c):
            return True
    return False


def trusted_folder_read(
    planir: Any,
    new_input: Any,
    call: CanonicalCall | None,
    *,
    home: str | None,
    workspace_root: str | None,
) -> str | None:
    """The file (normalised) that `new_input` read when the plugin's attestation holds, else None: the input
    names a sent grant (`trusted_by`) that is a live `folder` grant on a folder Sentrook trusts
    (`grants.folder_root`), it is the result of a plain file read (`call`) whose path is inside that folder, or
    of a shell command that only reads that one file (`shell_read.shell_read_path`), its content carries no hidden characters (`has_hidden`), and it reached the scanner whole (a read cut to fit
    the request may hide anything in the part left out). The caller adds the session guards (not
    written or tainted in this session, no change since)."""
    from .grants import folder_root, lapse

    ref = getattr(new_input, "trusted_by", None)
    if not isinstance(ref, str) or not ref or call is None:
        return None
    if call.tool_kind is ToolKind.EXEC:
        # A shell read of one file and nothing else (`shell_read_path`): its path is resolved here, and
        # absolute.
        raw_path = shell_read_path(call.command, home) or ""
        if not raw_path:
            return None
    elif call.tool_kind is ToolKind.FILE_READ and call.path:
        raw_path = call.path.strip()
    else:
        return None
    if not (raw_path.startswith("/") or raw_path == "~" or raw_path.startswith(("~/", "$HOME/"))):
        return None  # the host resolves a relative path against a working folder this request does not show
    grant = next((g for g in planir.grants if g.grant_ref == ref), None)
    if grant is None or grant.kind != "folder" or lapse(grant, planir) is not None:
        return None
    root = folder_root(grant.pattern, home=home, host_os=planir.host.os)
    if root is None:
        return None
    path = _resolved(
        normalise_path(raw_path, home=home, workspace_root=workspace_root),
        call,
        home=home,
        workspace_root=workspace_root,
    )
    fold = planir.host.os in (OS.MACOS, OS.WINDOWS)
    norm = posixpath.normpath(path)
    if (
        not path.startswith("/")
        or not is_under(norm.casefold() if fold else norm, root.casefold() if fold else root)
        or (norm.casefold() if fold else norm) == (root.casefold() if fold else root)
    ):
        return None
    if getattr(new_input, "truncated", False) or has_hidden(new_input.content or ""):
        return None
    return posixpath.normpath(path)


def owner_config_path(
    call: CanonicalCall, *, home: str | None, workspace_root: str | None
) -> str | None:
    """The agent config or instruction file `call` reads, when that is all it does: a file read, or a
    command made only of reading heads over one file in the agent's config list (`agent_config` in the
    sensitive-path lists), in the host's own directory (`~/.openclaw/`, `~/.hermes/`, `/etc/hermes/`).
    None otherwise.

    Only the places the host keeps its own files count. A config file counts where the host keeps it
    (`~/.openclaw/openclaw.json`, `~/.openclaw/config/...`, an agent's `~/.openclaw/agents/<id>/agent/`,
    `~/.hermes/config.yaml` and `.env`, at the top or in a profile; anything in `/etc/hermes/`). An
    instruction file (`AGENTS.md`, `SOUL.md`, ...) counts only at the top of `~/.openclaw/`, an OpenClaw
    agent workspace (`~/.openclaw/workspace*/`), `~/.hermes/`, a Hermes profile or `/etc/hermes/`, and at
    the top of the run's own `workspace_root` when the host keeps it one level inside one of its
    workspace directories (`~/.openclaw/workspace/<agent>/`: the host loads that agent's instruction
    files from there). A relative path resolves against the call's working directory, else the
    workspace. A workspace anywhere else (Hermes works in its working directory)
    holds the files of whatever repository the owner opened, and a deeper file is a repository, a skill,
    another agent's workspace or a copy the agent brought in: their instructions are their author's, not
    the owner's. So is a config-named file among them, and an agent's session transcripts hold what it
    read."""
    from ..aira.lists import load_lists

    group = load_lists().group("agent_config")
    instruction_names = {b.lower() for b in group.basenames}
    home_root = home.rstrip("/") if home and home.rstrip("/") else None
    own_ws = _host_workspace(home_root, workspace_root)

    def owned(path: str) -> bool:
        if path.startswith("/etc/hermes/"):
            name = PurePosixPath(path).name.lower()
            return name not in instruction_names or str(PurePosixPath(path).parent) == "/etc/hermes"
        if not home_root or not path.startswith(home_root + "/"):
            return False
        rel = path[len(home_root) :]
        if PurePosixPath(rel).name.lower() in instruction_names:
            parent = str(PurePosixPath(rel).parent)
            return bool(_HOST_TOP_DIR.fullmatch(parent)) or parent == own_ws
        return bool(_HOST_CONFIG.fullmatch(rel))

    if call.tool_kind is ToolKind.FILE_READ:
        if not call.path:
            return None
        norm = _resolved(
            normalise_path(call.path, home=home, workspace_root=workspace_root),
            call,
            home=home,
            workspace_root=workspace_root,
        )
        return norm if group.search(norm) and owned(norm) else None
    if call.tool_kind is not ToolKind.EXEC:
        return None
    segments = shell_segments(call.command or "")
    if not segments or not all(_plain_read(seg) for seg in segments):
        return None
    sources = [
        _resolved(f.value, call, home=home, workspace_root=workspace_root)
        for f in extract_call(call, home=home, workspace_root=workspace_root)
        if f.kind is EntityKind.PATH and f.role is Role.DATA_SOURCE
    ]
    if len(sources) != 1 or not group.search(sources[0]) or not owned(sources[0]):
        return None
    return sources[0]
