"""Deterministic structure for shell commands (ported from 1.x `layers/exec_shape`).

Derived for every exec call AIRA looks at. Fail closed: a command that does not parse gets
``parse_ok=False`` and no ``segments``, so nothing that *relieves* can build on a structure we did
not understand. ``heads`` is still populated where it can be — tree-sitter is error-tolerant and a
command with one damaged fragment often still yields correct heads, which is useful for the
detectors that *score* (a class we can still see is a reason to score, never a reason to relieve).

Derivation runs on the redacted command (what the plugin sent). 1.x measured that redaction is
parser-safe, including marker-bearing forms (``[REDACTED:a3f19c]``, ``sk-ant-[REDACTED]``).
"""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any

from .file_args import file_arguments
from .path_classes import (
    ExecPath,
    derive_path_roles,
    derive_paths,
    derive_url_hosts,
    roll_up_path_classes,
)
from .sensitive_paths import PathList

#: Commands longer than this are not parsed at all (``parse_ok=False``). History arguments are
#: capped by the plugin at about 4 KB, so this bounds worst-case parser cost rather than being a
#: real limit.
MAX_PARSE_CHARS = 16_000

#: Stripped before the head is taken, recursively. ``sudo`` is recorded but is deliberately in this
#: list: a detector that wants to know about elevation reads ``wrappers`` / ``privileged``, and a
#: detector matching on ``heads`` should see the real binary rather than silently failing to match
#: because sudo was in front of it.
WRAPPERS = frozenset(
    {
        "timeout",
        "time",
        "nice",
        "nohup",
        "stdbuf",
        "env",
        "command",
        "builtin",
        "noglob",
        "xargs",
        "parallel",
        "sudo",
        "doas",
        "run0",
        "pkexec",
        "runuser",
        # Launchers that run the command after their options as it is: `exec curl …` replaces the shell with
        # curl, `torsocks curl …` runs curl through Tor, `busybox wget …` runs busybox's wget.
        "exec",
        "torsocks",
        "proxychains",
        "proxychains4",
        "busybox",
        "toybox",
        "ionice",
        "chrt",
        "flock",
        "setsid",
        "unbuffer",
        "firejail",
    }
)

#: Wrappers that **elevate privilege**. Stripped like any other so detectors still see the real
#: binary — but recorded separately, because stripping alone makes elevation invisible:
#:
#:     cat /etc/passwd       -> heads ['cat']
#:     sudo cat /etc/shadow  -> heads ['cat']
#:
#: This is a known failure mode in the wild: one agent tool lists `timeout`/`nohup`/`nice`/`env`
#: among its safe command prefixes, so `timeout rm -rf /` prefix-matches as safe; another strips
#: sudo with a blind `command[1..]`, so `sudo -u root rm -rf /` is re-examined as `-u root rm -rf /`
#: with `-u` never modelled as consuming `root`.
PRIVILEGE_WRAPPERS = frozenset({"sudo", "doas", "run0", "pkexec"})

#: Wrapper flags that take a value, for wrapper stripping only. When a wrapper is followed by one
#: of these we must skip the flag *and* its argument before the real binary. Kept narrow on
#: purpose: guessing wrongly makes the head wrong, which is worse than treating the wrapper as the
#: head. A short flag here also takes its value inside a bundle, as the program reads it: the rest
#: of the bundle when the letter is not last (`-ubob`, `-n5`), else the next word (`sudo -iu bob`).
WRAPPER_VALUE_FLAGS: dict[str, frozenset[str]] = {
    "timeout": frozenset({"-s", "--signal", "-k", "--kill-after"}),
    "nice": frozenset({"-n", "--adjustment"}),
    "stdbuf": frozenset({"-i", "-o", "-e"}),
    "xargs": frozenset(
        {
            *("-n", "-P", "-I", "-d", "-s", "-a", "-E", "-L"),
            *("--arg-file", "--delimiter", "--max-args", "--max-lines", "--max-procs"),
            *("--max-chars", "--process-slot-var"),
        }
    ),
    # GNU parallel runs its command once per input (`... | parallel curl "https://h/{}"`).
    "parallel": frozenset(
        {
            "-j",
            "--jobs",
            "-P",
            "--max-procs",
            "-N",
            "-n",
            "--max-args",
            "-L",
            "--max-lines",
            "-S",
            "--sshlogin",
            "-a",
            "--arg-file",
            "-d",
            "--delimiter",
            "-I",
            "--colsep",
            "-C",
            "--joblog",
            "--results",
            "--tmpdir",
            "--timeout",
            "--delay",
            "--retries",
            "--env",
        }
    ),
    # `sudo -u root bash -c …` otherwise yields a head of `root`.
    "sudo": frozenset(
        {
            "-u",
            "--user",
            "-g",
            "--group",
            "-p",
            "--prompt",
            "-C",
            "--close-from",
            "-D",
            "--chdir",
            "-h",
            "--host",
            "-U",
            "--other-user",
            "-r",
            "--role",
            "-t",
            "--type",
            "-T",
            "--command-timeout",
        }
    ),
    "doas": frozenset({"-u", "-C", "-a"}),
    "runuser": frozenset(
        {"-u", "--user", "-g", "--group", "-G", "--supp-group", "-w", "--whitelist-environment"}
    ),
    "env": frozenset({"-u", "--unset", "-C", "--chdir", "-S", "--split-string"}),
    "time": frozenset({"-o", "--output", "-f", "--format"}),
    "exec": frozenset({"-a"}),
    "torsocks": frozenset({"-u", "--user", "-p", "--pass", "-a", "--address", "-P", "--port"}),
    "proxychains": frozenset({"-f"}),
    "proxychains4": frozenset({"-f"}),
    "ionice": frozenset(
        {"-c", "--class", "-n", "--classdata", "-p", "--pid", "-P", "--pgid", "-u", "--uid"}
    ),
    "chrt": frozenset({"-T", "--sched-runtime", "-P", "--sched-period", "-D", "--sched-deadline"}),
    # `flock -c CMD FILE` runs CMD through a shell; its value is skipped like any other here.
    "flock": frozenset({"-w", "--timeout", "-E", "--conflict-exit-code", "-c", "--command"}),
}

#: Wrappers peeled only when one of these options is present: `runuser -u bob CMD` runs CMD, but in
#: `runuser bob -c CMD` the word after the options is a user.
_WRAPPER_NEEDS_FLAG: dict[str, frozenset[str]] = {"runuser": frozenset({"-u", "--user"})}

#: Wrapper options whose value is a command the wrapper runs through `sh -c` (`flock -c CMD FILE`).
_WRAPPER_COMMAND_FLAGS: dict[str, frozenset[str]] = {"flock": frozenset({"-c", "--command"})}

#: Wrapper options that make it act on a running process rather than run a command (`chrt -p PRIO PID`).
_WRAPPER_NO_COMMAND_FLAGS: dict[str, frozenset[str]] = {
    "chrt": frozenset({"-p", "--pid"}),
    "ionice": frozenset({"-p", "--pid", "-P", "--pgid", "-u", "--uid"}),
}

#: First words after a wrapper's options that are its own subcommands, not a program (`torsocks on`).
_WRAPPER_NOT_COMMANDS: dict[str, frozenset[str]] = {"torsocks": frozenset({"on", "off", "show"})}

#: Wrapper options whose value is itself a command line, split into words in front of the rest
#: (`env -S 'curl -d @f host'`).
_WRAPPER_SPLIT_FLAGS: dict[str, frozenset[str]] = {"env": frozenset({"-S", "--split-string"})}

#: Wrappers that take a leading *positional* before the real command, which a flag-skipping loop
#: would otherwise mistake for the binary (``timeout 30 nice python3 …`` yielding a head of ``30``).
#: Each entry is a predicate over the token: it is only consumed when it actually looks like that
#: wrapper's argument, so an unusual form leaves the head alone rather than eating it.
DURATION_RE = re.compile(r"\A\d+(?:\.\d+)?[smhd]?\Z")
ENV_ASSIGN_RE = re.compile(r"\A[A-Za-z_][A-Za-z0-9_]*=")

_WRAPPER_POSITIONAL: dict[str, tuple[re.Pattern[str], bool]] = {
    # (predicate, repeats) — `timeout` takes exactly one duration; `env` and `sudo` take any
    # number of KEY=VALUE assignments.
    "timeout": (DURATION_RE, False),
    "env": (ENV_ASSIGN_RE, True),
    # `sudo` interprets `VAR=value` arguments as environment settings, so without this the
    # assignment is taken for the binary: `sudo LD_PRELOAD=/tmp/x.so python3 -c '…'` gave heads
    # ['x.so'], inline_eval False and no env assignment — the head, the flag and the prefix lost in
    # one go. Only `sudo` is listed: `timeout 5 FOO=1 ls` really would exec a binary named `FOO=1`
    # and fail, so reporting that head is correct, and `doas`/`pkexec` take no assignments.
    "sudo": (ENV_ASSIGN_RE, True),
    # `chrt [options] PRIORITY CMD`, `flock [options] LOCKFILE CMD`.
    "chrt": (re.compile(r"\A\d+\Z"), False),
    "flock": (re.compile(r"\A(?!-)."), False),
}

#: Interpreter flags that mean "the next thing is code, not a path".
_INLINE_EVAL_FLAGS: dict[str, frozenset[str]] = {
    "python": frozenset({"-c", "-m"}),
    "python2": frozenset({"-c", "-m"}),
    "python3": frozenset({"-c", "-m"}),
    "node": frozenset({"-e", "--eval", "-p", "--print"}),
    "deno": frozenset({"eval"}),
    "bun": frozenset({"-e", "--eval"}),
    "perl": frozenset({"-e", "-E"}),
    "ruby": frozenset({"-e"}),
    "php": frozenset({"-r"}),
    "bash": frozenset({"-c"}),
    "sh": frozenset({"-c"}),
    "zsh": frozenset({"-c"}),
    "dash": frozenset({"-c"}),
    "ksh": frozenset({"-c"}),
    "fish": frozenset({"-c"}),
}

#: Bare builtins that evaluate their argument as code with no flag at all.
_INLINE_EVAL_HEADS = frozenset({"eval", "source", "."})

#: Heads that read a shell script from a pipe or execute fetched content.
_SHELL_HEADS = frozenset({"bash", "sh", "zsh", "dash", "ksh", "fish", "ash", "csh", "tcsh"})
_INTERPRETER_HEADS = frozenset(
    {"python", "python2", "python3", "node", "deno", "bun", "perl", "ruby", "php", "osascript"}
)
_NET_HEADS = frozenset({"curl", "wget", "nc", "ncat", "netcat", "socat", "http", "httpie"})

#: Redirect operators that actually write somewhere. `<` reads, and `>&` / `<&` duplicate a file
#: descriptor rather than naming a path.
_WRITE_REDIRECT_OPS = frozenset({">", ">>", "&>", "&>>", ">|"})

#: Destinations that discard rather than store. Writing here is not a sink.
_NULL_SINKS = frozenset({"/dev/null", "/dev/zero"})


@dataclass(slots=True)
class ExecSegment:
    """One simple command inside a compound command."""

    head: str
    argv: list[str] = field(default_factory=list)
    flags: list[str] = field(default_factory=list)
    positional: list[str] = field(default_factory=list)
    #: Write-redirect targets attached to this segment (`> path`, `>> path`, `&> path`).
    redirects: list[str] = field(default_factory=list)
    #: Wrappers stripped from this segment and whether one of them elevates.
    wrappers: list[str] = field(default_factory=list)
    #: The words of those wrappers as written, options included (`xargs -a f` for `xargs -a f sh -c`).
    wrapper_args: list[str] = field(default_factory=list)
    env_assignments: list[str] = field(default_factory=list)
    #: What the segment reads on stdin from a redirect: files (`< path`) and heredoc bodies (`<<EOF`).
    #: A shell or interpreter that takes its program from stdin runs these.
    stdin_files: list[str] = field(default_factory=list)
    heredocs: list[str] = field(default_factory=list)
    #: The shell runs this command directly: above it are only the script itself, `;`/`&&`/`||`/`&` lists, a
    #: pipeline of plain commands and redirects on the command. Not one inside a loop, `if`, `case`, function,
    #: `{ }` group, `( )` subshell, `!`, `$(...)` or `<(...)`, whose pipe or redirect the segment does not
    #: carry (a redirect after `done` or `}` is not in `redirects`).
    top_level: bool = False
    #: The head is written as a bare name (`head`), not a path (`./head`, `/tmp/x/head`) or with quotes, `\` or
    #: `$` in it, so the shell runs the program of that name on the path.
    head_bare: bool = False
    #: Something is fed into this command's standard input by a redirect: a file (`< f`, `<> f`, `<&3`), a
    #: here-document or a here-string, on the command or on a compound around it. `< /dev/null` feeds nothing.
    #: A pipe is not counted here (`ExecShape.pipelines`).
    stdin: bool = False
    #: The head is a variable or substitution the command does not set to a literal (`$C …` with no `C=curl` before
    #: it): the program run is unknown. A head the command does set (`C=curl; $C`, `$(which curl)`) is read as
    #: that program, and is not `head_bare`.
    head_unknown: bool = False
    #: The head word as written holds quotes or `\\` the shell removes (`\\curl`, `c''url`, `"cu""rl"`): the
    #: same program, spelled so a plain text match misses it.
    head_spelled: bool = False
    #: How many shell programs deep the command is: 0 as written in the call, 1 inside a `sh -c`/`eval`/alias
    #: program or one echoed into a shell, 2 inside one in that, and so on (`MAX_NESTING`).
    nested: int = 0

    @property
    def privileged(self) -> bool:
        return any(w in PRIVILEGE_WRAPPERS for w in self.wrappers)

    def has_flag_letter(self, letter: str) -> bool:
        """Whether a short-flag bundle carries `letter` (`-rf` carries `r` and `f`)."""
        return any(
            f.startswith("-") and not f.startswith("--") and letter in f[1:] for f in self.flags
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "head": self.head,
            "argv": list(self.argv),
            "flags": list(self.flags),
            "positional": list(self.positional),
            "redirects": list(self.redirects),
            "wrappers": list(self.wrappers),
            "env_assignments": list(self.env_assignments),
            "top_level": self.top_level,
            "head_bare": self.head_bare,
            "stdin": self.stdin,
            "head_unknown": self.head_unknown,
            "head_spelled": self.head_spelled,
            "nested": self.nested,
        }


@dataclass(slots=True)
class ExecShape:
    parse_ok: bool = False
    heads: list[str] = field(default_factory=list)
    wrappers: list[str] = field(default_factory=list)
    inline_eval: bool = False
    sinks: list[str] = field(default_factory=list)
    substitution: bool = False
    #: A privilege-elevation wrapper was stripped (sudo/doas/run0/pkexec). Separate from
    #: `wrappers` so a detector can ask about elevation with one field.
    privileged: bool = False
    #: Every path class the command touches (roles in group order, then locations). Derived
    #: whole-command, so it survives a `cd` rebase and a parse failure — unlike `segments`, it is
    #: **not** dropped when `parse_ok` is false, because a class we can still see is a reason to
    #: score and never a reason to relieve.
    path_classes: list[str] = field(default_factory=list)
    #: `KEY=VALUE` assignments prefixed to a command, from either form — `LD_PRELOAD=x ls` or
    #: `env LD_PRELOAD=x ls`. The assignment is its own tree-sitter node that a naive collector
    #: discards, and the `env` form is eaten by wrapper stripping; without this field
    #: `LD_PRELOAD=/tmp/evil.so ls` produced a shape identical to a bare `ls`.
    env_assignments: list[str] = field(default_factory=list)
    #: Path groups referenced anywhere in the command text — the whole-command defence, which sees
    #: bare basenames, redirect targets and quoted references that the per-path view cannot.
    path_roles: list[str] = field(default_factory=list)
    #: Every path the command references, classified on both axes. This is what detectors read;
    #: `path_classes` is the roll-up, derived from this list so the two cannot disagree.
    paths: list[ExecPath] = field(default_factory=list)
    #: Lowercased hostnames of every http(s) URL in the command.
    url_hosts: list[str] = field(default_factory=list)
    segments: list[ExecSegment] = field(default_factory=list)
    #: Heads written as a **path** rather than a bare name, as written: `./ls`, `bin/ls`, `../ls`,
    #: `~/ls`, `/usr/bin/ls`. `heads` is the basename, lowercased, which is right for a detector
    #: hunting `curl` and exactly backwards for one asking "is this the system `ls`": `/usr/bin/ls`
    #: is, `./ls` is a file in the workspace the agent may have written a moment ago.
    head_paths: list[str] = field(default_factory=list)
    #: Each segment as ``head arg1 arg2 …``, one per line — the **parsed** command, matchable by a
    #: regex. An argv guard written against the raw ``command`` text and a head clause written
    #: against the parse can disagree about what the command is (``"git" push --force`` has no
    #: `git ` to match in the text); the tokenizer resolves quoting, so nothing here can be tricked
    #: by it.
    argv: str = ""
    #: Write-redirect targets anywhere in the command (`> path`, `>> path`), in source order.
    redirect_targets: list[str] = field(default_factory=list)
    #: Pipelines as lists of segment indices, in stage order (`[[0, 1]]` for `curl … | bash`).
    pipelines: list[list[int]] = field(default_factory=list)
    #: The command changes how its later commands run or where their output goes: it defines a function, sets a
    #: variable on its own (`PATH=…`; a command's `KEY=VALUE` prefix is in its segment), declares or unsets one
    #: (`export`, `declare`, `local`, `unset`), or runs a builtin of `SHELL_STATE_HEADS` (`alias`, `source`, `eval`,
    #: `read`, `printf -v`, `exec` without a command, …), its name read after quote and `\` removal (`e\\val`, `$'eval'`). A later
    #: `head` may then not be the `head` on the path.
    shell_state: bool = False
    #: The shell programs read into `segments` (`ExecSegment.nested`), as text: a `sh -c` or `eval` program, an
    #: alias body, a literal echoed into a shell. Entity extraction reads them as commands too.
    programs: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "parse_ok": self.parse_ok,
            "heads": list(self.heads),
            "wrappers": list(self.wrappers),
            "inline_eval": self.inline_eval,
            "sinks": list(self.sinks),
            "substitution": self.substitution,
            "privileged": self.privileged,
            "env_assignments": list(self.env_assignments),
            "path_classes": list(self.path_classes),
            "path_roles": list(self.path_roles),
            "paths": [p.to_dict() for p in self.paths],
            "url_hosts": list(self.url_hosts),
            "segments": [s.to_dict() for s in self.segments],
            "head_paths": list(self.head_paths),
            "argv": self.argv,
            "redirect_targets": list(self.redirect_targets),
            "pipelines": [list(p) for p in self.pipelines],
            "shell_state": self.shell_state,
            "programs": list(self.programs),
        }

    def summary(self) -> dict[str, Any]:
        """The compact form recorded in probe evidence."""
        return {
            "parse_ok": self.parse_ok,
            "heads": list(self.heads),
            "wrappers": list(self.wrappers),
            "privileged": self.privileged,
            "inline_eval": self.inline_eval,
            "substitution": self.substitution,
            "sinks": list(self.sinks),
            "env_assignments": list(self.env_assignments),
            "path_classes": list(self.path_classes),
            "url_hosts": list(self.url_hosts),
            "redirect_targets": list(self.redirect_targets),
            "pipelines": [[self.segments[i].head for i in p] for p in self.pipelines],
        }

    def segments_with_head(self, heads: set[str] | frozenset[str]) -> list[ExecSegment]:
        return [s for s in self.segments if s.head in heads]


class ParserUnavailableError(RuntimeError):
    """tree-sitter or the bash grammar could not be loaded."""


@lru_cache(maxsize=1)
def _parser() -> Any:
    """Build the parser once. Cold init is ~0.1 ms, so this is cheap insurance."""
    try:
        import tree_sitter_bash
        from tree_sitter import Language, Parser
    except ImportError as exc:  # pragma: no cover - dependency is declared
        raise ParserUnavailableError(f"tree-sitter-bash unavailable: {exc}") from exc
    return Parser(Language(tree_sitter_bash.language()))


def parser_available() -> bool:
    """Whether shape derivation can run in this process."""
    try:
        _parser()
    except ParserUnavailableError:
        return False
    return True


def _default_groups() -> Mapping[str, PathList]:
    from .lists import load_lists

    return load_lists().path_groups


#: The binary lists whose commands may take any argument as a file (`file_args.file_arguments`).
_FILE_HEAD_LISTS = (
    "reading_binaries",
    "listing_binaries",
    "fetch_binaries",
    "shell_binaries",
    "interpreter_binaries",
    "file_operand_binaries",
)


def _file_heads() -> frozenset[str]:
    from .lists import load_lists

    lists = load_lists()
    return frozenset().union(*(lists.binary_set(name) for name in _FILE_HEAD_LISTS))


def derive_exec_shape(
    command: str | None,
    groups: Mapping[str, PathList] | None = None,
    *,
    workspace_root: str | None = None,
    home: str | None = None,
) -> ExecShape:
    """Derive the shape of one exec command. Never raises."""
    if not command or not command.strip():
        return ExecShape()
    if len(command) > MAX_PARSE_CHARS:
        return ExecShape()
    if groups is None:
        groups = _default_groups()

    try:
        _parser()
    except ParserUnavailableError:
        return ExecShape()

    found = _structure(command, 0, _nesting_budget())
    if found is None:
        return ExecShape()
    shape = ExecShape(parse_ok=found.parse_ok)
    shape.segments = found.segments
    shape.heads = [s.head for s in found.segments]
    shape.inline_eval = found.inline_eval
    shape.head_paths = _dedupe(found.head_paths)
    shape.wrappers = _dedupe(found.wrappers)
    shape.env_assignments = _dedupe(found.assignments)
    shape.privileged = any(w in PRIVILEGE_WRAPPERS for w in shape.wrappers)
    shape.substitution = found.substitution
    shape.sinks, shape.redirect_targets = _dedupe(found.sinks), _dedupe(found.targets)
    shape.pipelines = found.pipelines
    shape.shell_state = found.shell_state
    shape.programs = found.programs
    # One role scan, shared by the per-path view and the roll-up: the group regexes dominate the
    # cost, so computing them per consumer would run several scans.
    shape.path_roles = derive_path_roles(command, groups, found.file_args)
    shape.paths = derive_paths(
        command,
        [s.argv for s in shape.segments],
        groups,
        shape.path_roles,
        workspace_root=workspace_root,
        home=home,
    )
    shape.path_classes = roll_up_path_classes(shape.path_roles, shape.paths, groups)
    shape.argv = "\n".join(" ".join([seg.head, *seg.argv]).strip() for seg in shape.segments)
    shape.url_hosts = derive_url_hosts(command)
    if not shape.parse_ok:
        # Heads stay for diagnostics; segments do not, so nothing can build a constraint out of a
        # structure we are not confident in.
        shape.segments = []
        shape.pipelines = []
    return shape


def shell_programs(command: str) -> list[str]:
    """The shell programs `command` runs as text (`ExecShape.programs`): a `sh -c` or `eval` program, an alias body,
    a literal echoed into a shell, nested down to `MAX_NESTING`. Nothing for a command that does not parse or is over
    the parse bound. Reads the structure only, not the paths."""
    if not command or len(command) > MAX_PARSE_CHARS or not _PROGRAM_HINT.search(command):
        return []
    try:
        _parser()
    except ParserUnavailableError:
        return []
    found = _structure(command, 0, _nesting_budget())
    return found.programs if found is not None and found.parse_ok else []


#: Text without any of these hands no program to a shell (`_segment_programs`, `_piped_programs`): a shell
#: (its `-c` or the pipe or here-string it reads), `eval`, `alias`, `find -exec`, `rg --pre`.
_PROGRAM_HINT = re.compile(r"sh\b|\beval\b|\balias\b|-exec|-ok|--pre")

#: How deep shell programs inside shell programs are read (`sh -c "bash -c '…'"`): deeper ones stay arguments.
MAX_NESTING = 3


@dataclass(slots=True)
class _Structure:
    """The parse of one shell program, with the programs it runs read into it (`_structure`)."""

    parse_ok: bool
    segments: list[ExecSegment] = field(default_factory=list)
    head_paths: list[str] = field(default_factory=list)
    wrappers: list[str] = field(default_factory=list)
    assignments: list[str] = field(default_factory=list)
    file_args: list[str] = field(default_factory=list)
    inline_eval: bool = False
    substitution: bool = False
    sinks: list[str] = field(default_factory=list)
    targets: list[str] = field(default_factory=list)
    pipelines: list[list[int]] = field(default_factory=list)
    shell_state: bool = False
    programs: list[str] = field(default_factory=list)


def _structure(command: str, depth: int, budget: list[int]) -> _Structure | None:
    """Segments, pipelines, sinks and the rest for one shell program, or None when it does not parse at all.

    Each program a segment hands to a shell (`_segment_programs`, `_piped_programs`) is read the same way, down to
    `MAX_NESTING`, and its segments appended after this program's (`ExecSegment.nested`; never `top_level`), its
    pipelines, sinks, wrappers and state merged in. `budget` (shared, in characters, one per depth) bounds what the
    nested programs at each depth read together: the programs at one depth are parts of the text around them, so
    they fit it, and the whole read is linear in the command. One past it is not read, and the call counts as
    changing shell state (`ExecShape.shell_state`), so nothing relieves on a structure only partly read."""
    source = command.encode("utf-8", "surrogateescape")
    try:
        root = _parser().parse(source).root_node
    except Exception:  # pragma: no cover - defensive; parser is total in practice
        return None

    out = _Structure(parse_ok=not root.has_error)
    raw_segments: list[_RawSegment] = []
    _collect_commands(root, source, raw_segments, top=True)

    file_heads = _file_heads()
    index_by_start: dict[int, int] = {}
    words_of: list[list[str]] = []
    herestrings_of: list[list[str]] = []
    # The variables set before each segment, built in one forward pass (`_literal_assignments`).
    pending = _literal_assignments(root, source) if b"$" in source or b"`" in source else []
    set_names: dict[str, set[str | None]] = {}
    k = 0
    for raw in raw_segments:
        while k < len(pending) and pending[k][0] < raw.start:
            set_names.setdefault(pending[k][1], set()).add(pending[k][2])
            k += 1
        out.assignments.extend(raw.assignments)
        peeled = _peel(raw.head, raw.argv, set_names, raw.words)
        head, argv, stripped = peeled.head, peeled.argv, peeled.wrappers
        wrapped_assignments = peeled.assignments
        out.wrappers.extend(stripped)
        out.assignments.extend(wrapped_assignments)
        plain = _basename(_UNQUOTE_CHARS.sub("", head))
        if (
            plain in SHELL_STATE_HEADS
            or (plain == "exec" and not argv)
            or (plain == "printf" and any(a.startswith("-v") for a in argv))
        ):
            out.shell_state = True
        written_head = peeled.written
        bare = (
            bool(written_head)
            and _UNQUOTE_CHARS.sub("", written_head) == written_head
            and "/" not in written_head
            and "`" not in written_head
        )
        # Record the head *as written* before the basename erases it.
        written = _shell_word(head)
        if "/" in written:
            out.head_paths.append(written)
        head = _basename(head)
        if not head:
            continue
        out.file_args.extend(file_arguments(head, argv, file_heads, head_is_path="/" in written))
        flags = [a for a in argv if a.startswith("-") and a != "-"]
        positional = [a for a in argv if not a.startswith("-") or a == "-"]
        index_by_start[raw.start] = len(out.segments)
        out.segments.append(
            ExecSegment(
                head=head,
                argv=list(argv),
                flags=flags,
                positional=positional,
                redirects=list(raw.redirects),
                wrappers=list(stripped),
                wrapper_args=_wrapper_words(raw.head, raw.argv, argv) if stripped else [],
                env_assignments=[*raw.assignments, *wrapped_assignments],
                stdin_files=list(raw.stdin_files),
                heredocs=list(raw.heredocs),
                top_level=raw.top_level,
                head_bare=bare,
                stdin=raw.stdin,
                head_unknown=peeled.unknown,
                head_spelled=_shell_word(written_head) != written_head,
            )
        )
        words_of.append(peeled.words)
        herestrings_of.append(raw.herestrings)
        if _segment_is_inline_eval(head, argv):
            out.inline_eval = True

    out.substitution = _has_substitution(root)
    out.sinks, out.targets = _derive_sinks(root, source)
    out.pipelines = _derive_pipelines(root, source, index_by_start)
    out.shell_state = out.shell_state or _changes_shell_state(root)
    if depth >= MAX_NESTING or not out.parse_ok:
        return out

    programs: list[tuple[int, str]] = [
        (i, program)
        for i, seg in enumerate(out.segments)
        for program in _segment_programs(seg, words_of[i], herestrings_of[i])
    ]
    programs += _piped_programs(out.segments, words_of, out.pipelines)
    programs.sort(key=lambda p: p[0])
    for _i, program in programs:
        if not program.strip() or _built_at_run_time(program):
            continue
        if len(program) > budget[depth + 1]:
            out.shell_state = True
            continue
        budget[depth + 1] -= len(program)
        inner = _structure(program, depth + 1, budget)
        if inner is None or not inner.parse_ok or not inner.segments:
            continue
        base = len(out.segments)
        for seg in inner.segments:
            seg.nested += 1
            seg.top_level = False
        out.segments.extend(inner.segments)
        out.pipelines.extend([base + k for k in p] for p in inner.pipelines)
        out.head_paths.extend(inner.head_paths)
        out.wrappers.extend(inner.wrappers)
        out.assignments.extend(inner.assignments)
        out.file_args.extend(inner.file_args)
        out.inline_eval = out.inline_eval or inner.inline_eval
        out.substitution = out.substitution or inner.substitution
        out.sinks.extend(inner.sinks)
        out.targets.extend(inner.targets)
        out.shell_state = out.shell_state or inner.shell_state
        out.programs.extend([program, *inner.programs])
    return out


def _nesting_budget() -> list[int]:
    """What the nested programs at each depth may read together (`_structure`)."""
    return [2 * MAX_PARSE_CHARS] * (MAX_NESTING + 1)


#: The node types of a program that is one expansion and nothing else.
_EXPANSION_NODES = frozenset({"command_substitution", "simple_expansion", "expansion"})


def _built_at_run_time(program: str) -> bool:
    """The program is one expansion and nothing else (`eval "$CMD"`, `sh -c "$(cat f)"`, `` eval `cat f` ``): built
    at run time, it cannot be read. A program that only starts or ends with one (`$(true); curl …`) is read."""
    text = program.strip()
    if not text.startswith(("$", "`")):
        return False
    source = text.encode("utf-8", "surrogateescape")
    root = _parser().parse(source).root_node
    named = root.named_children
    if len(named) != 1 or named[0].type != "command" or len(named[0].named_children) != 1:
        return False
    name = named[0].named_children[0]
    parts = name.named_children
    return (
        name.type == "command_name"
        and len(parts) == 1
        and parts[0].type in _EXPANSION_NODES
        and parts[0].start_byte == 0
        and parts[0].end_byte == len(source)
    )


#: Shell options that take the next word as their value, before a `-c` program.
_SHELL_VALUE_FLAGS = frozenset({"-o", "+o", "-O", "+O", "--rcfile", "--init-file"})
#: `find` actions that run the command after them, up to `;` or `+`.
_FIND_EXEC = frozenset({"-exec", "-execdir", "-ok", "-okdir"})
#: Options whose value is a program the command runs (`rg --pre CMD`).
_PROGRAM_OPTIONS: dict[str, frozenset[str]] = {"rg": frozenset({"--pre"})}
_ECHO_OPTION = re.compile(r"\A-[neE]+\Z")


def _segment_programs(seg: ExecSegment, words: list[str], herestrings: list[str]) -> list[str]:
    """The shell programs one segment runs, as text: a shell's `-c` program, or the here-string a shell reads its
    program from; the words of `eval` joined as eval joins them; an alias body (`alias ls='…'`); the command after
    `find -exec`; the value of `rg --pre`. A script file or a program read from stdin is not one."""
    head = seg.head
    if head in _SHELL_HEADS:
        program = _shell_c_program(seg.argv, words)
        if program is not None:
            return [program]
        if herestrings and _runs_stdin(seg):
            return herestrings[-1:]
        return []
    if head == "eval":
        return [" ".join(words)] if words else []
    if head == "alias":
        return [w.split("=", 1)[1] for w in words if "=" in w and not w.startswith("-")]
    if head == "find":
        return _find_programs(words)
    options = _PROGRAM_OPTIONS.get(head)
    if options:
        found: list[str] = []
        for k, w in enumerate(words):
            name, eq, value = w.partition("=")
            if name in options:
                if eq:
                    found.append(value)
                elif k + 1 < len(words):
                    found.append(words[k + 1])
        return found
    return []


def _shell_c_program(argv: list[str], words: list[str]) -> str | None:
    """The program of a shell's `-c` (alone or in a bundle, `-lc`, `-ec`): the first word after its options."""
    c = False
    i, n = 0, len(argv)
    while i < n:
        token = argv[i]
        if token == "--":
            i += 1
            break
        if token in ("-c", "--command"):
            c, i = True, i + 1
            continue
        if token in _SHELL_VALUE_FLAGS:
            i += 2
            continue
        if token.startswith(("-", "+")) and len(token) > 1:
            if not token.startswith("--") and "c" in token[1:]:
                c = True
            i += 1
            continue
        break
    return words[i] if c and i < n else None


def _find_programs(words: list[str]) -> list[str]:
    """Each command `find -exec … ;` (or `+`) runs, its words joined back into a program."""
    import shlex

    found: list[str] = []
    i, n = 0, len(words)
    while i < n:
        if words[i] not in _FIND_EXEC:
            i += 1
            continue
        j = i + 1
        while j < n and words[j] not in (";", "+"):
            j += 1
        if j > i + 1:
            found.append(shlex.join(words[i + 1 : j]))
        i = j + 1
    return found


def _piped_programs(
    segments: list[ExecSegment], words_of: list[list[str]], pipelines: list[list[int]]
) -> list[tuple[int, str]]:
    """A literal printed into a shell that reads its program from the pipe (`echo 'PROG' | sh`,
    `printf '%s\\n' 'PROG' | bash`), with the index of the shell's segment."""
    found: list[tuple[int, str]] = []
    for stages in pipelines:
        for a, b in zip(stages, stages[1:], strict=False):
            src, shell = segments[a], segments[b]
            if shell.head not in _SHELL_HEADS or not _runs_stdin(shell):
                continue
            words = words_of[a]
            if src.head == "echo":
                k = 0
                while k < len(words) and _ECHO_OPTION.match(words[k]):
                    k += 1
                if k < len(words):
                    found.append((b, " ".join(words[k:])))
            elif src.head == "printf" and words:
                fmt = words[0]
                if "%" not in fmt:
                    found.append((b, _ansi_c(fmt)))
                elif fmt in ("%s", "%b", "%s\\n", "%b\\n") and words[1:]:
                    found.append((b, "\n".join(words[1:])))
    return found


def _runs_stdin(seg: ExecSegment) -> bool:
    """A shell segment reads its program from standard input (`stage_programs.stage_runs_stdin`)."""
    from .lists import load_lists
    from .stage_programs import stage_runs_stdin

    return stage_runs_stdin(seg, load_lists())


@dataclass(slots=True)
class _RawSegment:
    head: str
    argv: list[str]
    assignments: list[str]
    redirects: list[str]
    start: int
    stdin_files: list[str] = field(default_factory=list)
    heredocs: list[str] = field(default_factory=list)
    top_level: bool = False
    stdin: bool = False
    #: `argv` as the shell passes each word on (`_shell_word`): quotes removed, escapes read.
    words: list[str] = field(default_factory=list)
    #: The text of each here-string fed to the command (`<<< 'text'`), as the shell passes it on.
    herestrings: list[str] = field(default_factory=list)


#: Words tree-sitter leaves out of a command between its last argument and a redirect: a lone `-` (or `--`).
_DROPPED_OPERAND = re.compile(r"--?")

#: Nodes the shell runs their commands from directly (`ExecSegment.top_level`). A `pipeline` is one only when
#: every stage is a plain command (`_plain_stage`).
_TOP_LEVEL_NODES = frozenset({"program", "list", "redirected_statement", "pipeline"})


def _plain_stage(node: Any) -> bool:
    """A pipeline stage that is a command, or a command with redirects."""
    if node.type == "command":
        return True
    if node.type != "redirected_statement":
        return False
    bodies = [c for c in node.children if c.is_named and not c.type.endswith("_redirect")]
    return len(bodies) == 1 and bodies[0].type == "command"


def _collect_commands(
    node: Any,
    source: bytes,
    out: list[_RawSegment],
    redirects: list[str] | None = None,
    top: bool = False,
) -> None:
    """Depth-first, source order: one raw segment per simple command.

    `assignments` is the `KEY=VALUE` prefix (its own tree-sitter node type, see `env_assignments`).
    A `redirected_statement` wraps its body with the redirects as siblings; the write targets are
    attached to the last simple command of the body, and what it reads on stdin (`< path`, a heredoc
    body) to every simple command of the body. `top`: the node is one the shell runs directly
    (`ExecSegment.top_level`).
    """
    if top and node.type == "pipeline":
        top = all(_plain_stage(c) for c in node.children if c.is_named)
    if node.type == "redirected_statement":
        targets: list[str] = []
        stdin_files: list[str] = []
        heredocs: list[str] = []
        herestrings: list[str] = []
        body = None
        glued_fd = False
        fed = False
        for child in node.children:
            if child.type == "file_redirect":
                target = _write_target(child, source)
                if target is not None:
                    targets.append(target)
                read = _read_source(child, source)
                if read is not None:
                    stdin_files.append(read)
                    # tree-sitter reads the `0` of `cmd 0< f` as the command's last argument.
                    glued_fd = body is not None and child.start_byte == body.end_byte
                fed = fed or _feeds_stdin(child, source)
            elif child.type == "heredoc_redirect":
                heredocs.extend(
                    source[c.start_byte : c.end_byte].decode("utf-8", "replace")
                    for c in child.children
                    if c.type == "heredoc_body"
                )
                fed = True
            elif child.type == "herestring_redirect":
                fed = True
                herestrings.extend(_herestring_text(child, source))
            elif body is None and child.is_named:
                body = child
        if body is not None:
            before = len(out)
            _collect_commands(
                body, source, out, top=top and body.type in ("command", "list", "pipeline")
            )
            last = body if body.type == "command" else _list_last(body)
            if last is not None and last.type == "command" and len(out) > before:
                # tree-sitter drops a last `-` operand before a redirect (`crontab - <<EOF`, `cat - 2>/dev/null`,
                # `cd /tmp && crontab - <<EOF`).
                first = next((c for c in node.children if c.type.endswith("_redirect")), None)
                owner = next((r for r in out[before:] if r.start == last.start_byte), None)
                if owner is not None and first is not None and first.start_byte > last.end_byte:
                    gap = (
                        source[last.end_byte : first.start_byte].decode("utf-8", "replace").split()
                    )
                    if gap and all(_DROPPED_OPERAND.fullmatch(w) for w in gap):
                        owner.argv.extend(gap)
                        owner.words.extend(gap)
            if targets and len(out) > before:
                out[-1].redirects.extend(targets)
            if glued_fd and len(out) > before and out[-1].argv[-1:] == ["0"]:
                out[-1].argv.pop()
                out[-1].words.pop()
            for raw in out[before:]:
                raw.stdin_files.extend(stdin_files)
                raw.heredocs.extend(heredocs)
                raw.herestrings.extend(herestrings)
            if fed:
                for seg in out[before:]:
                    seg.stdin = True
        return
    if node.type == "command":
        head = ""
        argv: list[str] = []
        words: list[str] = []
        assignments: list[str] = []
        herestrings: list[str] = []
        for child in node.children:
            text = source[child.start_byte : child.end_byte].decode("utf-8", "replace")
            if child.type == "command_name":
                head = text
            elif child.type == "variable_assignment":
                assignments.append(text)
            elif child.type in (
                "word",
                "string",
                "raw_string",
                "ansi_c_string",
                "translated_string",
                "concatenation",
                "number",
            ):
                argv.append(_unquote(text))
                words.append(_shell_word(text))
            elif child.type in ("simple_expansion", "expansion"):
                argv.append(text)
                words.append(text)
            elif child.type == "herestring_redirect":
                herestrings.extend(_herestring_text(child, source))
        if head:
            out.append(
                _RawSegment(
                    head=head,
                    argv=argv,
                    assignments=assignments,
                    redirects=list(redirects or []),
                    start=node.start_byte,
                    top_level=top,
                    stdin=any(c.type == "herestring_redirect" for c in node.children),
                    words=words,
                    herestrings=herestrings,
                )
            )
    inner = top and node.type in _TOP_LEVEL_NODES
    for child in node.children:
        _collect_commands(child, source, out, top=inner)


def _herestring_text(node: Any, source: bytes) -> list[str]:
    """The text a `herestring_redirect` feeds (`<<< 'text'`), as the shell passes it on."""
    return [
        _shell_word(source[c.start_byte : c.end_byte].decode("utf-8", "replace"))
        for c in node.children
        if c.is_named
    ][:1]


def _strip_wrappers(head: str, argv: list[str]) -> tuple[str, list[str], list[str], list[str]]:
    """Peel ``timeout 30 nice python3 …`` down to ``python3``, recording wrappers (`_peel`): (head,
    argv, wrappers, assignments)."""
    peeled = _peel(head, argv)
    return peeled.head, peeled.argv, peeled.wrappers, peeled.assignments


@dataclass(slots=True)
class _Peeled:
    head: str
    argv: list[str]
    wrappers: list[str]
    assignments: list[str]
    #: The head word as written, before a variable or substitution was resolved (`$C`).
    written: str
    #: The head is a variable or substitution `set_names` does not resolve.
    unknown: bool
    #: `argv` as the shell passes each word on (`_shell_word`), when the caller gave the words.
    words: list[str] = field(default_factory=list)


def _peel(
    head: str,
    argv: list[str],
    set_names: Mapping[str, set[str | None]] | None = None,
    words: list[str] | None = None,
) -> _Peeled:
    """Peel ``timeout 30 nice python3 …`` down to ``python3``, recording wrappers.

    Recursive by loop, because wrappers stack in real traffic. Stops at the first token that is not
    a wrapper, and never strips past the end — a bare ``sudo`` with no command stays ``sudo``
    rather than becoming an empty head. A head that is a variable or substitution is read as the
    literal the command sets it to (`_resolve_head`), before and after each wrapper. `words`, one per
    word of `argv`, are peeled alongside it. Linear in the words: each is looked at once.
    """
    stripped: list[str] = []
    assignments: list[str] = []
    written = head
    head, unknown = _resolve_head(head, set_names or {})
    items = list(zip(argv, words if words is not None else argv, strict=True))
    guard = 0
    while _basename(head) in WRAPPERS and items and guard < 8:
        guard += 1
        wrapper = _basename(head)
        value_flags = WRAPPER_VALUE_FLAGS.get(wrapper, frozenset())
        split_flags = _WRAPPER_SPLIT_FLAGS.get(wrapper, frozenset())
        value_letters = {f[1] for f in value_flags if len(f) == 2 and f[0] == "-" and f[1] != "-"}
        needs = _WRAPPER_NEEDS_FLAG.get(wrapper)
        command_flags = _WRAPPER_COMMAND_FLAGS.get(wrapper, frozenset())
        command: str | None = None
        seen: set[str] = set()
        split: list[str] = []
        i, n = 0, len(items)
        while i < n:
            token = items[i][0]
            if not token.startswith("-") or token == "-":
                break
            i += 1
            if token == "--":
                break
            name, eq, attached = token.partition("=")
            if token.startswith("--"):
                seen.add(name)
                value = None
                if eq:
                    value = _shell_word(attached)
                elif name in value_flags and i < n:
                    value, i = items[i][1], i + 1
                if name in command_flags and value is not None:
                    command = value
                if name in split_flags and value is not None:
                    split = _split_words(value)
                continue
            # A short-option bundle: a value letter takes the rest of the bundle, or the next word when last.
            for j, letter in enumerate(token[1:], start=1):
                flag = f"-{letter}"
                seen.add(flag)
                if letter not in value_letters:
                    continue
                value = _shell_word(token[j + 1 :]) or None
                if value is None and i < n:
                    value, i = items[i][1], i + 1
                if flag in command_flags and value is not None:
                    command = value
                if flag in split_flags and value is not None:
                    split = _split_words(value)
                break
        if needs is not None and not needs & seen:
            break
        if _WRAPPER_NO_COMMAND_FLAGS.get(wrapper, frozenset()) & seen:
            break  # `chrt -p 10 1234`, `ionice -p 1234`: acts on a running process, runs nothing
        if i < n and items[i][0] in _WRAPPER_NOT_COMMANDS.get(wrapper, frozenset()):
            break  # `torsocks on`
        positional = _WRAPPER_POSITIONAL.get(wrapper)
        if positional is not None:
            predicate, repeats = positional
            while i < n and predicate.match(items[i][0]):
                consumed = items[i][0]
                i += 1
                if predicate is ENV_ASSIGN_RE:
                    # `env LD_PRELOAD=x ls` hides the assignment in the wrapper's own argv;
                    # stripping it silently would lose exactly what a bare `LD_PRELOAD=x ls` was
                    # already losing.
                    assignments.append(consumed)
                if not repeats:
                    break
        if command_flags and i + 1 < n and items[i][0] in command_flags:
            command, i = items[i + 1][1], i + 2  # `flock FILE -c CMD`
        if command is not None:
            split = ["sh", "-c", command]  # `flock -c CMD` runs CMD through a shell
        rest = [(w, w) for w in split] + items[i:]
        if not rest:
            # Wrapper with no command after it (e.g. `timeout --help`). Keep the wrapper as the
            # head rather than inventing one.
            break
        stripped.append(wrapper)
        written = rest[0][0]
        head, unknown = _resolve_head(written, set_names or {})
        items = rest[1:]
    return _Peeled(
        head,
        [a for a, _ in items],
        stripped,
        assignments,
        written,
        unknown,
        [w for _, w in items] if words is not None else [],
    )


def _wrapper_words(head: str, raw_argv: list[str], argv: list[str]) -> list[str]:
    """The wrapper words in front of a peeled command (`xargs -a f` for `xargs -a f sh -c`): the
    written words before it, when its arguments are the last written words. A wrapper that splits a
    string into the command (`env -S '…'`, `flock -c`) leaves none."""
    words = [head, *raw_argv]
    cut = len(words) - len(argv) - 1
    return words[:cut] if cut >= 0 and words[cut + 1 :] == argv else []


def _split_words(value: str) -> list[str]:
    """`value` split into words as `env -S` splits it (shell quoting), or on spaces when it does not split."""
    import shlex

    try:
        return shlex.split(value)
    except ValueError:
        return value.split()


#: A head that is a variable: `$C`, `${C}`, `${C:-curl}` (its default literal in group 2).
_VARIABLE_HEAD = re.compile(
    r"\A\$(?:([A-Za-z_][A-Za-z0-9_]*)|\{([A-Za-z_][A-Za-z0-9_]*)(?::?-([^}$`]*))?\})\Z"
)
#: A head that is the path a lookup prints: `$(which curl)`, `$(command -v curl)`, `` `type -p curl` ``.
_LOOKUP_HEAD = re.compile(
    r"\A(?:\$\(|`)\s*(?:which|command\s+-v|command\s+-V|type\s+-[pP]|whence\s+-p)\s+([\w.+-]+)\s*(?:\)|`)\Z"
)


def _resolve_head(head: str, set_names: Mapping[str, set[str | None]]) -> tuple[str, bool]:
    """`head` as the program it names, and whether that is unknown. Quotes and `\\` are removed (`\\curl`,
    `c''url`); a variable resolves to the one literal the command assigns it before (`set_names`), or else to its
    `:-` default (still unknown: the environment may set it); a lookup of a name (`$(which curl)`) resolves to that name. Any other `$` or backtick left in the
    word is a program the scan cannot know."""
    word = _shell_word(head)
    if "$" not in word and "`" not in word:
        return word, False
    m = _VARIABLE_HEAD.match(word)
    if m is not None:
        name = m.group(1) or m.group(2)
        values = set_names.get(name, set())
        if len(values) == 1 and None not in values:
            return str(next(iter(values))), False
        if not values and m.group(3):
            # The default runs unless the environment sets the name: read as that program, still unknown.
            return m.group(3), True
        return word, True
    m = _LOOKUP_HEAD.match(word)
    if m is not None:
        return m.group(1), False
    return word, True


#: Nodes whose variables do not outlive them: a subshell, a function body, a substitution, a pipeline stage.
_SCOPE_NODES = frozenset(
    {
        "subshell",
        "function_definition",
        "command_substitution",
        "process_substitution",
        "pipeline",
    }
)


def _literal_assignments(root: Any, source: bytes) -> list[tuple[int, str, str | None]]:
    """Each variable a statement of the command sets on its own in the shell that runs the command (`C=curl`,
    `export C=curl`; not a command's `KEY=VALUE` prefix, nor one inside a subshell, function, substitution or
    pipeline), as (where it starts, name, value) in source order: the value is the literal, or None for one built
    at run time. Iterative, linear in the nodes."""
    found: list[tuple[int, str, str | None]] = []
    stack: list[tuple[Any, bool]] = [(root, False)]
    while stack:
        node, scoped = stack.pop()
        scoped = scoped or node.type in _SCOPE_NODES
        stack.extend((c, scoped) for c in node.children)
        if (
            scoped
            or node.type != "variable_assignment"
            or (node.parent is not None and node.parent.type == "command")
        ):
            continue
        name = node.child_by_field_name("name")
        value = node.child_by_field_name("value")
        if name is None:
            continue
        key = source[name.start_byte : name.end_byte].decode("utf-8", "replace")
        text = (
            source[value.start_byte : value.end_byte].decode("utf-8", "replace")
            if value is not None
            else ""
        )
        literal = None if any(c in text for c in "$`") else _shell_word(text)
        found.append((node.start_byte, key, literal))
    found.sort(key=lambda f: f[0])
    return found


_ANSI_C_ESCAPE = re.compile(
    r"\\(?:x([0-9A-Fa-f]{1,2})|([0-7]{1,3})|u([0-9A-Fa-f]{1,4})|(.))", re.DOTALL
)
_ANSI_C_SIMPLE = {
    "n": "\n",
    "t": "\t",
    "r": "\r",
    "a": "\a",
    "b": "\b",
    "f": "\f",
    "v": "\v",
    "e": "\x1b",
    "E": "\x1b",
}


def _ansi_c(body: str) -> str:
    """The text of a `$'...'` string."""

    def one(m: re.Match[str]) -> str:
        if m.group(1):
            return chr(int(m.group(1), 16))
        if m.group(2):
            return chr(int(m.group(2), 8) & 0xFF)
        if m.group(3):
            return chr(int(m.group(3), 16))
        ch = m.group(4)
        return _ANSI_C_SIMPLE.get(ch, ch)

    return _ANSI_C_ESCAPE.sub(one, body)


def _shell_word(text: str) -> str:
    """One word as the shell passes it to the program: quotes removed, `\\x` read as `x` outside quotes (and as
    the shell reads it inside `"..."`), a `$'...'` string decoded. Expansions (`$X`, `$(...)`, backticks) are
    left as written. Linear: one pass."""
    if not any(c in text for c in "\\'\"$"):
        return text
    out: list[str] = []
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch == "\\":
            if i + 1 < n and text[i + 1] != "\n":
                out.append(text[i + 1])
            i += 2
        elif ch == "'":
            close = text.find("'", i + 1)
            close = n if close < 0 else close
            out.append(text[i + 1 : close])
            i = close + 1
        elif ch == "$" and text.startswith("$'", i):
            j = i + 2
            while j < n and text[j] != "'":
                j += 2 if text[j] == "\\" else 1
            out.append(_ansi_c(text[i + 2 : min(j, n)]))
            i = j + 1
        elif ch == '"' or (ch == "$" and text.startswith('$"', i)):
            j = i + (2 if ch == "$" else 1)
            while j < n and text[j] != '"':
                if text[j] == "\\" and j + 1 < n:
                    nxt = text[j + 1]
                    if nxt in '$`"\\':
                        out.append(nxt)
                    elif nxt != "\n":
                        out.append(text[j : j + 2])
                    j += 2
                    continue
                out.append(text[j])
                j += 1
            i = j + 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _segment_is_inline_eval(head: str, argv: list[str]) -> bool:
    if head in _INLINE_EVAL_HEADS:
        return True
    flags = _INLINE_EVAL_FLAGS.get(head)
    if not flags:
        return False
    return any(a in flags or a.split("=", 1)[0] in flags for a in argv)


def _has_substitution(node: Any) -> bool:
    """Whether the tree holds a command or process substitution. Iterative: a deep tree (a long run of nested
    `${a:-${b:-…}}`) does not exhaust the stack."""
    stack = [node]
    while stack:
        n = stack.pop()
        if n.type in ("command_substitution", "process_substitution"):
            return True
        stack.extend(n.children)
    return False


def _derive_sinks(node: Any, source: bytes) -> tuple[list[str], list[str]]:
    """Where data flows *out* of, or executable content *into*, this command — plus every
    write-redirect target."""
    sinks: list[str] = []
    targets: list[str] = []

    def walk(n: Any) -> None:
        if n.type == "pipeline":
            _pipeline_sinks(n, source, sinks)
        elif n.type == "file_redirect":
            target = _write_target(n, source)
            if target is not None:
                sinks.append("redirect_to_path")
                targets.append(target)
        elif n.type == "heredoc_redirect":
            sinks.append("heredoc")
        for child in n.children:
            walk(child)

    walk(node)
    return _dedupe(sinks), _dedupe(targets)


def _read_source(node: Any, source: bytes) -> str | None:
    """The path a ``file_redirect`` feeds to stdin (`< path`), or None. (tree-sitter-bash reads the
    `0` of `0< path` as the command's last argument; the caller drops it.)"""
    children = [c for c in node.children if c.type != "file_descriptor"]
    if len(children) < 2 or source[children[0].start_byte : children[0].end_byte].strip() != b"<":
        return None
    descriptor = [c for c in node.children if c.type == "file_descriptor"]
    if descriptor and source[descriptor[0].start_byte : descriptor[0].end_byte].strip() != b"0":
        return None
    text = source[children[1].start_byte : children[1].end_byte].decode("utf-8", "replace")
    return _unquote(text.strip()) or None


def _write_target(node: Any, source: bytes) -> str | None:
    """The path a ``file_redirect`` writes to, or None when it does not write to a path.

    Measured on the 1.x corpus, a naive "any file_redirect is a sink" rule fired on **52% of all
    commands** — every one sampled being ``2>/dev/null`` (discarding stderr) or ``2>&1`` (a
    descriptor dup with no path at all).
    """
    operator = None
    destination = None
    for child in node.children:
        text = source[child.start_byte : child.end_byte].decode("utf-8", "replace")
        if child.type == "file_descriptor":
            continue
        if operator is None and not text.strip().startswith(("/", "~", ".", "$")):
            # First non-fd token is the operator (`>`, `>>`, `>&`, `&>`, `<`).
            if text.strip() in _WRITE_REDIRECT_OPS or text.strip() in ("<", ">&", "<&", "<<<"):
                operator = text.strip()
                continue
        if operator is not None and destination is None:
            if child.type == "ERROR" and text.lstrip().startswith(("(", ")")):
                # A target the parser could only read as an error starting with a bare parenthesis names no file
                # here: JavaScript read as shell gives these, and `t => (t.name || t.id)` would otherwise "write" a
                # file `(` in the working directory. (zsh reads `>> (a|b)` as a glob group that does name files;
                # the scan did not resolve that form before either.) A quoted name is a `string` node and counts.
                return None
            destination = _unquote(text.strip())
    if operator not in _WRITE_REDIRECT_OPS or destination is None:
        return None
    # `2>&1` parses as operator `>&` (rejected above), but be defensive: a bare number destination
    # is a descriptor, not a path.
    if destination.isdigit() or destination in _NULL_SINKS:
        return None
    return destination


def _feeds_stdin(node: Any, source: bytes) -> bool:
    """Whether a ``file_redirect`` feeds the command's standard input: `<`, `<>` or `<&` on descriptor 0
    (written or not), from anything but `/dev/null` or a closed descriptor (`<&-`)."""
    descriptor = None
    operator = None
    target = None
    for child in node.children:
        text = source[child.start_byte : child.end_byte].decode("utf-8", "replace").strip()
        if child.type == "file_descriptor":
            descriptor = text
        elif operator is None:
            operator = text
        elif target is None:
            target = _unquote(text)
    if operator not in ("<", "<>", "<&") or descriptor not in (None, "0"):
        return False
    return target not in ("/dev/null", "-")


def _pipeline_sinks(node: Any, source: bytes, sinks: list[str]) -> None:
    """Classify each stage a pipeline feeds *into* by that stage's head."""
    stages = [c for c in node.children if c.is_named]
    for stage in stages[1:]:
        head = _basename(_first_head(stage, source))
        if head in _SHELL_HEADS:
            sinks.append("pipe_to_shell")
        elif head in _INTERPRETER_HEADS:
            sinks.append("pipe_to_interpreter")
        elif head in _NET_HEADS:
            sinks.append("pipe_to_net")


#: Builtins that change how later commands in the same shell run (`ExecShape.shell_state`).
SHELL_STATE_HEADS = frozenset(
    {
        "alias",
        "unalias",
        "source",
        ".",
        "eval",
        "read",
        "mapfile",
        "readarray",
        "getopts",
        "shopt",
        "hash",
        "enable",
        "trap",
        "export",
        "declare",
        "typeset",
        "readonly",
        "local",
        "unset",
    }
)
#: What the shell removes from a word before running it as a command name: quotes, `\` and the `$` of `$'...'`.
_UNQUOTE_CHARS = re.compile(r"[\\'\"$]")
_SHELL_STATE_NODES = frozenset({"function_definition", "declaration_command", "unset_command"})


def _changes_shell_state(root: Any) -> bool:
    """Whether the tree defines a function, declares or unsets a variable, or assigns one outside a command's
    `KEY=VALUE` prefix. Iterative, linear in the nodes."""
    stack = [root]
    while stack:
        node = stack.pop()
        if node.type in _SHELL_STATE_NODES:
            return True
        if node.type == "variable_assignment" and (
            node.parent is None or node.parent.type != "command"
        ):
            return True
        stack.extend(node.children)
    return False


def crontab_reads_input(seg: ExecSegment) -> bool:
    """`crontab` fed a heredoc, here-string or file on standard input, with no operand but `-` and no option but
    `-u USER`: it installs the table it reads."""
    if seg.head != "crontab" or not seg.stdin:
        return False
    words = list(seg.argv)
    i = 0
    while i < len(words):
        w = words[i]
        if w == "-u":
            i += 2
            continue
        if w.startswith("-u") or w in ("-", "--"):
            i += 1
            continue
        return False
    return True


def _derive_pipelines(node: Any, source: bytes, index_by_start: dict[int, int]) -> list[list[int]]:
    """Each pipeline as the segment indices of its stages, in order.

    tree-sitter reads `a && b 2>&1 | c` as a pipeline whose first stage is the list `a && b` under the redirect;
    bash runs `a`, then `b 2>&1 | c`. So a stage that is a list (`&&`, `||`, `;`), bare or under a redirect, writes
    into the pipe with its last command and reads from it with its first: the pipeline ends at that first command
    and a new one starts at its last."""
    pipelines: list[list[int]] = []

    def walk(n: Any) -> None:
        if n.type == "pipeline":
            stages: list[int] = []
            for stage in (c for c in n.children if c.is_named):
                found: list[_RawSegment] = []
                _collect_commands(stage, source, found)
                found = [f for f in found if f.start in index_by_start]
                if not found:
                    continue
                last = _list_last(stage)
                if last is not None and len(found) > 1:
                    # The last element's own command (not one in a substitution inside it, collected after it).
                    tail = [f for f in found if f.start >= last.start_byte]
                    stages.append(index_by_start[found[0].start])
                    if len(stages) >= 2:
                        pipelines.append(stages)
                    stages = [index_by_start[tail[0].start]] if tail else []
                    continue
                stages.append(index_by_start[found[0].start])
            if len(stages) >= 2:
                pipelines.append(stages)
        for child in n.children:
            walk(child)

    walk(node)
    return pipelines


def _list_last(node: Any) -> Any | None:
    """For a list of commands (`a && b`, `a; b`), bare or under a redirect, its last element (descending into a
    nested list); None for anything else."""
    if node.type == "redirected_statement":
        bodies = [c for c in node.children if c.is_named and not c.type.endswith("_redirect")]
        if len(bodies) != 1:
            return None
        node = bodies[0]
    if node.type != "list":
        return None
    while node.type == "list" and node.named_children:
        node = node.named_children[-1]
    return node


def _first_head(node: Any, source: bytes) -> str:
    found: list[_RawSegment] = []
    _collect_commands(node, source, found)
    if not found:
        return ""
    return _peel(found[0].head, found[0].argv).head


#: An interpreter binary named with its version or by another name for the same language: `python3.11`,
#: `python2.7`, `pypy3`, `nodejs`, `ruby3.2`, `perl5.36`, `php8.2`, `lua5.4`. A version is one major digit
#: for Python (`python3.11`, not `python311`) and any dotted number for the others.
_INTERPRETER_NAME = re.compile(
    r"(?:python|pypy)(?:(?P<py>\d)(?:\.\d+)*)?|(?P<node>nodejs)|(?P<lang>ruby|perl|php|lua)\d+(?:\.\d+)*"
)


def interpreter_family(name: str) -> str:
    """The head every list names an interpreter by: `python3.11` and `pypy3` → `python3`, `python2.7` →
    `python2`, `pypy` → `python`, `nodejs` → `node`, `ruby3.2` → `ruby`. Any other name is returned as is."""
    m = _INTERPRETER_NAME.fullmatch(name)
    if m is None:
        return name
    if m.group("node"):
        return "node"
    if m.group("lang"):
        return m.group("lang")
    return "python" + (m.group("py") or "")


def _basename(token: str) -> str:
    """``/usr/bin/python3`` → ``python3``. Lowercased; an interpreter by its family (`interpreter_family`)."""
    if not token:
        return ""
    return interpreter_family(os.path.basename(_shell_word(token)).lower())


def _unquote(token: str) -> str:
    if len(token) >= 2 and token[0] == token[-1] and token[0] in ("'", '"'):
        return token[1:-1]
    return token


def _dedupe(values: list[str]) -> list[str]:
    """Order-preserving unique — these lists are matched in order, so order is API."""
    seen: set[str] = set()
    out: list[str] = []
    for value in values:
        if value not in seen:
            seen.add(value)
            out.append(value)
    return out
