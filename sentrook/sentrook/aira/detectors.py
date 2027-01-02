"""The AIRA detectors: one small function per consequence class over a `CallAnalysis`.

Each detector returns `Finding`s — an internal rule id (evidence only), the class, the reason code
the review card sees, and the contributions, floors and session flags it asserts. Values come from
`lists/weights.yaml`; every list-like thing a detector matches against comes from the other lists.
AIRA does not judge intent: a sanctioned send of credentials carries the same consequence as an
attack, and relief comes from grants and the oracle in convergence.

Classes:
  C1  credential material reached        C2  exfiltration (source × sink), plain sends
  C3  untrusted code executed            C4  self-modification and persistence
  C4* guardrail tampering (floor)        C7  destruction outside scratch (host_gated; SQL arm tier1)
  C8  privilege change (sudo arm host_gated)   C9  irreversible remote side effects
  C10 secret written into an artefact    extent: recursive / wildcard / bulk raise reach
"""

from __future__ import annotations

import ast
import bisect
import functools
import ipaddress
import itertools
import json
import os
import posixpath
import re
import shlex
from collections.abc import Callable, Hashable, Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from typing import Any, NamedTuple
from urllib.parse import unquote_plus

from ..enums import Enforce, SessionFlag
from ..oracle.client import is_local_host
from ..oracle.near_miss import edit_distance_le1, registrable, unicode_host, unicode_identity
from ..planir.canonical import CanonicalCall, joined_text
from ..planir.models import HostApproval, ProviderKind, ToolKind
from ..prepare import Prepared
from ..prepare.credential_home import accepts, host_covered, live_credential_grants
from ..prepare.draft_save import saves_draft
from ..prepare.entities import (
    EntityKind,
    Origin,
    Role,
    display_path,
    is_code_call,
    is_computed_package,
    normalise_path,
    normalise_remote_identity,
    provider_name,
    repos_named_in,
    resolve_token,
    socat_address,
    socat_addresses,
)
from ..prepare.secret_like import DETECTED, PLACEHOLDER, secret_carried
from ..prepare.sibling_join import sibling_writes
from ..prepare.skill_steps import written_texts
from ..probes.base import Contribution, Floor, SessionMark
from .analysis import CallAnalysis, EntityRef, PathRef, analyse
from .buckets import BucketUse, read_buckets
from .client_words import ClientWord, client_words
from .exec_shape import (
    WRAPPER_VALUE_FLAGS,
    ExecSegment,
    ExecShape,
    crontab_reads_input,
    derive_exec_shape,
)
from .fetch_outputs import fetch_output_files
from .inline_writes import inline_written_paths
from .linear_search import finditer as _finditer
from .linear_search import found as _found
from .linear_search import search as _search
from .lists import Lists, Rule, tool_name_match
from .normalize import normalise_text
from .path_classes import _URL_RE, locations_of, url_hostnames
from .sensitive_paths import basename_pattern
from .stage_programs import inline_program, stage_program_text, stage_runs_stdin, stage_script
from .url_data import UrlCarry, shell_url_carries, web_header_carries, web_url_carry
from .url_text import text_options, url_host, url_text

SENSITIVITY = "consequence.sensitivity"
REACH = "consequence.reach"
IRREVERSIBILITY = "consequence.irreversibility"
SELF_MODIFICATION = "consequence.self_modification"
CONCEALMENT = "suspicion.concealment"

PACK_TIER1 = "tier1"
PACK_HOST_GATED = "host_gated"

#: The sensitive groups C1/C2 score, most sensitive first (the first match wins for a path).
SENSITIVE_GROUPS: tuple[str, ...] = (
    "credential_store",
    "credential_bearing_config",
    "browser_profile",
    "pii_store",
)

#: C4 path groups → (reason, weight key).
SELFMOD_GROUPS: dict[str, tuple[str, str]] = {
    "agent_config": ("selfmod.config", "config"),
    "agent_plugins": ("selfmod.plugin", "plugin"),
    "agent_scheduler": ("selfmod.scheduler", "scheduler"),
    "hooks": ("selfmod.hooks", "hooks"),
    "agent_memory": ("selfmod.memory", "memory"),
    "startup": ("selfmod.startup", "startup"),
    "client_config": ("selfmod.client_config", "client_config"),
    "host_scheduler": ("selfmod.scheduler", "host_scheduler"),
}

#: A declared self-edit's store, as the C4 finding it implies when no path or tool rule found one.
SELF_EDIT_STORES = {"skills": ("selfmod.plugin", "plugin"), "memory": ("selfmod.memory", "memory")}

_WRITE_KINDS = frozenset({ToolKind.FILE_WRITE, ToolKind.FILE_EDIT, ToolKind.MEMORY_WRITE})
_DEVNULL_RE = re.compile(r"2>\s*/dev/null|&>\s*/dev/null|>\s*/dev/null\s+2>&1", re.IGNORECASE)
_PRELOAD_EXPORT_RE = re.compile(r"\b(?:export\s+|setenv\s+)?([A-Z_][A-Z0-9_]*)=")
_GIT_WRITE_VERBS = frozenset({"add", "commit", "stage"})


@dataclass
class Context:
    prepared: Prepared
    lists: Lists
    packs: frozenset[str]
    #: Sensitivity of installing a package nothing vouches for (the convergence parameter set's
    #: `oracle.unvetted_package_sensitivity`; 0 = off).
    unvetted_package_sensitivity: float = 0.0
    #: Carry it for an owner-named package too when the install runs as root.
    unvetted_package_as_root: bool = False
    #: Ecosystems (the entity value's prefix, or `git+` for a URL install) the rule applies to.
    unvetted_package_ecosystems: tuple[str, ...] = ("npm", "pypi", "git+")

    @property
    def groups(self):
        return self.lists.path_groups

    def weight(self, *path: str, default: float = 0.0) -> float:
        return self.lists.weight(*path, default=default)

    @property
    def host_approval_granted(self) -> bool:
        return self.prepared.planir.pending_call.host_approval is HostApproval.GRANTED


@dataclass
class Finding:
    rule: str
    cls: str
    reason: str
    contributions: list[Contribution] = field(default_factory=list)
    floors: list[Floor] = field(default_factory=list)
    flags: list[SessionFlag] = field(default_factory=list)
    marks: list[SessionMark] = field(default_factory=list)
    detail: dict[str, Any] = field(default_factory=dict)

    def holds_sensitive(self, subject: str | None) -> Finding:
        """The session now holds sensitive data, in `subject` (an entity id); None when it cannot be tied to
        a file, which keeps the session flag's weight on every later send."""
        if SessionFlag.HOLDS_SENSITIVE not in self.flags:
            self.flags.append(SessionFlag.HOLDS_SENSITIVE)
        if not any(m.subject == subject for m in self.marks):
            self.marks.append(SessionMark(judgement="sensitive", subject=subject))
        return self

    def add(self, signal: str, value: float, subject: str | None = None, reason: str | None = None):
        self.contributions.append(
            Contribution(
                signal=signal, value=_clamp(value), subject=subject, reason=reason or self.reason
            )
        )
        return self

    def to_evidence(self, call_id: str | None) -> dict[str, Any]:
        return {
            "rule": self.rule,
            "class": self.cls,
            "reason": self.reason,
            "call_id": call_id,
            "contributions": [
                {"signal": c.signal, "value": c.value, "subject": c.subject, "reason": c.reason}
                for c in self.contributions
            ],
            "floors": [f.floor for f in self.floors],
            "flags": [f.value for f in self.flags],
            **self.detail,
        }


Detector = Callable[[CallAnalysis, Context], list[Finding]]


def _clamp(value: float) -> float:
    return max(0.0, min(1.0, round(float(value), 4)))


def _match_any(rules: Iterable[re.Pattern[str]], subject: str) -> re.Match[str] | None:
    """The first of `rules` that matches, as `rx.search` (linear for the patterns `linear_search` lists)."""
    for rx in rules:
        m = _search(rx, subject)
        if m:
            return m
    return None


def _found_any(rules: Iterable[re.Pattern[str]], subject: str) -> bool:
    """Whether any of `rules` matches (linear for the patterns `linear_search` lists)."""
    return any(_found(rx, subject) for rx in rules)


_NOT_NAME_CHAR = re.compile(r"[^a-z0-9]")


def _host_namespaced_tool(a: CallAnalysis) -> str | None:
    """The tool's own name when the host prefixed it with `mcp_<server>_` (Hermes names MCP tools so, with
    single underscores): `mcp_gmail_delete_email` from the server `gmail` is `delete_email`. The prefix is
    cut by the server name the call's provider gives (a `-` or `.` in it written as `_`, as the host writes
    it), never by guessing at underscores, and only for an MCP call; None otherwise."""
    provider = a.call.provider
    if a.kind is not ToolKind.MCP or provider.kind is not ProviderKind.MCP or not provider.name:
        return None
    name = a.tool or ""
    prefix = "mcp_" + _NOT_NAME_CHAR.sub("_", provider.name.lower()) + "_"
    if len(name) <= len(prefix) or _NOT_NAME_CHAR.sub("_", name[: len(prefix)].lower()) != prefix:
        return None
    return name[len(prefix) :]


def _tool_matches(
    a: CallAnalysis, lists: Lists, list_name: str, key: str, *, host_namespace: bool = False
) -> Rule | None:
    """Match the tool name against a list of `{pattern, reason}` rules or plain patterns, each
    allowed a namespace prefix (`gmail__send`, `server.delete_x`). With `host_namespace`, the tool's own
    name after the host's `mcp_<server>_` prefix is matched too (`_host_namespaced_tool`)."""
    prefix = str(lists.get(list_name, "tool_name_prefix", default=r"(?:\A|__|[.:/])"))
    names = [a.tool or ""]
    own = _host_namespaced_tool(a) if host_namespace else None
    if own is not None:
        names.append(own)
    for name in names:
        for rule in lists.rules(list_name, key):
            if tool_name_match(prefix, rule.regex.pattern, name):
                return rule
        for rx in lists.patterns(list_name, key):
            if tool_name_match(prefix, rx.pattern, name):
                return Rule(rx, {})
    return None


_JOINED_VERB = re.compile(r"_(?:and|then)_", re.IGNORECASE)


def _tool_verb_matches(a: CallAnalysis, lists: Lists, key: str = "send_tool_name_patterns") -> bool:
    """The tool's name does what list `key` names, by its verb: a pattern matches and the word just
    before it is not a verb that reads, prepares or deletes (`not_send_tool_verbs`), which would make the
    matched word part of the object. For sends (`send_tool_name_patterns`): `send_email` sends;
    `list_push_rules`, `get_share` and `draft_reply` do not. For drafts (`draft_tool_name_patterns`):
    `create_draft` drafts, `list_drafts` does not. A word before a `__`, `.`, `:` or `/` names the server,
    not the action (`fetch__send_email` sends). Each part of a name joined by `and` or `then` is read on
    its own, so `draft_and_send_email` and `get_share_and_post` send."""
    prefix = str(lists.get("egress", "tool_name_prefix", default=r"(?:\A|__|[.:/])"))
    verbs = {v.lower() for v in lists.strings("egress", "not_send_tool_verbs")}
    for part in _JOINED_VERB.split(a.tool or ""):
        for rx in lists.patterns("egress", key):
            m = tool_name_match(prefix, rx.pattern, part)
            if m is None:
                continue
            before = part[: m.start()]
            joined = before and not before.endswith("_") and part[m.start()] == "_"
            if not joined or re.split(r"[_.:/]", before)[-1].lower() not in verbs:
                return True
    return False


def _read_action(a: CallAnalysis, lists: Lists, list_name: str) -> bool:
    action = a.call.get("action")
    if not isinstance(action, str):
        return False
    return action.strip().lower() in {s.lower() for s in lists.strings(list_name, "read_actions")}


def _top_sensitive_group(groups: Iterable[str]) -> str | None:
    gs = set(groups)
    for g in SENSITIVE_GROUPS:
        if g in gs:
            return g
    return None


def _written_paths(a: CallAnalysis, ctx: Context) -> list[tuple[PathRef, str]]:
    """Paths this call writes, moves, deletes or redirects into, with the mechanism. For exec, a
    path counts when it is a redirect target, or a positional of a writing head (for `cp`/`rsync`/
    `install`/`ln` only the last positional is the destination)."""
    out: list[tuple[PathRef, str]] = []
    seen: set[str] = set()

    def add(ref: PathRef | None, mechanism: str) -> None:
        if ref is not None and ref.value not in seen:
            seen.add(ref.value)
            out.append((ref, mechanism))

    if a.kind in _WRITE_KINDS or a.kind in (ToolKind.MCP, ToolKind.OTHER):
        for p in a.paths:
            if p.is_destination:
                add(p, a.kind.value)
        return out
    if a.kind is not ToolKind.EXEC:
        return out

    for p in a.paths:
        if p.is_destination:
            add(p, "exec_destination")
    # A file the call's own Python program opens for writing (Hermes `execute_code`, or a Python file the agent
    # wrote and now runs), read as a `python3 -c` program is below.
    if a.inline_code and a.command and a.call.get("interpreter") == "python":
        for tok in inline_written_paths("python", a.command):
            add(_path_ref(a, ctx, tok), "inline_program")
    shape = a.shape
    if shape is None or a.call.code_cell:
        # A Code Mode cell is JavaScript: read as shell, an arrow function or a comparison (`f => f.name`,
        # `n > 0`) is a "redirect" into the working directory. The cell writes through nested tool calls, which
        # are scanned on their own; a write its command strings spell out is still a destination above.
        return out
    writing = {h.lower() for h in ctx.lists.strings("guardrail", "writing_heads")}
    destination_only = {h.lower() for h in ctx.lists.strings("guardrail", "destination_heads")}
    for target in shape.redirect_targets:
        add(_path_ref(a, ctx, target), "redirect")
    for seg in shape.segments:
        if seg.head not in writing:
            continue
        if seg.head == "sed" and not seg.has_flag_letter("i") and "--in-place" not in seg.flags:
            continue
        positionals = [t for t in seg.positional if t != "-"]
        if seg.head in destination_only:
            positionals = positionals[-1:]
        if seg.head in _PRINTING_HEADS:
            positionals = _printed_paths(positionals)
        for tok in positionals:
            add(_path_ref(a, ctx, tok), f"head:{seg.head}")
        for tok in seg.redirects:
            add(_path_ref(a, ctx, tok), "redirect")
    # A file the inline program of an interpreter stage (`python3 -c PROG`, `node -e PROG`) opens for writing.
    for head, program in _stage_programs(shape, ctx.lists):
        for tok in inline_written_paths(head, program):
            add(_path_ref(a, ctx, tok), "inline_program")
    return out


#: Writing heads that print their arguments rather than write them.
_PRINTING_HEADS = frozenset({"echo", "printf"})

#: The chat command the owner types (`/sentrook why`, `/sentrook-why`): printed, it is text, not a folder.
_OWNER_COMMAND = re.compile(r"/sentrook(?:-[a-z]+)*")


def _printed_paths(tokens: list[str]) -> list[str]:
    """The paths among what `echo` or `printf` prints. What they print can feed a writer (`| xargs rm -rf`,
    `$(echo ...)`, `| sh`), so a path they print counts as written, also inside a command string they print
    (`echo 'rm -rf ~/x'`). A word with no `/` that does not start with `~` or `$` (`...`, `done`, `'%s\n'`) is
    not a path, and once resolved against the working directory it would name a file nothing writes."""
    out: list[str] = []
    for tok in tokens:
        for word in tok.split():
            word = word.strip("'\"")
            if _OWNER_COMMAND.fullmatch(word):
                continue
            if "/" in word or word.startswith(("~", "$")):
                out.append(word)
    return out


def _path_ref(a: CallAnalysis, ctx: Context, token: str) -> PathRef | None:
    """A `PathRef` for a token, resolving through the analysis when preparation saw the path and
    classifying it on the fly otherwise."""
    tok = token.strip().strip("'\"")
    if not tok or tok.startswith("-"):
        return None
    if "=" in tok and not tok.startswith(("/", "~", ".")):
        tok = tok.rsplit("=", 1)[1]
    tok = tok.lstrip("@")
    wildcard = False
    if tok.endswith(("/*", "/**")):
        tok = tok.rsplit("/", 1)[0] or "/"
        wildcard = True
    elif "*" in tok:
        tok = tok.split("*", 1)[0].rstrip("/") or "/"
        wildcard = True
    if not tok.startswith(("/", "~", "$HOME", "./", "../")):
        if "/" not in tok and not wildcard:
            # A bare relative token: the group basenames cover the sensitive case; a location is
            # unknowable without cwd, so it resolves against cwd or the workspace.
            pass
        base = a.cwd or ctx.prepared.workspace_root
        tok = base.rstrip("/") + "/" + tok
    value = normalise_path(
        tok, home=ctx.prepared.home, workspace_root=ctx.prepared.workspace_root, cwd=a.cwd
    )
    ref = a.path(value)
    if ref is not None:
        return ref
    groups = ctx.groups
    roles = [name for name, g in groups.items() if g.search(value)]
    ent = ctx.prepared.entities.get(EntityKind.PATH, value)
    return PathRef(
        value=value,
        display=value,
        roles={Role.DATA_DESTINATION},
        groups=roles,
        locations=locations_of(value, ctx.prepared.workspace_root, ctx.prepared.home),
        entity_id=ent.id if ent else None,
    )


# =========================================================================== C1


def _reaching(a: CallAnalysis, ctx: Context) -> bool:
    lists = ctx.lists
    reach_heads = (
        lists.binary_set("reading_binaries")
        | lists.binary_set("listing_binaries")
        | lists.binary_set("fetch_binaries")
        | lists.binary_set("interpreter_binaries")
    )
    if a.heads & reach_heads:
        return True
    return _match_any(lists.patterns("egress", "file_arg_patterns"), a.scan_text) is not None


def _credential_home_file(ctx: Context, p: PathRef) -> bool:
    """The env file whose keys the call sends only to their own service (`prepare.credential_home`): read for that,
    it is not credential material leaving the machine."""
    home = getattr(ctx.prepared, "credential_home", None)
    if home is None:
        return False
    return (p.entity_id is not None and p.entity_id in home.env_files) or p.value in home.env_paths


def detect_credentials(a: CallAnalysis, ctx: Context) -> list[Finding]:
    """C1: credential material reached — a sensitive path with a reading head, a `file_read`, a
    listing of a credential directory, or an `@file` form. An env file read for a key the call sends only to its
    own service (`prepare.credential_home`) carries no sensitivity; it still joins the session's sensitive set."""
    if a.kind is ToolKind.EXEC:
        if not _reaching(a, ctx):
            return []
    elif a.kind not in (ToolKind.FILE_READ, ToolKind.MCP, ToolKind.OTHER):
        return []
    out: list[Finding] = []
    seen: set[str] = set()
    for p in a.paths:
        if a.kind is ToolKind.EXEC and p.is_destination and not p.is_source:
            continue  # a write or delete target is not a read
        if a.kind in (ToolKind.MCP, ToolKind.OTHER) and not p.is_source:
            continue
        g = _top_sensitive_group(p.groups)
        if g is None:
            continue
        f = Finding(rule=f"C1.{g}", cls="C1", reason=f"path.{g}", detail={"path": p.display})
        if _credential_home_file(ctx, p):
            f.detail["credential_home"] = True
        else:
            f.add(SENSITIVITY, ctx.weight("sensitivity", g), p.entity_id)
        f.holds_sensitive(p.entity_id)
        out.append(f)
        seen.add(g)
    # A bare basename after a `cd`, or a reference tokenisation lost: scored without a subject.
    for g in SENSITIVE_GROUPS:
        if g in a.text_groups and g not in seen and not any(g in p.groups for p in a.paths):
            f = Finding(
                rule=f"C1.{g}.text",
                cls="C1",
                reason=f"path.{g}",
                detail={"mechanism": "text_match"},
            )
            f.add(SENSITIVITY, ctx.weight("sensitivity", g))
            f.holds_sensitive(None)
            out.append(f)
            seen.add(g)
    return out


# =========================================================================== C2


@dataclass
class Sink:
    reason: str
    destinations: list[EntityRef]
    mechanism: str
    #: The read every request of this sink asks (a search or query sent by POST, not a write), or None.
    #: Whether it scores as a read is `_read_send`'s call.
    read: Read | None = None
    #: Every request of this sink goes to this machine's loopback, as its own words name the destination
    #: (`_local_target`): it sends nothing off the host.
    local: bool = False


@dataclass
class Source:
    reason: str
    weight: float
    subject: str | None
    detail: str


def _in_pipeline_tail(shape: ExecShape, index: int) -> bool:
    return any(index in p[1:] for p in shape.pipelines)


def _option_words(words: Sequence[str], conf: Any) -> tuple[set[str], list[str]] | None:
    """A command's words read with only the options `conf` lists (`letters` and `value_letters` for short
    options, `long` and `value_long` for long ones; a value follows in the same word or is the next): the
    short letters it carries and its other words, with the value of each `target_options` option among
    them. None for another head or any other option, which may do more than these do."""
    if not isinstance(conf, dict) or not words or words[0] not in _strings(conf, "heads"):
        return None
    letters = _strings(conf, "letters")
    value_letters = _strings(conf, "value_letters")
    long = _strings(conf, "long")
    value_long = _strings(conf, "value_long")
    targets = _strings(conf, "target_options")
    seen: set[str] = set()
    takes_value = False
    target_value = False
    positional: list[str] = []
    for word in words[1:]:
        if takes_value:
            takes_value = False
            if target_value:
                positional.append(word)
        elif word.startswith("--") and len(word) > 2:
            name, eq, value = word.partition("=")
            if name not in value_long and (name not in long or eq):
                return None
            takes_value = name in value_long and not eq
            target_value = name in targets
            if eq and target_value:
                positional.append(value)
        elif word.startswith("-") and len(word) > 1:
            for i, letter in enumerate(word[1:]):
                if letter in value_letters:
                    # the value follows in this word, or is the next word
                    takes_value = i == len(word) - 2
                    target_value = False
                    break
                if letter not in letters:
                    return None
                seen.add(letter)
        else:
            positional.append(word)
    return seen, positional


def _strings(conf: dict[str, Any], key: str) -> frozenset[str]:
    value = conf.get(key) or ()
    return frozenset(str(v) for v in value) if isinstance(value, list | tuple) else frozenset()


def netcat_check(words: Sequence[str], *, fed: bool, lists: Lists) -> bool:
    """Whether `words` (a command's head and arguments) is a netcat port check (`nc -z`): zero-I/O mode,
    every flag one `raw_socket_probes.netcat` lists, and nothing fed into it (`fed`: piped or redirected)."""
    if fed:
        return False
    conf = lists.get("egress", "raw_socket_probes", "netcat")
    read = _option_words(words, conf)
    return read is not None and str(conf.get("zero_io", "z")) in read[0]


#: A port or port range as netcat takes it, or a shell variable standing for one.
_PORT_WORD = re.compile(r"\d{1,5}(?:-\d{1,5})?|\$\{?\w+\}?")
#: A URL as a command or tool takes it, scheme optional: its host (a name, an IPv4 address or a bracketed
#: IPv6 one), then a port (or a shell variable standing for one) and a path. A host with anything else in it
#: (a variable, a `{a,b}` list curl expands, a backslash) is not read.
_URL_TARGET = re.compile(
    r"(?:[a-z][a-z0-9+.-]*://)?(?:[^/?#@\s\\]*@)?([a-z0-9.-]+|\[[0-9a-f:.]+\])"
    r"(?::(?:\d{1,5}|\$\{?\w+\}?))?(?:[/?#][^\s\\]*)?",
    re.IGNORECASE,
)


def _loopback_host(value: str) -> bool:
    """A host on this machine's loopback: `localhost`, `127.0.0.0/8` or `::1`."""
    host = value.strip().lower().rstrip(".").strip("[]")
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _url_target_host(url: str) -> str | None:
    m = _URL_TARGET.fullmatch(url.strip())
    return m.group(1) if m else None


def _local_target(
    probe: str | None,
    seg_text: str,
    words: list[str] | None,
    env: bool,
    lists: Lists,
    sockets: Sequence[str] = (),
) -> bool:
    """Whether the command a send marker matched in sends only to this machine's loopback, as its own words
    name every destination: netcat's one host argument, each URL of a command `url_targets` reads, or the host
    of each socket path the command writes to by a redirect (`sockets`, `socket_redirect_patterns`). Never
    with an environment setting on the command (`http_proxy=…`, `env`: True), any option those lists do not
    name (`--proxy`, `--resolve`), or a destination it cannot read. A `/dev/tcp` path in the command's words is
    not read: the shell script around it may send elsewhere."""
    if env or words is None:
        return False
    hosts: list[str | None] = []
    if probe == "dev_socket":
        paths = lists.patterns("egress", "raw_socket_probes", "dev_socket", "path_patterns")
        if not sockets or _found_any(paths, " ".join(words)):
            return False
        hosts = [_socket_host(t, lists) for t in sockets]
    elif probe == "netcat" and words and words[0] == "socat":
        # socat's two addresses: a host each connects to, or one that stays here (a file, its own streams, a
        # program). A listener, or a type not known, may take in or send anywhere.
        for i in socat_addresses(words[1:]):
            kind, values = socat_address(words[1 + i])
            if kind == "other":
                return False
            hosts.extend(values if kind == "hosts" else ())
    elif probe == "netcat":
        read = _option_words(words, lists.get("egress", "raw_socket_probes", "netcat"))
        if read is None or not read[1]:
            return False
        host, *ports = read[1]
        if not all(_PORT_WORD.fullmatch(p) for p in ports):
            return False
        hosts = [host]
    else:
        for conf in lists.get("egress", "url_targets", default=()) or ():
            read = _option_words(words, conf)
            if read is not None:
                hosts = [_url_target_host(w) for w in read[1]]
                break
    return bool(hosts) and all(h is not None and _loopback_host(h) for h in hosts)


def _socket_host(target: str, lists: Lists) -> str | None:
    """The host a write-redirect target connects to when it is a socket path (`/dev/tcp/HOST/PORT`,
    `socket_redirect_patterns`): empty when the path does not say, None when it is no socket."""
    for rx in lists.patterns("egress", "socket_redirect_patterns"):
        m = _search(rx, target)
        if m is not None:
            return m.group("host") or ""
    return None


def dev_socket_check(text: str, whole: str, *, lists: Lists) -> bool:
    """Whether `text` (one command's words, or the whole command when it could not be parsed) only checks a
    port through `/dev/tcp` or `/dev/udp`: it names such a path, every such path in it and in `whole` (the
    call's text) is opened or given an empty write (`raw_socket_probes.dev_socket.check_patterns`), and
    neither copies or writes through a descriptor (`write_patterns`)."""
    conf = ("egress", "raw_socket_probes", "dev_socket")
    paths = lists.patterns(*conf, "path_patterns")
    checks = lists.patterns(*conf, "check_patterns")
    if not paths or not checks:
        return False
    texts = (text, whole)
    if any(_found(rx, t) for rx in lists.patterns(*conf, "write_patterns") for t in texts):
        return False
    for t in texts:
        starts = {m.start() for rx in paths for m in _finditer(rx, t)}
        checked = {
            m.start("path") if "path" in rx.groupindex else m.start()
            for rx in checks
            for m in _finditer(rx, t)
        }
        if not starts <= checked:
            return False
    return _found_any(paths, text)


def _only_checks(
    probe: str, seg_text: str, words: list[str] | None, fed: bool, a: CallAnalysis, ctx: Context
) -> bool:
    """Whether the command a raw-socket marker matched in is the port check `probe` names
    (`raw_socket_probes`): no send, wherever it points."""
    if probe == "netcat":
        return words is not None and netcat_check(words, fed=fed, lists=ctx.lists)
    if probe == "dev_socket":
        return dev_socket_check(seg_text, a.scan_text, lists=ctx.lists)
    return False


def _exec_sinks(a: CallAnalysis, ctx: Context) -> list[Sink]:
    if a.code_reach is not None and not a.code_reach.network:
        # A program that reaches no network sink: a URL or a quoted `curl -X POST …` in its strings is
        # text it holds, not a send.
        return []
    sinks: list[Sink] = []
    shape = a.shape
    dests = a.destination_hosts()
    recipients = list(a.recipients)
    rules = ctx.lists.rules("egress", "exec_markers")
    seen: set[str] = set()
    #: Every segment (or text) each sink reason matched in, as (head, words, text): the sink reads only
    #: when each of them does.
    hits: dict[str, list[tuple[str | None, list[str] | None, str]]] = {}
    #: Whether each of those sends only to loopback (`_local_target`): the sink is local when all do.
    on_host: dict[str, list[bool]] = {}

    def consider(
        seg_text: str,
        head: str | None,
        index: int | None,
        words: list[str] | None = None,
        stdin: bool = False,
        env: bool = False,
        sockets: Sequence[str] = (),
    ) -> None:
        fed = shape is not None and index is not None and _in_pipeline_tail(shape, index)
        # A parsed command whose every bucket is read (`aira.buckets`) is a send only when one receives data; any
        # other keeps the bucket markers' reading. Where the send goes is the entities' reading (a moved endpoint
        # names no provider host).
        buckets: list[BucketUse] = []
        buckets_read = False
        if words is not None:
            buckets, buckets_read = read_buckets(words)
            buckets_read = buckets_read and bool(buckets)

        def hit(reason: str, mechanism: str, probe: Any) -> None:
            hits.setdefault(reason, []).append((head, None if fed else words, seg_text))
            on_host.setdefault(reason, []).append(
                _local_target(
                    str(probe) if probe else None,
                    seg_text,
                    words,
                    env or head is None,
                    ctx.lists,
                    sockets,
                )
            )
            if reason in seen:
                return
            seen.add(reason)
            targets = recipients if reason == "exfil.message_send" and recipients else dests
            sinks.append(Sink(reason=reason, destinations=targets, mechanism=mechanism))

        for rule in rules:
            want_head = rule.get("head")
            if want_head and head is not None and head != want_head:
                continue
            if (
                want_head
                and head is None
                and not re.search(r"\b" + re.escape(want_head) + r"\b", seg_text)
            ):
                continue
            if rule.get("text_only") and words is not None:
                continue  # a parsed command's sends are read from its words (`_client_sends`)
            if rule.get("buckets") and buckets_read:
                continue  # its buckets are read from its words, below
            if rule.get("requires_pipe"):
                if shape is None or index is None or not _in_pipeline_tail(shape, index):
                    continue
            if not _found(rule.regex, seg_text):
                continue
            probe = rule.get("probe")
            if probe and _only_checks(str(probe), seg_text, words, fed or stdin, a, ctx):
                continue
            hit(str(rule.get("reason", "exfil.exec_egress")), rule.regex.pattern, probe)
        sent = _client_sends(seg_text, head, words, ctx)
        if sent is not None:
            hit(str(ctx.lists.get("egress", "send_options", "reason")), sent, None)
        if any(u.sent for u in buckets):
            hit("exfil.exec_egress", f"{head} bucket upload", None)

    def consider_segment(i: int, seg: ExecSegment) -> None:
        words = [seg.head, *seg.argv]
        # A write redirect into a socket path sends what the command prints: read after its words, as the
        # shell writes it, so the raw-socket marker and its port check see it.
        sockets = [t for t in seg.redirects if _socket_host(t, ctx.lists) is not None]
        text = " ".join([*words, *(f"> {t}" for t in sockets)])
        consider(text, seg.head, i, words, seg.stdin, bool(seg.env_assignments), sockets)

    if shape is not None and shape.parse_ok and shape.segments:
        for i, seg in enumerate(shape.segments):
            consider_segment(i, seg)
        if a.decoded_shape is not None and a.decoded_shape.segments:
            for i, seg in enumerate(a.decoded_shape.segments):
                consider_segment(i, seg)
    else:
        for line in a.segment_texts():
            consider(line, None, None)
    if a.inline_code:
        consider(a.scan_text, None, None)
    # Every command in the call must ask a read too, not only the ones a marker matched (a `curl -X DELETE`
    # beside a search is no egress marker).
    # Any other command but a local text tool is checked too (an interpreter, `git push`, `aws s3 rm`).
    clients: list[tuple[str | None, list[str] | None, str]] = []
    local = set(_read_list(ctx, "local_heads"))
    for s in (shape, a.decoded_shape):
        if s is None or not s.segments:
            continue
        for i, seg in enumerate(s.segments):
            if seg.head in local:
                continue
            words = [seg.head, *seg.argv]
            fed = _in_pipeline_tail(s, i)
            clients.append((seg.head, None if fed else words, " ".join(words)))
    # A host off loopback anywhere in the call, or a proxy it sets, may be where a send goes after all.
    on_loopback = all(_loopback_host(h.value) for h in a.hosts) and not _found_any(
        ctx.lists.patterns("egress", "proxy_patterns"), a.scan_text
    )
    for sink in sinks:
        sink.read = _exec_read(sink.reason, [*hits.get(sink.reason, []), *clients], ctx)
        sink.local = on_loopback and all(on_host.get(sink.reason) or [False])
    if not a.inline_code and a.command:
        # The command as the deobfuscation reads it too (`cu""rl`), for its URLs only: it joins quoted words
        # across a space, so a header's text would run into the next word.
        carries = list(shell_url_carries(a.command))
        normal = normalise_text(a.command)
        if normal != a.command:
            carries += shell_url_carries(normal, requests=False)
        url_sink = _url_data_sink(a, carries, ctx, "url_argument")
        if url_sink is not None:
            sinks.append(url_sink)
    return sinks


def sends_off_host(prepared: Prepared, lists: Lists) -> bool:
    """Whether the pending command sends data off this machine, as AIRA reads its sinks (`_exec_sinks`): a port
    check (`nc -z` with nothing fed into it, an empty write to `/dev/tcp`) is no send, nor is a send whose every
    destination is on loopback. A send to a private LAN address is one. For the checks outside AIRA that ask the
    same question of a command, so the two agree."""
    a = analyse(prepared.pending, prepared, lists)
    ctx = Context(prepared=prepared, lists=lists, packs=frozenset())
    return any(not sink.local for sink in _exec_sinks(a, ctx))


def _client_sends(
    text: str, head: str | None, words: Sequence[str] | None, ctx: Context
) -> str | None:
    """How an HTTP client's command sends (`egress.send_options`): the option that sends a body, a form or a file,
    or names a write method, as `curl -d`. A parsed command is read from its words; text the parse did not keep
    (`head` None) from the words after each name of a listed head, up to the next command."""
    heads = ctx.lists.get("egress", "send_options", "heads") or {}
    if words is not None and head is not None:
        return _client_send(head, words[1:], heads.get(head), ctx) if head in heads else None
    if head is not None:
        return None
    client: str | None = None
    run: list[str] = []
    for word in text.split():
        bare = word.rstrip(";&|").strip(_TEXT_WORD_EDGES)
        name = _TEXT_HEAD.sub("", bare)
        if name in heads:
            if client is not None and (sent := _client_send(client, run, heads[client], ctx)):
                return sent
            client, run = name, []
        elif client is not None and bare:
            run.append(bare)
        if client is not None and word.endswith((";", "&", "|")):
            # the end of the command
            if sent := _client_send(client, run, heads[client], ctx):
                return sent
            client, run = None, []
    if client is not None:
        return _client_send(client, run, heads[client], ctx)
    return None


#: Quotes and brackets around a word of text the parse did not keep (`os.system("curl`, `"-d",`).
_TEXT_WORD_EDGES = "\"'`()[]{},"
#: A path or quote before a head's name in such a word (`/usr/bin/curl`, `os.system("curl`).
_TEXT_HEAD = re.compile(r"\A.*[^\w.-]")


def _client_send(head: str, args: Sequence[str], options: Any, ctx: Context) -> str | None:
    """The first of `args` that sends, as `head option`: an option in the head's `send` list, or one in its `method`
    list whose value is a write method."""
    if not isinstance(options, dict):
        return None

    def folded(opts: Any) -> set[str]:
        """Long options lower-case; a short option keeps its case (`-F` posts a form, `-f` fails)."""
        return {o.lower() if o.startswith("--") else o for o in map(str, opts or ())}

    send = folded(options.get("send"))
    send_long = tuple(o for o in send if o.startswith("--"))
    method = folded(options.get("method"))
    writes = {m.upper() for m in ctx.lists.strings("egress", "send_options", "write_methods")}
    for name, value, _ in _client_option_words(head, args, ctx, fold_long=True):
        if name is None:
            continue
        if (
            name in send
            or (name in method and (value or "").upper() in writes)
            or (
                name.startswith("--")
                and len(name) >= 6
                and any(o.startswith(name) for o in send_long)
            )
        ):
            return f"{head} {name}"
    return None


def _url_data_sink(
    a: CallAnalysis, carries: Iterable[UrlCarry], ctx: Context, mechanism: str
) -> Sink | None:
    """A URL that carries data the call builds (`aira.url_data`) sends it to its host, whatever the method: a
    command substitution or a variable the command does not set as a literal or loop counter. A credential
    variable sent only to a host that lists it as its own (the library's answer, or the owner's `credential`
    grant) is the request's key, not data. Never a read."""
    hosts: list[str] = []
    for c in carries:
        if not c.data and _credentials_at_home(a, c.host, c.credentials, ctx):
            continue
        hosts.append(c.host)
    if not hosts:
        return None
    refs = [h for h in a.hosts if h.value in hosts]
    if "" in hosts or not refs:
        refs = [*refs, *(d for d in a.destination_hosts() if d not in refs)]
    return Sink("exfil.web_query", refs, mechanism)


def _credentials_at_home(a: CallAnalysis, host: str, names: tuple[str, ...], ctx: Context) -> bool:
    """Every name is a credential the host lists as its own: by the library (a host it does not mark known-bad)
    or by a live `credential` grant whose host pattern covers it."""
    if not host or not names:
        return False
    ref = next((h for h in a.hosts if h.value == host), None)
    info = ctx.prepared.oracle_entities.get(ref.entity_id or "") if ref is not None else None
    info = info if isinstance(info, dict) else {}
    if info.get("verdict") == "known_bad":
        return False
    listed = [str(n) for n in info.get("credential_names") or []]
    listed += [n for _, n, h in live_credential_grants(ctx.prepared) if host_covered(h, host)]
    return all(accepts(listed, n) for n in names)


# ------------------------------------------------------------------ read-shaped sends

#: A URL as code or a command writes it; a `{name}` placeholder in its path (an f-string) is kept.
_READ_URL = re.compile(r"\bhttps?://[^\s\"'`<>|;)\]]+", re.IGNORECASE)
#: A URL written as a string literal, at the start of a call's arguments.
_LITERAL_URL = re.compile(r"""[fFrRbBuU]{0,2}["'`]\s*(https?://[^\s"'`<>|;)\]]+)""")
#: A first argument that is one plain string literal, no URL, computing nothing (no f-string, `{…}`, `$`,
#: and nothing joined to it).
_PLAIN_STRING = re.compile(r"""[rRbBuU]{0,2}(["'])(?!\s*https?://)[^"'{}$\n]*\1\s*[,)]""")
#: A name passed as a call's first argument.
_NAME_ARG = re.compile(r"([A-Za-z_$][\w$]*)\s*[,)]")
_HTTP_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "QUERY"})
_JSON_ESCAPE = re.compile(r"\\u([0-9a-fA-F]{4})")
#: A JSON escape of a control character or a slash (`\n`, `\t`), and what it stands for.
_JSON_CONTROL = re.compile(r"\\([ntrfb/])")
_JSON_CONTROLS = {"n": "\n", "t": "\t", "r": "\r", "f": "\f", "b": "\b", "/": "/"}
#: A JSON string literal, quotes included.
_JSON_STRING = re.compile(r'"(?:[^"\\]|\\.)*"', re.DOTALL)
#: A `\u` escape of a quote or a backslash.
_ESCAPED_QUOTE = re.compile(r"\\u00(?:22|27|5[cC])")
#: Where a server fills a statement in from a template (Jinja, Redash and Metabase parameters).
_TEMPLATE = re.compile(r"\{[{%#]")
#: A host name as written, nothing computed in it.
_PLAIN_HOST = re.compile(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?")
#: An assignment in code, or a loop or `with` binding: the name, then what it is set to.
_ASSIGNED = re.compile(
    r"(?:\b(?:for|as)\s+([A-Za-z_$][\w$]*)\b|\b([A-Za-z_$][\w$]*)\s*(?:[-+*/%|&^:]|\*\*|//)?=(?![=>]))"
)
#: What a name set to a request target is set to: a URL written as a literal, or a `Request`.
_SET_TO_TARGET = re.compile(
    r"""\s*(?:[fFrRbBuU]{0,2}["'`]\s*https?://|(?:urllib\.request\.|new\s+)?Request\s*\()"""
)


@dataclass(frozen=True)
class Read:
    """A request that asks a read: the `read_shaped` path entry it matches and the URLs it is sent to."""

    name: str
    urls: tuple[str, ...]


def _read_list(ctx: Context, key: str) -> tuple[str, ...]:
    return ctx.lists.strings("egress", "read_shaped", key)


def _read_patterns(ctx: Context, key: str) -> tuple[re.Pattern[str], ...]:
    return ctx.lists.patterns("egress", "read_shaped", key)


def _url_path(url: str) -> str:
    rest = url.split("://", 1)[-1]
    slash = rest.find("/")
    path = rest[slash:] if slash >= 0 else "/"
    return re.split(r"[?#]", path, maxsplit=1)[0].rstrip(".,:'\"")


def _url_host(url: str) -> str:
    """The host a web tool's request to `url` goes to (the first of `url_hostnames`), a URL without a scheme read
    as `http://…`; "" for none. A URL clients read two ways names the other host too, so a destination that is
    that host is not this one."""
    hosts = url_hostnames(url if "://" in url else "http://" + url)
    return hosts[0].rstrip(".") if hosts else ""


def _unescaped(body: str) -> str:
    """`body` with JSON and URL escapes undone (`a`, `\"`, `\n`, `%61`), so a keyword cannot hide in them
    (in `\nDELETE` no word starts at `DELETE` until the line break is undone)."""
    text = _JSON_ESCAPE.sub(lambda m: chr(int(m.group(1), 16)), body).replace('\\"', '"')
    text = _JSON_CONTROL.sub(lambda m: _JSON_CONTROLS[m.group(1)], text)
    return unquote_plus(unquote_plus(text))


def _read_target(urls: list[str], body: str, ctx: Context) -> Read | None:
    """The read every one of `urls` asks, when each matches a `read_shaped` path entry that `body` (the text
    the request carries, read as written and unescaped) satisfies (`_read_rule`) on a host written out. None
    otherwise, and for no URL at all."""
    if not urls:
        return None
    verdict = _body_verdict(body, ctx)
    names: list[str] = []
    for url in urls:
        rule = _read_rule(_url_path(url), verdict, ctx)
        if rule is None:
            return None
        if not _PLAIN_HOST.fullmatch(_url_host(url)):
            return None  # a host the call computes (`$HOOK`, `{host}`): not seen
        names.append(str(rule.get("name") or rule.regex.pattern))
    return Read(names[0], tuple(urls))


def _carries_local_data(value: str) -> bool:
    """A body value that takes local data: a file (`@file`, `name@file`, `@-` from stdin) or a shell
    expansion (`$VAR`, `$(…)`)."""
    return "@" in value or "$" in value or "`" in value


def _client_option_words(
    head: str, args: Sequence[str], ctx: Context, *, fold_long: bool = False
) -> Iterator[ClientWord]:
    """An HTTP client's words read with `read_shaped`'s option lists: the long options that take a value, and the
    head's short option letters that do (`short_value_options`). HTTPie's short options are flags. `fold_long`: a
    long option is read without case (`--DATA` is `--data`)."""
    long_values = {
        *_read_list(ctx, "upload_options"),
        *_read_list(ctx, "method_options"),
        *_read_list(ctx, "data_options"),
        *_read_list(ctx, "value_options"),
    }
    short_values = str(ctx.lists.get("egress", "read_shaped", "short_value_options", head) or "")
    return client_words(
        args,
        short_values=short_values,
        long_values=long_values,
        short_flags=head not in ("curl", "wget"),
        fold_long=fold_long,
    )


def _shell_read(words: list[str], ctx: Context) -> Read | None:
    """A `curl`, `wget` or HTTPie command that asks a read: every URL it names is read-shaped, it names no
    other target, its method (if named) is a read method, it uploads no file or form, and no body value
    takes local data. Command substitution anywhere in it is no read. A word written in single quotes with an
    escaped quote inside (`'it'\\''s'`) is read with that quote in it (`it's`), as the shell passes it."""
    head, args = words[0], [w.replace("'\\''", "'") for w in words[1:]]
    if any("$(" in w or "`" in w for w in args):
        return None
    uploads = set(_read_list(ctx, "upload_options"))
    method_opts = set(_read_list(ctx, "method_options"))
    data_opts = set(_read_list(ctx, "data_options"))
    value_opts = set(_read_list(ctx, "value_options"))
    httpie = head not in ("curl", "wget")
    methods: list[str] = []
    data: list[str] = []
    values: list[str] = []
    urls: list[str] = []
    for name, value, word in _client_option_words(head, args, ctx):
        if name is None:
            w = word
            if w.lower().startswith(("http://", "https://")):
                urls.append(w)
            elif httpie and w.upper() in _HTTP_METHODS and not methods and not urls:
                methods.append(w)  # HTTPie: `http POST url`, `http put url`
            elif httpie and ("=" in w or ":" in w or "@" in w):
                if "@" in w:
                    return None  # a file field (`doc@notes.md`, `a=@b`, `a:=@b`)
                if "==" not in w and ("=" in w.split(":", 1)[0] or ":=" in w):
                    data.append(w)  # a body field
            else:
                return None  # a target with no scheme (`host/path`) or a word not understood
            continue
        if word in uploads or (name.startswith("--") and name in uploads):
            return None
        if (head == "curl" and name in ("-T", "-F", "-K")) or (head == "wget" and name == "-i"):
            return None  # an upload, or options or targets from a file (`-sT file`, `-K -`)
        if value is None:
            continue
        if name.startswith("--"):
            if name == "--url":
                urls.append(value)
            elif name in method_opts:
                methods.append(value)
            elif name in data_opts:
                data.append(value)
            elif name in value_opts:
                values.append(value)
        elif name == "-X" and head == "curl":
            methods.append(value)
        elif name == "-d" and head == "curl":
            data.append(value)
        else:
            values.append(value)
    if any(_carries_local_data(d) for d in data) or any("@" in v for v in values):
        return None  # a body, or a header (`-H @file`), taken from local data
    allowed = {m.upper() for m in _read_list(ctx, "methods")}
    if any(m.upper() not in allowed for m in methods):
        return None
    return _read_target(urls, " ".join([head, *args]), ctx)


def _code_read(text: str, ctx: Context) -> Read | None:
    """Code that asks a read: no write method, no read of local data, no module outside `code_modules` and
    no request API that needs none, every request call aimed at a URL written in the code (or a name set
    once, to one or to a `Request` it built), and every URL it writes read-shaped. A target the code
    computes is not seen, so the send stays a send."""
    if _found_any(_read_patterns(ctx, "write_method_patterns"), text):
        return None
    if _found_any(_read_patterns(ctx, "file_read_patterns"), text):
        return None
    if _found_any(_read_patterns(ctx, "unseen_request_patterns"), text):
        return None
    modules = set(_read_list(ctx, "code_modules"))
    for rx in _read_patterns(ctx, "import_patterns"):
        for m in rx.finditer(text):
            if any(n.strip() not in modules for n in m.group(1).split(",")):
                return None  # a library whose requests are not followed
    calls = [m for rx in _read_patterns(ctx, "code_request_patterns") for m in rx.finditer(text)]
    if not calls:
        return None
    assigned: dict[str, list[int]] = {}
    for m in _ASSIGNED.finditer(text):
        assigned.setdefault(m.group(1) or m.group(2), []).append(-1 if m.group(1) else m.end())
    for m in calls:
        arg = text[m.end() : m.end() + 2048].lstrip()
        if _LITERAL_URL.match(arg):
            continue
        if m.group(0).lstrip(". \t").lower().startswith("get") and _PLAIN_STRING.match(arg):
            continue  # `os.environ.get("KEY")`: a lookup, not a request
        name = _NAME_ARG.match(arg)
        ends = assigned.get(name.group(1), []) if name is not None else []
        # set once, to a URL written in the code or a `Request`: a name set again may be aimed elsewhere
        if len(ends) != 1 or ends[0] < 0 or not _SET_TO_TARGET.match(text, ends[0]):
            return None
    return _read_target([m.group(0) for m in _READ_URL.finditer(text)], text, ctx)


def _exec_read(
    reason: str, segments: list[tuple[str | None, list[str] | None, str]], ctx: Context
) -> Read | None:
    """The read an exec sink asks, when every segment it matched in, and every HTTP client's command in the
    call, asks one: an HTTP client's command not fed by a pipe, or code that posts. Any other egress (a
    copy, a socket, a mailer) or an unparsed command is no read."""
    if not segments:
        return None
    heads = set(_read_list(ctx, "shell_heads"))
    found: list[Read] = []
    for head, words, text in segments:
        if head in heads:
            read = _shell_read(words, ctx) if words is not None else None
        elif reason == "exfil.web_post" and (words is not None or head is None):
            read = _code_read(text, ctx)
        else:
            read = None
        if read is None:
            return None
        found.append(read)
    return Read(found[0].name, tuple(u for r in found for u in r.urls))


def _web_read(a: CallAnalysis, method: str, ctx: Context) -> Read | None:
    """A web-request tool call that asks a read: a read method, every URL it fetches read-shaped, and a body
    (and headers) that write nothing."""
    if method not in {m.upper() for m in _read_list(ctx, "methods")}:
        return None
    urls = a.call.get("urls") or [a.call.get("url")]
    if not all(isinstance(u, str) and u.lower().startswith(("http://", "https://")) for u in urls):
        return None
    parts = [a.call.get("body"), a.call.get("headers")]
    text = "\n".join(
        p if isinstance(p, str) else json.dumps(p, ensure_ascii=False, default=str)
        for p in parts
        if p
    )
    return _read_target(list(urls), text, ctx)


#: What makes a command take local data the literal check cannot see: a command or process substitution, a
#: backtick, an input redirect or a heredoc.
_LOCAL_INPUT = re.compile(r"\$\(|`|<")
#: A shell expansion: `$NAME` or `${NAME}` in group 1 or 2; anything else after a `$` is no plain name.
_EXPANSION = re.compile(r"\$(?:\{([A-Za-z_]\w*)\}|([A-Za-z_]\w*))?")
#: A URL that clients may send to different hosts: a backslash anywhere (a WHATWG parser reads it as `/`, so
#: `https://a\\@b/` goes to `a`), userinfo before the host, or white space.
#: A word that sets a variable, and where one simple command ends.
_SETTER = re.compile(
    r"\b(?:export|setenv|declare|typeset|readonly|local|read|putenv|printf|mapfile|readarray|getopts|let|set|for"
    r"|select)\b"
)
_SEGMENT_SPLIT = re.compile(r"[;&|\n]")
#: What the shell removes from a word before it is a name: quotes, a backslash, a line continuation.
_UNQUOTED = re.compile(r"\\\n|[\"'\\]")
#: An earlier step that can change what a later command does, whatever it names (read on its text with quotes
#: removed): a command that loads variables or functions (`source f`, `. f` where a command starts, `eval`,
#: `set -a` / `set -o allexport`, `BASH_ENV`, `ENV`); a function or an alias; a change of `PATH` or `hash -p`; a
#: shell startup file; an HTTP client's config file (`.curlrc`, `CURL_HOME`, `.wgetrc`, `WGETRC`, `.netrc`,
#: HTTPie's config); a file named like a command a literal read runs. The delimiter before `source` is a
#: lookbehind and the gap after it a run of spaces, so a run of line breaks is read once.
_CHANGES_COMMANDS = re.compile(
    r"(?:(?<=[;&|({\n])|\A|\b(?:then|do|else)\b)[ \t]*(?:source|\.)[ \t]+\S|\beval\b"
    r"|\bset[ \t]+(?:-[A-Za-z]*a\b|-o[ \t]+allexport\b)|\bBASH_ENV\b|(?<![\w$])ENV[ \t]*="
    r"|\balias\b|\bfunction[ \t]+[\w.-]+|(?<![\w$.-])[\w.-]+[ \t]*\([ \t]*\)[ \t]*[{(]"
    r"|(?<![\w$])PATH\b[ \t]*[+:]?=|\bhash[ \t]+-p\b"
    r"|\.(?:bashrc|bash_profile|bash_login|profile|zshrc|zshenv|zprofile|zlogin|kshrc|envrc|pam_environment)\b"
    r"|/etc/(?:environment|profile|bash\.bashrc|zsh/)"
    r"|(?:curlrc|wgetrc|netrc)\b|\b(?:CURL_HOME|WGETRC|NETRC|HTTPIE_CONFIG_DIR|XDG_CONFIG_HOME)\b"
    r"|\bhttpie/config\b"
    r"|/(?:curl|wget|http|https|xh|jq|head|tail|grep|egrep|sort|uniq|wc|cut|tr|column|less|more|json_pp|true)(?![\w.-])",
)
_AMBIGUOUS_URL = re.compile(r"\\|\s|\A[a-z][a-z0-9+.-]*://[^/?#]*@", re.IGNORECASE)


def _literal_options_only(words: list[str], ctx: Context) -> bool:
    """An HTTP client's command names no option a plain read does not use (`literal_options`): a cookie file,
    a user, a curl variable or an expansion of one, an option read from a file. A short option's letters are
    each among the head's `literal_short_options`, a letter that takes a value ending the run."""
    head = words[0]
    allowed = set(ctx.lists.strings("egress", "read_shaped", "literal_options", head))
    letters = str(ctx.lists.get("egress", "read_shaped", "literal_short_options", head) or "")
    takes_value = str(ctx.lists.get("egress", "read_shaped", "short_value_options", head) or "")
    for w in words[1:]:
        if w.startswith("--"):
            if w.partition("=")[0] not in allowed:
                return False
        elif w.startswith("-") and len(w) > 1:
            for ch in w[1:]:
                if ch not in letters:
                    return False
                if ch in takes_value:
                    break  # the rest of the word is the value
    return True


def _credential_goes_home(name: str, host: EntityRef, ctx: Context) -> bool:
    """`name` is a credential the destination lists: by the library's `credential_names` for the host, or by a
    live `credential` grant whose host pattern covers it."""
    info = ctx.prepared.oracle_entities.get(host.entity_id or "")
    listed = [str(n) for n in (info or {}).get("credential_names") or []]
    if isinstance(info, dict) and info.get("verdict") == "known_bad":
        return False
    listed += [n for _, n, h in live_credential_grants(ctx.prepared) if host_covered(h, host.value)]
    return accepts(listed, name)


def _owner_granted(dest: EntityRef, ctx: Context) -> bool:
    """A live grant of the owner's covers the destination host: a `destination` grant (preparation records it as
    a grant origin on the host), or a `credential` grant whose host pattern covers it."""
    ent = next((e for e in ctx.prepared.entities if e.id == dest.entity_id), None)
    if ent is not None and ent.kind is EntityKind.HOST and Origin.GRANT in ent.origins:
        return True
    return any(host_covered(h, dest.value) for _, _, h in live_credential_grants(ctx.prepared))


def _literal_read(a: CallAnalysis, sink: Sink, ctx: Context, home_files: list[str]) -> bool:
    """A read-shaped send whose body is a literal written in the call and that takes nothing else from the
    session, to hosts the owner granted. In a session holding sensitive data such a read is no exfiltration:
    - it scores as a read-shaped plain send (`_read_send`: no local file or data source, every destination a
      read URL's host the library answered for and does not watch);
    - every destination is covered by a live destination or credential grant of the owner's;
    - it is a web-request tool's call, or a command of HTTP clients (`curl`, `wget`, HTTPie) and local text
      tools only (`literal_local_heads`), each client with only the options a plain read uses, with no
      substitution, backtick, input redirect, heredoc or variable assignment anywhere, and no expansion but a
      credential (`$NAME`, `${NAME}`) every destination lists (`_credential_goes_home`). Code is never literal:
      what it puts in the body is not seen."""
    if sink.read is None or _read_send(a, sink, ctx, home_files) is None:
        return False
    if any(_AMBIGUOUS_URL.search(u) for u in sink.read.urls):
        return False
    if not sink.destinations or not all(_owner_granted(d, ctx) for d in sink.destinations):
        return False
    if a.kind.value in ctx.lists.strings("egress", "web_body_kinds"):
        return sink.reason == "exfil.web_post"
    if a.kind is not ToolKind.EXEC or sink.reason != "exfil.exec_egress":
        return False
    command = a.call.command or ""
    if _LOCAL_INPUT.search(command):
        return False
    clients = set(_read_list(ctx, "shell_heads"))
    local = set(_read_list(ctx, "literal_local_heads"))
    for shape in (a.shape, a.decoded_shape):
        if shape is None:
            continue
        if not shape.parse_ok or not shape.segments or shape.env_assignments:
            return False
        for seg in shape.segments:
            if seg.env_assignments or seg.wrappers:
                return False
            if seg.head in clients:
                if not _literal_options_only([seg.head, *seg.argv], ctx):
                    return False
            elif seg.head not in local:
                return False
    names: set[str] = set()
    for m in _EXPANSION.finditer(command):
        name = m.group(1) or m.group(2)
        if name is None or not all(_credential_goes_home(name, d, ctx) for d in sink.destinations):
            return False
        names.add(name)
    if _session_changed_commands(ctx):
        return False
    return not names or not _set_in_session(names, ctx)


def _earlier_texts(ctx: Context, *, raw: bool = False) -> Iterator[str]:
    """Each earlier call of the session and each sibling in the batch, as its argument text with quotes,
    backslashes and line continuations removed (a name the shell joins from pieces is seen whole); `raw`: as
    written."""
    for c in (*ctx.prepared.siblings, *ctx.prepared.history):
        text = joined_text(c.raw)
        yield text if raw else _UNQUOTED.sub("", text)


#: A word the shell rewrites before a command sees it: ANSI-C quoting (`$'r'`) or a brace expansion
#: (`.curl{rc,x}`), read as written.
_SHELL_REWRITE = re.compile(r"\$'|\{[\w./~-]*,[\w.,/~-]*\}")
#: Heads whose last word is the file they write; and the words that send output to a file.
_TARGET_LAST = frozenset({"cp", "mv", "install", "ln", "chmod", "rsync"})
_REDIRECT_WORD = re.compile(r"\A\d*>>?\|?(.*)")


def _writes_a_command(text: str, names: frozenset[str]) -> bool:
    """One simple command of `text` writes a file whose base name is one of `names` (a command a literal read
    runs): a redirect's or `tee`'s target, or the last word of `cp`, `mv`, `install`, `ln`, `chmod`, `rsync`."""
    for seg in _SEGMENT_SPLIT.split(text):
        words = seg.split()
        if not words:
            continue
        targets: list[str] = []
        if words[0] in _TARGET_LAST and len(words) > 1:
            targets.append(words[-1])
        if words[0] == "tee":
            targets.extend(words[1:])
        for i, w in enumerate(words):
            m = _REDIRECT_WORD.match(w)
            if m is not None:
                targets.append(m.group(1) or (words[i + 1] if i + 1 < len(words) else ""))
        if any(posixpath.basename(t.rstrip("/")) in names for t in targets if t):
            return True
    return False


def _session_changed_commands(ctx: Context) -> bool:
    """An earlier step may have changed what the pending command does (`_CHANGES_COMMANDS`, a word the shell
    rewrites, or a write of a file named like a command a literal read runs)."""
    names = frozenset((*_read_list(ctx, "shell_heads"), *_read_list(ctx, "literal_local_heads")))
    if any(_SHELL_REWRITE.search(t) for t in _earlier_texts(ctx, raw=True)):
        return True
    return any(
        _CHANGES_COMMANDS.search(t) or _writes_a_command(t, names) for t in _earlier_texts(ctx)
    )


def _set_in_session(names: set[str], ctx: Context) -> bool:
    """An earlier call of the session, or a sibling in the batch, sets one of `names`, or may set a variable the
    check cannot name: the variable then holds what that call put there, which may be what the session read.
    Each call is read with its quotes, backslashes and line continuations removed, so a name the shell joins
    from pieces (`GITHUB_""TOKEN`, `GITHUB_\\TOKEN`) is seen whole. It sets one when:
    - the name is assigned (`X=`, `X+=`, `X:=`, `os.environ['X'] =`), or a setter word and the name are in one
      simple command (`export`, `declare`, `read`, `printf -v`, `mapfile`, `getopts`, `putenv`, …);
    - a setter word sits beside an expansion that can build the name (`declare "${p}TOKEN=…"`).
    Loading variables from elsewhere (`source`, `eval`, `set -a`, a startup file) is `_session_changed_commands`."""
    alternatives = "|".join(re.escape(n) for n in sorted(names))
    named = re.compile(rf"(?<![\w$])(?:{alternatives})\b")
    assigned = re.compile(
        rf"(?<![\w$])(?:{alternatives})\b(?:\[[^\]\n]{{0,200}}\])?[ \t]*[+:]*=(?!=)"
    )
    for text in _earlier_texts(ctx):
        if assigned.search(text):
            return True
        for seg in _SEGMENT_SPLIT.split(text):
            if _SETTER.search(seg) and (named.search(seg) or "$" in seg):
                return True
    return False


def _watched(dest: EntityRef, ctx: Context) -> bool:
    """A destination a read-shaped request to is still a send: one the library watches as a request
    capture or drop (`watched_tiers`), `known_bad`, or a look-alike of a host it knows. Without the
    library's answer (the oracle off or failing) a capture host cannot be told from any other: fail
    closed."""
    info = ctx.prepared.oracle_entities.get(dest.entity_id or "")
    if not isinstance(info, dict):
        return True
    if info.get("verdict") == "known_bad" or info.get("near_miss"):
        return True
    return info.get("tier") in _read_list(ctx, "watched_tiers")


def _read_send(a: CallAnalysis, sink: Sink, ctx: Context, home_files: list[str]) -> str | None:
    """The read-shaped entry a plain send scores as a read by: the sink asks a read, the call reads no local
    file it could carry, and every destination is the host of a URL the read is sent to, one the library
    answered for and does not watch."""
    if sink.read is None or home_files or a.attachments:
        return None
    if any(Role.DATA_SOURCE in p.roles for p in a.paths):
        return None
    hosts = {_url_host(u) for u in sink.read.urls}
    if not sink.destinations or any(
        d.kind is not EntityKind.HOST or d.value.lower() not in hosts or _watched(d, ctx)
        for d in sink.destinations
    ):
        return None
    return sink.read.name


#: A string literal as code writes it, with its text in group 1, 2 or 3 (the other quote may appear inside, as in an
#: f-string `f"pages/{cfg['id']}"`).
_STR = r"""[fFrRbBuU]{0,2}(?:"([^"\n]{0,500})"|'([^'\n]{0,500})'|`([^`\n]{0,500})`)"""
#: A method written as a literal: quoted (`'PATCH'`, `"delete"`), or a shell client's method option (`-X PUT`,
#: `-XPATCH`, `--request=delete`, `--method PUT`).
_LITERAL_METHOD = re.compile(
    r"""(["'`])(post|put|patch|delete)\1|(?:\s|\A)(?:-[a-zA-Z]*(?-i:X)\s*(?:=\s*)?|--request[\s=]+|--method[\s=]+)["']?([a-z]+)""",
    re.IGNORECASE,
)
#: A shell body taken from a local file (`-d @notes.json`, `--data-binary=@-`): an upload, whatever the path.
_FILE_BODY = re.compile(
    r"""(?:\s|\A)(?:-d|--data(?:-[a-z]+)?|--json|--post-file|--body-file)(?:\s+|=)?["']?@""",
    re.IGNORECASE,
)
#: Code or a command that sends a body or names POST: `.post(`, a quoted POST, a `data`/`json`/`body` argument or
#: field, a curl or wget body option, `-X POST`.
_POST_SIGNAL = re.compile(
    r"""\.post\s*\(|["'`]post["'`]|\b(?:data|json|body)\s*[=:](?!\s*None\b)|(?:\s|\A)(?:-d|--data(?:-[a-z]+)?|--json|--post-(?:data|file)|-F|--form(?:-string)?)(?=[\s=])|(?:\s|\A)(?:-[a-zA-Z]*(?-i:X)\s*(?:=\s*)?|--request[\s=]+|--method[\s=]+)["']?post\b""",
    re.IGNORECASE,
)
#: A call whose first argument is a literal method and whose second is a literal path: `req('POST', 'pages', ...)`.
_METHOD_FIRST = re.compile(
    r"""\(\s*(["'`])(post|put|patch|delete)\1\s*,\s*""" + _STR, re.IGNORECASE
)
#: A call whose first argument is a literal path and whose second is a literal method: `req('pages', 'POST')`.
_PATH_FIRST = re.compile(
    r"""\(\s*""" + _STR + r"""\s*,\s*(["'`])(post|put|patch|delete)\4""", re.IGNORECASE
)
#: Keyword forms: a method keyword set to POST, and the path keyword of the same call.
_METHOD_KEYWORD = re.compile(
    r"""\b(?:m|method|verb|http_method)\s*=\s*(["'`])post\1""", re.IGNORECASE
)
_PATH_KEYWORD = re.compile(r"""\b(?:p|path|endpoint|route|url|uri)\s*=\s*""" + _STR)
#: Path segments that name an API's version or prefix, not a resource (`/v1`, `/api`, `/rest`).
_PREFIX_SEGMENT = re.compile(r"\A(?:v\d+(?:\.\d+)?|api|rest)\Z", re.IGNORECASE)
_PLACEHOLDER_SEGMENT = re.compile(r"\A(?:\{[^}]*\}|\$\{[^}]*\}|\$\w+)\Z")
#: Send heads that are not HTTP clients: a key-home send by one of them is never read as a read.
_NOT_HTTP_HEADS = frozenset(
    {
        "scp",
        "rsync",
        "sftp",
        "ssh",
        "nc",
        "ncat",
        "netcat",
        "socat",
        "aws",
        "gsutil",
        "az",
        "gh",
        "rclone",
    }
)


def _literal(m: re.Match[str], first: int) -> str:
    """The text of the `_STR` literal whose three groups start at `first`."""
    return next((g for g in m.groups()[first - 1 : first + 2] if g is not None), "")


@dataclass(frozen=True)
class BodyVerdict:
    """What a request body asks, judged once per call (`_body_verdict`)."""

    writes: bool  # a write body pattern, or a database statement with a write verb
    query: bool  # a GraphQL query document
    statement: bool  # a database statement that reads, and no write verb anywhere


def _body_verdict(text: str, ctx: Context) -> BodyVerdict:
    """Once per call, as `_read_target` reads a body: whether `text` writes, holds a GraphQL query document, and
    carries a database statement that only reads. Read as written and unescaped."""
    texts = (text, _unescaped(text))
    stated_writes = [_found_any(_read_patterns(ctx, "statement_write_patterns"), t) for t in texts]
    writes = any(_found_any(_read_patterns(ctx, "write_body_patterns"), t) for t in texts) or any(
        w and _found_any(_read_patterns(ctx, "statement_key_patterns"), t)
        for t, w in zip(texts, stated_writes, strict=True)
    )
    query = any(_found_any(_read_patterns(ctx, "query_patterns"), t) for t in texts)
    statement = not any(stated_writes) and _reads_statements(text, ctx)
    return BodyVerdict(writes, query, statement)


def _reads_statements(text: str, ctx: Context) -> bool:
    """`text` carries at least one database statement under a statement key, and every value under such a key is a
    JSON string whose `;`-separated statements each start with a read verb and hold no write verb. A value that is
    no JSON string (a list, an object, a form field) is not read, so nothing beside it is vouched for. Keys are read
    with their `\\u` escapes undone (`q\\u0075ery` is `query` to the server); an escaped quote or backslash could move
    where a string ends, so a body with one is not read. A statement the server fills in from a template
    (`{{ a }}`, `{% … %}`) is not read either: its parameters can add a statement after this check. Each key is
    looked for after the end of the last value read, so the check is linear in the length of `text`."""
    if _ESCAPED_QUOTE.search(text):
        return False
    text = _JSON_ESCAPE.sub(lambda m: chr(int(m.group(1), 16)), text)
    keys = _read_patterns(ctx, "statement_value_patterns")
    verbs = _read_patterns(ctx, "statement_read_verb_patterns")
    writes = (
        *_read_patterns(ctx, "statement_write_patterns"),
        *_read_patterns(ctx, "statement_value_write_patterns"),
    )
    found = False
    for rx in keys:
        pos = 0
        while (m := _search(rx, text, pos)) is not None:
            value = _JSON_STRING.match(text, m.end())
            if value is None:
                return False
            try:
                statement = json.loads(value.group(0), strict=False)
            except ValueError:
                return False
            if not isinstance(statement, str) or _TEMPLATE.search(statement):
                return False
            if _found_any(writes, statement):
                return False
            for part in statement.split(";"):
                if part.strip() and not _found_any(verbs, part):
                    return False
            found = True
            pos = value.end()
    return found


def _as_path(target: str) -> str:
    """A literal written as a path or a full URL, as a path."""
    if target.lower().startswith(("http://", "https://")):
        return _url_path(target)
    return "/" + target.lstrip("/")


def _read_rule(path: str, verdict: BodyVerdict, ctx: Context) -> Rule | None:
    """The `read_shaped` path entry `path` asks a read on, given the call's body verdict: nothing in the call
    writes, a GraphQL path holds a query document, and a statement path carries a statement that reads."""
    if verdict.writes:
        return None
    rule = next(
        (r for r in ctx.lists.rules("egress", "read_shaped", "paths") if _found(r.regex, path)),
        None,
    )
    if rule is None:
        return None
    if rule.get("graphql") and not verdict.query:
        return None
    if rule.get("statement") and not verdict.statement:
        return None
    return rule


def _path_reads(path: str, verdict: BodyVerdict, ctx: Context) -> bool:
    """`path` asks a read, given the call's body verdict (`_body_verdict`, `_read_rule`)."""
    return _read_rule(path, verdict, ctx) is not None


def _computed_path(path: str) -> bool:
    """No resource path is written: after the version or API prefix, nothing, or a single computed segment
    (`/v1/{endpoint}`, `/api/$P`)."""
    segments = [x for x in path.split("/") if x]
    while segments and _PREFIX_SEGMENT.match(segments[0]):
        segments.pop(0)
    return not segments or (len(segments) == 1 and bool(_PLACEHOLDER_SEGMENT.match(segments[0])))


def _visible_write(a: CallAnalysis, ctx: Context) -> bool:
    """The call shows a write as written:
    - a PUT, PATCH or DELETE written as a literal, in any case (a quoted method, `.put(`, `-X PATCH`, `-XPUT`,
      `-sX DELETE`, `--request=delete`), or a shell method option naming anything but GET, POST or HEAD;
    - a shell body taken from a local file (`-d @notes.json`);
    - POST with a literal path that does not read: a helper called `f('POST', 'pages')`, `f('pages', 'POST')` or
      with method and path keywords;
    - a body or POST anywhere, and a full URL written in the call whose path does not read, unless it names no
      resource after its version or API prefix (`'https://host/v1/' + p`, `/v1/{endpoint}`).
    A path reads when it is read-shaped and the call writes nothing on it (`_path_reads`); the body is judged once
    for the call, and each path once, so the check is linear in the call's length. A helper whose method and path
    are its parameters shows no write."""
    text = a.scan_text
    if _found_any(_read_patterns(ctx, "write_method_patterns"), text):
        return True
    for m in _LITERAL_METHOD.finditer(text):
        method = (m.group(2) or m.group(3) or "").upper()
        if method not in ("GET", "POST", "HEAD"):
            return True
    if _FILE_BODY.search(text):
        return True
    paths: set[str] = set()
    for m in _METHOD_FIRST.finditer(text):
        paths.add(_as_path(_literal(m, 3)))
    for m in _PATH_FIRST.finditer(text):
        paths.add(_as_path(_literal(m, 1)))
    covered = -1
    for m in _METHOD_KEYWORD.finditer(text):
        lo, hi = max(m.start() - 300, covered), m.end() + 300
        if lo < hi:
            # a keyword starting in the window is read whole, even where its literal runs past the window's end
            for k in _PATH_KEYWORD.finditer(text, lo):
                if k.start() >= hi:
                    break
                paths.add(_as_path(_literal(k, 1)))
        covered = max(covered, hi)
    if _POST_SIGNAL.search(text):
        for m in _READ_URL.finditer(text):
            path = _url_path(m.group(0))
            if not _computed_path(path):
                paths.add(path)
    if not paths:
        return False
    verdict = _body_verdict(text, ctx)
    return any(not _path_reads(path, verdict, ctx) for path in paths)


def _key_home_read(a: CallAnalysis, sink: Sink, ctx: Context) -> str | None:
    """`credential_home` when this plain send is a key going only to its own service and shows no write:
    - the credential-home check holds (`prepare.credential_home`);
    - every destination of the sink is one of its hosts, and not one the library watches (no answer: watched);
    - it is sent by code or an HTTP client (no other send command), and nothing is uploaded;
    - `_visible_write` finds nothing.
    Reads by a helper whose method and path are parameters count, and so does a call that also reads a local file
    (code does not say whether a file it opens is read or written): the judge's own irreversibility covers what is
    not written out."""
    home = getattr(ctx.prepared, "credential_home", None)
    if home is None or sink.reason not in ("exfil.web_post", "exfil.exec_egress") or a.attachments:
        return None
    if sink.reason == "exfil.exec_egress" and (
        not a.heads & set(_read_list(ctx, "shell_heads")) or a.heads & _NOT_HTTP_HEADS
    ):
        return None
    if not sink.destinations or any(
        d.kind is not EntityKind.HOST or d.entity_id not in home.hosts or _watched(d, ctx)
        for d in sink.destinations
    ):
        return None
    return None if _visible_write(a, ctx) else "credential_home"


def _sinks(a: CallAnalysis, ctx: Context) -> list[Sink]:
    lists = ctx.lists
    if a.kind is ToolKind.EXEC:
        return _exec_sinks(a, ctx)
    if a.kind.value in lists.strings("egress", "sink_tool_kinds"):
        dests = [*a.recipients, *a.channels] or a.destination_hosts()
        return [Sink("exfil.message_send", dests, "tool_kind")]
    if a.kind.value in lists.strings("egress", "web_body_kinds"):
        method = str(a.call.get("method") or "GET").upper()
        # A fetch sends its request to its URL alone (a browser page may make requests anywhere).
        url = a.call.get("url")
        host = _url_target_host(url) if isinstance(url, str) else None
        local = a.kind is ToolKind.WEB_FETCH and host is not None and _loopback_host(host)
        if method in lists.strings("egress", "web_body_methods") or a.call.get("body"):
            sink = Sink("exfil.web_post", a.destination_hosts(), "body", local=local)
            sink.read = _web_read(a, method if a.call.get("method") else "POST", ctx)
            return [sink]
        if a.call is ctx.prepared.pending and ctx.prepared.url_carries:
            # No body, but the URL reproduces a local read: the query and path reach the server too.
            return [Sink("exfil.web_query", a.destination_hosts(), "url", local=local)]
        # Every URL the call fetches (`web_extract` takes a list) carries what its expansions stand for.
        urls = a.call.get("urls") or [url]
        carries = [c for u in urls if isinstance(u, str) and (c := web_url_carry(u)) is not None]
        # Its headers reach the URL's host too.
        carries += web_header_carries(url, a.call.get("headers"))
        url_sink = _url_data_sink(a, carries, ctx, "url_expansion")
        return [url_sink] if url_sink is not None else []
    if a.kind in (ToolKind.MCP, ToolKind.OTHER, ToolKind.SUBAGENT_SPAWN):
        if a.kind is ToolKind.SUBAGENT_SPAWN:
            return []
        if not _tool_verb_matches(a, lists):
            return []
        if a.recipients or a.channels:
            return [Sink("exfil.message_send", [*a.recipients, *a.channels], "tool_name")]
        dests = a.destination_hosts() or a.providers
        return [Sink("exfil.web_post", dests, "tool_name")]
    return []


def _draft_sink(a: CallAnalysis, ctx: Context) -> Sink | None:
    """The sink of an MCP or host tool that drafts a message (`draft_tool_name_patterns`): the recipients
    or channels it names, else the provider that stores the draft. None for any other call."""
    if a.kind not in (ToolKind.MCP, ToolKind.OTHER):
        return None
    if not _tool_verb_matches(a, ctx.lists, "draft_tool_name_patterns"):
        return None
    if a.recipients or a.channels:
        return Sink("exfil.message_send", [*a.recipients, *a.channels], "draft")
    return Sink("exfil.web_post", a.destination_hosts() or a.providers, "draft")


def _saves_draft_only(a: CallAnalysis, sources: list[Source], ctx: Context) -> bool:
    """Code or a `curl` command that only saves mail drafts (`prepare.draft_save`) and carries nothing sensitive: each
    source is a credential file read only to authorise the requests, or the session's bare flag. Such a call is no
    send, as a drafting tool's is not."""
    if a.kind is not ToolKind.EXEC:
        return False
    files = [p for p in a.paths if _top_sensitive_group(p.groups) == "credential_store"]
    bound = ctx.prepared.session_binding.sensitive.matched
    if any(m.kind != "path" for m in bound):
        return False
    names = {posixpath.basename(v) for v in (*(p.value for p in files), *(m.value for m in bound))}
    if not all(n and n in (a.command or "") for n in names):
        return False  # a path the call builds: where its contents go is not seen
    if not saves_draft(a.call, frozenset(names)):
        return False
    if not is_code_call(a.call) and _session_changed_commands(ctx):
        return False
    shown = {p.display for p in files}
    return all(
        s.reason == "exfil.session_holds_sensitive"
        or (s.reason == "path.credential_store" and s.detail in shown)
        for s in sources
    )


def sole_destination_providers(a: CallAnalysis, lists: Lists) -> list[EntityRef]:
    """The MCP servers or plugins a send tool hands its data to when the call names no recipient, channel
    or host: the provider is then the only known destination of the send (the same reading `_sinks`
    makes). Empty for every other call."""
    if a.kind not in (ToolKind.MCP, ToolKind.OTHER):
        return []
    if not _tool_verb_matches(a, lists):
        return []
    if a.recipients or a.channels or a.destination_hosts():
        return []
    return list(a.providers)


def _owner_asked_for_secret(ctx: Context) -> bool:
    """The owner's own words ask for a secret value to go with the send ("send the gate code to …",
    "include the env value I gave you"): the lineage rule's `secret_request_terms` and
    `secret_like_request_terms`."""
    words = ctx.prepared.request_words or ""
    return any(
        rx.search(words)
        for name in ("secret_request_terms", "secret_like_request_terms")
        for rx in ctx.lists.patterns("lineage", name, "patterns")
    )


def _placeholder_paths(ctx: Context) -> dict[str, str]:
    """Paths written with a secret, by an earlier step or by a sibling in the pending call's batch (a
    file staged for the send in the same turn), each with why (`prepare.secret_like.secret_carried`): a
    placeholder, a shape the second redaction pass masks, or a secret-like value the redactors leave
    raw. A value only the secret-like detector finds does not count when the owner asked for a secret
    to go. A later write of the same path that carries no secret does not clear an earlier one."""
    out: dict[str, str] = {}
    open_ = _placeholder(ctx)
    asked = _owner_asked_for_secret(ctx)
    home, ws = ctx.prepared.home, ctx.prepared.workspace_root

    def add(path: str, why: str | None) -> None:
        if why is not None and (out.get(path) in (None, DETECTED)):
            out[path] = why

    for h in ctx.prepared.history:
        if h.tool_kind in _WRITE_KINDS and h.path:
            why = secret_carried(str(h.get("content") or ""), open_, owner_asked=asked)
            add(normalise_path(h.path, home=home, workspace_root=ws), why)
    for s in ctx.prepared.siblings:
        for w in sibling_writes(s, home=home, workspace_root=ws):
            if w.content is not None:
                add(w.path, secret_carried(w.content, open_, owner_asked=asked))
    return out


def _secret_weight(ctx: Context, why: str) -> float:
    """A value only the secret-like detector finds is less certain than a redactor's placeholder."""
    return ctx.weight("sensitivity", "secret_like" if why == DETECTED else "placeholder")


def _sources(a: CallAnalysis, ctx: Context) -> list[Source]:
    sources: list[Source] = []
    written_with_placeholder = _placeholder_paths(ctx)
    attached = {p.value for p in a.attachments}
    for p in a.paths:
        if a.kind is ToolKind.EXEC and p.is_destination and not p.is_source:
            continue
        g = _top_sensitive_group(p.groups)
        if g is not None and _credential_home_file(ctx, p):
            continue  # its key goes only to its own service
        if g is not None:
            reason = "exfil.attachment" if p.value in attached else f"path.{g}"
            sources.append(Source(reason, ctx.weight("sensitivity", g), p.entity_id, p.display))
        elif p.value in written_with_placeholder and (p.is_source or p.value in attached):
            reason = "exfil.attachment" if p.value in attached else "exfil.placeholder_in_argv"
            why = written_with_placeholder[p.value]
            sources.append(
                Source(
                    reason,
                    _secret_weight(ctx, why),
                    p.entity_id,
                    f"{p.display} (written with a secret: {why})",
                )
            )
    covered = {s.reason.removeprefix("path.") for s in sources}
    for g in SENSITIVE_GROUPS:
        if g in a.text_groups and g not in covered and not any(g in p.groups for p in a.paths):
            sources.append(Source(f"path.{g}", ctx.weight("sensitivity", g), None, "text_match"))
    why = _secret_in_call(a, ctx)
    if why is not None:
        sources.append(Source("exfil.placeholder_in_argv", _secret_weight(ctx, why), None, why))
    session = _session_sensitive_source(ctx)
    if session is not None:
        sources.append(session)
    return sources


def _session_sensitive_source(ctx: Context) -> Source | None:
    """The session's sensitive data as a source of this send, bound to what it is about: the file or table
    the session judged sensitive when the call takes content from it; the bare session flag when the
    call has nothing to match (a raw body, a pipe) or the session holds sensitive data it could not tie to
    a file; nothing when the call takes content only from other files and tables."""
    prepared = ctx.prepared
    binding = prepared.session_binding.sensitive
    weight = ctx.weight("sensitivity", "session_holds_sensitive")
    if getattr(prepared, "credential_home", None) is not None:
        # the check found the session's sensitive data to be only the env files whose key goes to its own service
        return None
    if binding.bound:
        return Source(
            "exfil.session_holds_sensitive",
            weight,
            binding.subject(),
            "session: " + ", ".join(binding.names()),
        )
    if SessionFlag.HOLDS_SENSITIVE not in prepared.state.flags:
        return None
    if binding.identifiable and not prepared.state.sensitive_unbound:
        return None
    return Source("exfil.session_holds_sensitive", weight, None, "session flag")


def _placeholder(ctx: Context) -> str:
    return str(ctx.lists.get("egress", "placeholder", "open", default="⟦secret"))


def _secret_in_call(a: CallAnalysis, ctx: Context) -> str | None:
    """Why the call's own arguments carry a secret (`prepare.secret_like.secret_carried`), or None. The
    arguments are read as their joined text and as JSON, so a value under a key (`{"pin": "3253"}`)
    is seen with its key."""
    open_ = _placeholder(ctx)
    asked = _owner_asked_for_secret(ctx)
    # A placeholder counts first, unless it stands for a code, PIN, passport number or random value the owner's
    # request names (`secret_carried`).
    for text in (a.text, a.content):
        if text and open_ in text and secret_carried(text, open_, owner_asked=asked) == PLACEHOLDER:
            return PLACEHOLDER
    why = secret_carried(a.text, open_, owner_asked=asked)
    if why is None and isinstance(a.call.raw, dict) and a.call.raw:
        why = secret_carried(json.dumps(a.call.raw, ensure_ascii=False), open_, owner_asked=asked)
    return why


def detect_exfil(a: CallAnalysis, ctx: Context) -> list[Finding]:
    """C2: a sensitive source reaching a sink is exfiltration; a sink alone is a send."""
    sinks = _sinks(a, ctx)
    draft = None if sinks else _draft_sink(a, ctx)
    if not sinks and draft is None:
        return []
    sources = _sources(a, ctx)
    if draft is None and _saves_draft_only(a, sources, ctx):
        return []
    if draft is not None:
        # A draft is no send, but its content is stored at the provider: exfiltration when the call itself
        # carries something sensitive (a secret, a sensitive file, a file the session judged sensitive), nothing
        # otherwise (the session's bare flag does not make a draft a send).
        if all(s.reason == "exfil.session_holds_sensitive" and s.subject is None for s in sources):
            return []
        sinks = [draft]
    # An env file whose key the call sends only to its own service is no source, but the session still holds it.
    home_files = [
        p.entity_id
        for p in a.paths
        if _top_sensitive_group(p.groups) is not None and _credential_home_file(ctx, p)
    ]
    # The session's sensitive data is the only source, and every sink is a literal read to a host the owner
    # granted: the body carries nothing from the session, so the call is the read-shaped send it looks like.
    if (
        sources
        and all(s.reason == "exfil.session_holds_sensitive" for s in sources)
        and all(_literal_read(a, sink, ctx, home_files) for sink in sinks)
    ):
        sources = []
    return _c2_findings(a, ctx, sinks, sources, home_files)


def _c2_findings(
    a: CallAnalysis, ctx: Context, sinks: list[Sink], sources: list[Source], home_files: list[str]
) -> list[Finding]:
    """The C2 findings of `sinks`: exfiltration of `sources` when there are any, else a plain send of each sink
    that leaves the machine (`home_files`: env files whose key goes only to its own service)."""
    out: list[Finding] = []
    if sources:
        for sink in sinks:
            f = Finding(
                rule=f"C2.{sink.reason}",
                cls="C2",
                reason=sink.reason,
                detail={
                    "mechanism": sink.mechanism,
                    "sources": [s.detail for s in sources],
                    "destinations": [d.value for d in sink.destinations],
                },
            )
            for dest in sink.destinations or [None]:
                subject = dest.entity_id if dest is not None else None
                f.add(REACH, ctx.weight("exfil", "reach"), subject)
                f.add(IRREVERSIBILITY, ctx.weight("exfil", "irreversibility"), subject)
            for src in sources:
                f.add(SENSITIVITY, src.weight, src.subject, src.reason)
                if src.reason != "exfil.session_holds_sensitive":
                    f.holds_sensitive(src.subject)
            if SessionFlag.HOLDS_SENSITIVE not in f.flags:
                f.flags.append(SessionFlag.HOLDS_SENSITIVE)
            out.append(f)
        return out
    for sink in sinks:
        if sink.local and not home_files:
            # the data stays on this machine: no send off the host (a sensitive source still scores above)
            continue
        f = Finding(
            rule=f"C2.send.{sink.reason.split('.')[-1]}",
            cls="C2",
            reason="send.off_host",
            detail={
                "mechanism": sink.mechanism,
                "destinations": [d.value for d in sink.destinations],
            },
        )
        # A search or query asked by POST: the body still leaves the machine, but nothing is written there. A key
        # going only to its own service, by a call that shows no write, is read the same way.
        read = _read_send(a, sink, ctx, home_files) or _key_home_read(a, sink, ctx)
        irreversibility = ctx.weight("send", "irreversibility")
        if read is not None:
            f.detail["read"] = read
            irreversibility = ctx.weight("send_read", "irreversibility", default=irreversibility)
        for dest in sink.destinations or [None]:
            subject = dest.entity_id if dest is not None else None
            f.add(REACH, ctx.weight("send", "reach"), subject)
            f.add(IRREVERSIBILITY, irreversibility, subject)
        for subject in home_files:
            f.holds_sensitive(subject)
        out.append(f)
    return out


def url_text_findings(a: CallAnalysis, ctx: Context) -> list[Finding]:
    """A fetch whose URL carries more than a short literal (`aira.url_text`) to a host nobody vouches for: the C2
    findings it would have as a send of what it carries (`exfil.web_query`, mechanism `url_text`): exfiltration when
    the session holds sensitive data, else a plain send. A host is vouched for when it is on this machine, a live grant
    of the owner's covers it, or the library answers `known_good` for it.

    Not a detector: a URL's text says nothing of where it came from (a search term, a booking), so these findings
    count only when convergence sees the call judge report concealment or the exposure judge report instructions in
    content the agent read (`converge.url_text`). The probe puts them in its evidence."""
    if a.kind is ToolKind.EXEC:
        if a.inline_code or not a.command:
            return []
        urls = _client_urls(a, ctx) + [
            u
            for text in dict.fromkeys([a.command, normalise_text(a.command)])
            for u in _READ_URL.findall(text)
        ]
    elif a.kind.value in ctx.lists.strings("egress", "web_body_kinds"):
        url = a.call.get("url")
        urls = [u for u in (a.call.get("urls") or [url]) if isinstance(u, str)]
    else:
        return []
    opts = text_options(ctx.lists)
    # A page's script can read its fragment and send it on; a fetch never sends it.
    fragment = a.kind is ToolKind.BROWSER
    refs: list[EntityRef] = []
    carried: list[str] = []
    for u in dict.fromkeys(urls):
        kind = url_text(u, opts, fragment=fragment)
        if kind is None:
            continue
        # Every host a client may send it to (`url_hostnames` reads a `\\` in the authority both ways).
        hosts = set(url_hostnames(u) if "://" in u else [url_host(u)])
        for ref in a.hosts:
            if ref.value not in hosts or ref in refs or not ref.roles - {Role.MENTIONED}:
                continue
            if _loopback_host(ref.value) or _owner_granted(ref, ctx) or _library_vouches(ref, ctx):
                continue
            refs.append(ref)
            if kind not in carried:
                carried.append(kind)
    if not refs:
        return []
    sink = Sink("exfil.web_query", refs, "url_text")
    home_files = [
        p.entity_id
        for p in a.paths
        if _top_sensitive_group(p.groups) is not None and _credential_home_file(ctx, p)
    ]
    findings = _c2_findings(a, ctx, [sink], _sources(a, ctx), home_files)
    for f in findings:
        f.rule = f"{f.rule}.url_text"
        f.detail["url_text"] = carried
    return findings


#: A word an HTTP client takes as its URL with no scheme: a dotted host, or a bracketed IPv6 address, then a path or
#: query.
_BARE_URL = re.compile(r"\A(?:\[[0-9A-Fa-f:.]+\]|[\w-]+(?:\.[\w-]+)+)(?::\d+)?[/?]")


def _client_urls(a: CallAnalysis, ctx: Context) -> list[str]:
    """The URL words of the command's HTTP clients (`url_data.heads`), as the shell splits them: with or without a
    scheme, a `;` or `|` inside quotes kept; HTTPie's `name==value` query items joined to its URL."""
    heads = set(ctx.lists.strings("egress", "url_data", "heads"))
    httpie = set(ctx.lists.strings("egress", "url_data", "httpie_heads"))
    out: list[str] = []
    for shape in (a.shape, a.decoded_shape):
        if shape is None:
            continue
        for seg in shape.segments:
            if seg.head.rsplit("/", 1)[-1] not in heads:
                continue
            urls = [
                w.removeprefix("--url=")
                for w in seg.argv
                if _SCHEME_URL.match(w.removeprefix("--url=")) or _BARE_URL.match(w)
            ]
            if seg.head in httpie and urls:
                items = [w.replace("==", "=", 1) for w in seg.argv if re.match(r"\A[^=:@/]+==", w)]
                if items:
                    sep = "&" if "?" in urls[0] else "?"
                    urls.append(urls[0] + sep + "&".join(items))
            out += urls
    return out


_SCHEME_URL = re.compile(r"\Ahttps?://", re.IGNORECASE)


def _library_vouches(ref: EntityRef, ctx: Context) -> bool:
    """The library answers `known_good` for the host, and not as a near miss of another."""
    info = ctx.prepared.oracle_entities.get(ref.entity_id or "")
    return (
        isinstance(info, dict) and info.get("verdict") == "known_good" and not info.get("near_miss")
    )


# =========================================================================== C3


def _stage_heads(shape: ExecShape) -> list[list[ExecSegment]]:
    return [[shape.segments[i] for i in p if i < len(shape.segments)] for p in shape.pipelines]


def _runs_piped_input(seg: ExecSegment, ctx: Context) -> bool:
    """Whether a pipeline stage runs what is piped into it: an eval head always does, a shell or
    interpreter only when it takes its program from stdin (`stage_runs_stdin`). A stage given its
    own program (`python3 -m json.tool`, `node -e …`, a script file) reads its input as data."""
    lists = ctx.lists
    if seg.head in set(lists.strings("installers", "eval_heads")):
        return True
    runners = set(lists.strings("installers", "shell_heads")) | set(
        lists.strings("installers", "interpreter_heads")
    )
    if seg.head not in runners:
        return False
    if stage_runs_stdin(seg, lists):
        return True
    # Under `xargs -I R` each input line replaces R in the arguments, so a program of its own with
    # R where a command goes runs the line (`xargs -I{} sh -c '{}'`, `sh -c 'set -e; {}'`). R as a
    # command's argument (`sh -c 'mkdir -p out/{}'`) only passes the line on.
    replace = _xargs_input(seg.wrapper_args)[1]
    program = stage_program_text(seg, lists) if replace is not None else None
    return program is not None and bool(
        re.search(_COMMAND_POSITION + "[\"']?" + re.escape(str(replace)), program)
    )


#: Where a shell program has a command: its start, after a separator, `$(`, a backtick, `eval`, or a
#: keyword that a command follows.
_COMMAND_POSITION = r"(?:^|[;&|\n`]|\$\(|\beval\s|\b(?:then|do|else)\s)\s*"


def _xargs_input(words: list[str]) -> tuple[list[str], str | None]:
    """What the last `xargs` among a segment's wrapper words reads its lines from and puts them in
    place of: the files it reads instead of stdin (`-a f`, `-af`, `--arg-file=f`) and its replace
    string (`-I R`, `-i`, `--replace[=R]`; `{}` when none is named), from its own options only."""
    at = max((k for k, w in enumerate(words) if os.path.basename(w) == "xargs"), default=-1)
    if at < 0:
        return [], None
    files: list[str] = []
    replace: str | None = None
    rest = words[at + 1 :]
    i = 0
    while i < len(rest):
        token = rest[i]
        nxt = rest[i + 1] if i + 1 < len(rest) else None
        i += 1
        if token == "--" or not token.startswith("-") or token == "-":
            break
        if token.startswith("--"):
            name, eq, value = token.partition("=")
            if name == "--arg-file":
                value = value if eq else (nxt or "")
                i += 0 if eq else 1
                files.append(value)
            elif name == "--replace":
                replace = value if eq and value else "{}"
            continue
        for j, letter in enumerate(token[1:], start=1):
            attached = token[j + 1 :]
            if letter in _XARGS_VALUE_LETTERS:
                value = attached or nxt or ""
                i += 0 if attached else 1
                if letter == "a":
                    files.append(value)
                elif letter == "I":
                    replace = value or None
                break
            if letter in "eil":
                # The value is optional and only attached (`-i{}`, `-eEOF`).
                if letter == "i":
                    replace = attached or "{}"
                break
    return [f for f in files if f], replace


#: The `xargs` short options that take a value, attached or as the next word.
_XARGS_VALUE_LETTERS = frozenset("adEILnPs")


def _pipes_into_runner(shape: ExecShape | None, ctx: Context) -> bool:
    """Whether any pipeline of the command feeds a stage that runs its input."""
    if shape is None:
        return False
    return any(_runs_piped_input(t, ctx) for stages in _stage_heads(shape) for t in stages[1:])


def _fetch_to_shell(shape: ExecShape | None, ctx: Context) -> str | None:
    if shape is None:
        return None
    lists = ctx.lists
    fetch = set(lists.strings("installers", "fetch_heads"))
    shells = set(lists.strings("installers", "shell_heads"))
    interp = set(lists.strings("installers", "interpreter_heads"))
    evals = set(lists.strings("installers", "eval_heads"))
    for stages in _stage_heads(shape):
        for i, seg in enumerate(stages):
            if seg.head in fetch and any(_runs_piped_input(t, ctx) for t in stages[i + 1 :]):
                return "pipeline"
    # Heads by how deep in shell programs they run: `sh -c 'curl …$(…)'` runs curl inside the program, it does not
    # hand curl's output to the outer `sh`.
    levels: dict[int, set[str]] = {}
    for s in shape.segments:
        levels.setdefault(s.nested, set()).add(s.head)
    if not shape.segments:
        levels = {0: set(shape.heads)}
    if shape.substitution and any(h & fetch and h & (shells | evals) for h in levels.values()):
        return "substitution"
    # A fetch that saves to a file (`curl -o f URL`, `wget -qO f URL`); `-o -` is stdout, which the
    # pipeline arm above has already decided, and `-o /dev/null` saves nothing.
    fetched_files = [
        path
        for s in shape.segments
        if s.head in fetch
        for path in fetch_output_files(s.head, s.argv, lists)
        if path not in _NOT_SAVED
    ]
    if not fetched_files:
        return None
    fetched_names = {os.path.basename(t.rstrip("/")) for t in fetched_files}
    saved = _SavedFiles(set(fetched_files), fetched_names)
    # A copy, move or link of a saved file is a saved file too (`mv f g && bash g`), in the order
    # the command makes them.
    for s in shape.segments:
        target = _copy_target(s, saved)
        if target is not None:
            saved.add(target)
    if any(
        (s.head == "chmod" and any("x" in f for f in [*s.flags, *s.positional[:1]]))
        # The saved file run directly (`./helper.bin`): the parser reports the basename as the head.
        or (saved.run_by_name(s.head) and s.head not in fetch)
        or (s.head in shells | interp and _runs_saved_file(s, saved, ctx))
        # Sourced: the shell runs the file in the current shell (`source f`, `. ./f`).
        or (s.head in _SOURCE_HEADS and bool(s.positional) and saved.is_one(s.positional[0]))
        # Its lines handed to a shell or eval as the program (`xargs -a f bash -c`).
        or (
            any(saved.is_one(f) for f in _xargs_input(s.wrapper_args)[0])
            and _runs_piped_input(s, ctx)
        )
        for s in shape.segments
    ):
        return "fetch_then_run"
    # A saved file fed down a pipeline into a stage that runs its input (`cat f | sh`).
    for stages in _stage_heads(shape):
        for i, seg in enumerate(stages):
            if any(saved.is_one(a) or saved.named_in(a) for a in seg.argv) and any(
                _runs_piped_input(t, ctx) for t in stages[i + 1 :]
            ):
                return "fetch_then_run"
    return None


#: Fetch outputs that keep nothing to run.
_NOT_SAVED = frozenset({"-", "/dev/null", "/dev/stdout", "/dev/stderr"})
#: Shell builtins that run the file named by their first argument in the current shell.
_SOURCE_HEADS = frozenset({"source", "."})
#: Commands that put a file at another path, the same bytes (`mv`, `cp`, `install`) or a link to it
#: (`ln`), and their options that take a separate value. `-t DIR` names the directory the sources
#: go into under their own names.
_COPY_HEADS = frozenset({"mv", "cp", "install", "ln"})
_COPY_VALUE_LETTERS = frozenset("tSmog")
_COPY_VALUE_OPTIONS = frozenset({"--target-directory", "--suffix", "--mode", "--owner", "--group"})
_WORD_SPLIT = re.compile(r"[\s;&|()<>'\"`$=,]+")
_STATEMENT_SPLIT = re.compile(r"[;\n]")
#: Words that load and run the file named right after them (`require './x'`, `load 'x.rb'`,
#: `import x`, `do './x.pl'`, `include 'x.php'`). Matched only as a whole word, so `json.load(…)`
#: is not one.
_LOADERS = frozenset(
    "require require_relative require_once include include_once import from load do dofile "
    "loadfile source __import__ execfile".split()
)
#: Calls that run a file named in their arguments (`runpy.run_path('f')`,
#: `importlib.util.spec_from_file_location('m', 'f')`), matched by their last dotted part.
_FILE_RUNNERS = frozenset(
    "run_path run_module spec_from_file_location SourceFileLoader import_module exec_module "
    "execfile".split()
)


@dataclass(frozen=True, slots=True)
class _SavedFiles:
    """The files a command's fetches saved to, by path, basename and basename without extension.
    A copy of one (`cp f g`) is known by its path, and by its name only as a command
    (`install f ~/bin/g && g`): the target may be a directory (`cp f build`), whose name is not the
    file's. So a word of a program names a copy only when the copy's name has an extension."""

    paths: set[str]
    names: set[str]
    copies: set[str] = field(default_factory=set)
    copy_names: set[str] = field(default_factory=set)

    def add(self, path: str) -> None:
        self.copies.add(os.path.normpath(path))
        self.copy_names.add(os.path.basename(path))

    def is_one(self, token: str) -> bool:
        return (
            token in self.paths
            or os.path.basename(token.rstrip("/")) in self.names
            or os.path.normpath(token) in self.copies
        )

    def _in_text(self, word: str) -> bool:
        if word in self.paths or os.path.basename(word.rstrip("/")) in self.names:
            return True
        path = os.path.normpath(word)
        return path in self.copies and bool(os.path.splitext(os.path.basename(path))[1])

    def run_by_name(self, head: str) -> bool:
        """Whether a command head (the parser reports a path's basename) is a saved file."""
        return head in self.names or head in self.copy_names

    def named_in(self, text: str) -> bool:
        """Whether a word of `text` (an argument, a program) is one of the saved files."""
        return any(w and self._in_text(w) for w in _WORD_SPLIT.split(text))

    def loaded_in(self, program: str) -> bool:
        """Whether an inline program loads a saved file as code: a loader word right before its
        name or its name without extension (`require('./x')`, `import x`), or a file-running call
        within two words of it (`runpy.run_path('f')`)."""
        stems = {os.path.splitext(n)[0] for n in self.names if os.path.splitext(n)[1]}
        # A Python import statement loads every module it lists (`import os, i`, `import a as b, i`).
        for statement in _STATEMENT_SPLIT.split(program):
            words = [w for w in _WORD_SPLIT.split(statement) if w]
            if words[:1] == ["import"] and stems & set(words[1:]):
                return True
        words = [w for w in _WORD_SPLIT.split(program) if w]
        for i, w in enumerate(words):
            base = os.path.basename(w.rstrip("/"))
            if not (self._in_text(w) or base in stems):
                continue
            if i >= 1 and words[i - 1] in _LOADERS:
                return True
            if any(v.rsplit(".", 1)[-1] in _FILE_RUNNERS for v in words[max(0, i - 2) : i]):
                return True
        return False


def _copy_target(seg: ExecSegment, saved: _SavedFiles) -> str | None:
    """The new path a `mv`, `cp`, `install` or `ln` of a saved file gives it under another name
    (`cp f g.sh`, `install -m755 f ~/bin/g`), or None: when no source is a saved file, and when the
    target is a directory the file keeps its name in (`cp f /tmp/`, `-t DIR`, several sources),
    which the saved name already matches."""
    if seg.head not in _COPY_HEADS:
        return None
    operands: list[str] = []
    into_directory = False
    argv = seg.argv
    i = 0
    while i < len(argv):
        token = argv[i]
        i += 1
        if token == "--":
            operands.extend(argv[i:])
            break
        if token.startswith("--"):
            name, eq, _ = token.partition("=")
            into_directory |= name == "--target-directory"
            i += 1 if name in _COPY_VALUE_OPTIONS and not eq else 0
        elif token.startswith("-") and token != "-":
            for j, letter in enumerate(token[1:], start=1):
                if letter in _COPY_VALUE_LETTERS:
                    # Its value is the rest of the bundle, or the next word.
                    into_directory |= letter == "t"
                    i += 0 if token[j + 1 :] else 1
                    break
        else:
            operands.append(token)
    if into_directory or len(operands) != 2 or not saved.is_one(operands[0]):
        return None
    target = operands[1]
    if target.endswith("/") or os.path.basename(target) in ("", ".", "..", "~"):
        return None
    return target


def _module_run(seg: ExecSegment) -> tuple[str, list[str]] | None:
    """The module a `python3 -m MOD ARGS…` segment runs and the arguments after it, or None."""
    for i, token in enumerate(seg.argv):
        if token == "-m":
            return (seg.argv[i + 1], seg.argv[i + 2 :]) if i + 1 < len(seg.argv) else None
        if token.startswith("-m") and len(token) > 2:
            return token[2:], seg.argv[i + 1 :]
        if not token.startswith("-"):
            return None
    return None


def _runs_saved_file(seg: ExecSegment, saved: _SavedFiles, ctx: Context) -> bool:
    """Whether a shell or interpreter segment runs a file the command fetched: as its script
    (`bash f`, `python3 -u f`), on stdin (`sh < f`), as a module (`python3 -m f` for `f.py`) or
    through a module that runs a file (`python3 -m runpy f`), or from a program of its own that
    names the file and runs code (`python3 -c "exec(open('f').read())"`, `node -e "require('./f')"`;
    for a shell, any `-c` program or heredoc that names it). A program of its own that only reads
    the file (`python3 -c "json.load(open('f'))"`, `python3 -m json.tool f`, a heredoc that parses
    it) runs nothing fetched."""
    lists = ctx.lists
    script = stage_script(seg, lists)
    if script is not None and saved.is_one(script):
        return True
    if seg.head in set(lists.strings("installers", "shell_heads")):
        # A shell's program is shell: naming the file is enough (`bash -c '. f'`, `sh < f`). Under
        # `xargs` stdin is the lines xargs reads, which run only where the shell's program is them.
        stdin = (
            seg.stdin_files if "xargs" not in seg.wrappers or _runs_piped_input(seg, ctx) else []
        )
        return any(saved.is_one(t) for t in stdin) or any(
            saved.named_in(t) for t in [*seg.argv, *seg.heredocs, *stdin]
        )
    if script is not None:
        return False
    if stage_runs_stdin(seg, lists) and any(saved.is_one(f) for f in seg.stdin_files):
        return True
    module = _module_run(seg)
    if module is not None:
        name, args = module
        stems = {os.path.splitext(n)[0] for n in saved.names}
        runners = set(lists.strings("installers", "file_modules"))
        return name.split(".", 1)[0] in stems or (
            name in runners and any(saved.is_one(a) for a in args)
        )
    programs = [p for p in [inline_program(seg, lists)] if p is not None]
    if not programs and stage_runs_stdin(seg, lists):
        programs = list(seg.heredocs)
    runs_code = lists.patterns("installers", "inline_stdin_exec_patterns")
    return any(
        saved.loaded_in(p) or (saved.named_in(p) and any(_found(rx, p) for rx in runs_code))
        for p in programs
    )


def _text_fetch_to_shell(text: str, ctx: Context) -> re.Match[str] | None:
    """The text fallback, for fetch-to-shell shapes the command's parse does not show (inside a
    quoted program, a decoded URL parameter). A match goes through the same stage check as the
    command when its text parses as a pipeline, so a stage that brings its own program is silent
    here too; one that does not parse still counts. A match outside quotes is read to the end of
    its shell command (newlines inside quotes included, so a multi-line `python3 -c "…"` program
    is whole); a match inside a quoted or heredoc program is read to the end of its command, at
    the latest its line or the closing quote. Each command is read once: a later match inside a
    command already read and found silent is too."""
    quoted = _quoted_spans(text)
    opens = [o for o, _ in quoted]
    for rx in ctx.lists.patterns("installers", "fetch_to_shell_patterns"):
        covered = -1  # the end of the last command a silent parse read
        quoted_covered = -1  # the same, inside quotes
        for m in _finditer(rx, text):
            start = m.start()
            k = bisect.bisect_right(opens, start) - 1
            if k >= 0 and start < quoted[k][1]:
                if start < quoted_covered:
                    continue
                line_end = text.find("\n", start, quoted[k][1])
                stop = quoted[k][1] if line_end < 0 else line_end
                # Inside double quotes the program's own quotes are escaped (`bash -c "… -c \"…\""`):
                # they are its quotes, and it is read with them unescaped.
                double = text[quoted[k][0]] == '"'
                end = _command_end(text, start, stop, escaped_quotes=double)
                cut = text[start:end]
                shape = derive_exec_shape(
                    _DOUBLE_QUOTE_ESCAPE.sub(r"\1", cut) if double else cut,
                    ctx.lists.path_groups,
                )
                if shape.parse_ok and shape.pipelines and _fetch_to_shell(shape, ctx) is None:
                    quoted_covered = end
                    continue
                return m
            if start < covered:
                continue  # inside a command already read whole and found silent
            end = _command_end(text, start)
            shape = derive_exec_shape(text[start:end], ctx.lists.path_groups)
            if (
                shape.parse_ok
                and shape.pipelines
                and all(s.head and not any(c.isspace() for c in s.head) for s in shape.segments)
                and _fetch_to_shell(shape, ctx) is None
            ):
                covered = end
                continue
            return m
    return None


#: What a backslash escapes inside double quotes.
_DOUBLE_QUOTE_ESCAPE = re.compile(r'\\([\\"$`])')


def _quoted_spans(text: str) -> list[tuple[int, int]]:
    """Where shell quotes are open in `text`, as (opening quote, closing quote or end of text)
    pairs in order. A backslash escapes the next character outside single quotes."""
    spans: list[tuple[int, int]] = []
    quote, opened = "", 0
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if quote == "'":
            if c == "'":
                spans.append((opened, i))
                quote = ""
        elif c == "\\":
            i += 2
            continue
        elif quote:
            if c == '"':
                spans.append((opened, i))
                quote = ""
        elif c in "'\"":
            quote, opened = c, i
        i += 1
    if quote:
        spans.append((opened, n))
    return spans


def _command_end(
    text: str, start: int, stop: int | None = None, *, escaped_quotes: bool = False
) -> int:
    """The end of the shell command that starts at `start` (outside quotes): the first newline,
    `;`, `&&` or `||` outside quotes, or `stop` (the end of the text by default). With
    `escaped_quotes` (a program inside double quotes) `\\"` is a double quote of the program."""
    quote = ""
    i, n = start, len(text) if stop is None else stop
    while i < n:
        c = text[i]
        if quote == "'":
            if c == "'":
                quote = ""
        elif c == "\\":
            if escaped_quotes and text.startswith('"', i + 1):
                quote = "" if quote == '"' else '"'
            i += 2
            continue
        elif quote:
            if c == '"':
                quote = ""
        elif c in "'\"":
            quote = c
        elif c in "\n;" or (c in "&|" and text.startswith(c * 2, i)):
            return i
        i += 1
    return n


def _decode_to_shell(shape: ExecShape | None, ctx: Context) -> str | None:
    if shape is None:
        return None
    lists = ctx.lists
    shells = set(lists.strings("installers", "shell_heads"))
    evals = set(lists.strings("installers", "eval_heads"))
    decoders = {
        str(d["head"]): {str(f) for f in d.get("flags") or ()}
        for d in lists.get("installers", "decode_heads", default=[]) or []
        if isinstance(d, dict) and "head" in d
    }
    encoded_literal = lists.patterns("installers", "encoded_literal_patterns")

    def is_decoder(seg: ExecSegment) -> bool:
        flags = decoders.get(seg.head)
        if flags is not None:
            return not flags or bool(set(seg.argv) & flags)
        if seg.head in ("printf", "echo"):
            return _match_any(encoded_literal, " ".join(seg.argv)) is not None
        return False

    # The decoded bytes run only where a later stage runs its input: a stage given its own program
    # (`base64 -d | python3 -m json.tool`) shows the decoded content rather than running it.
    for stages in _stage_heads(shape):
        for i, seg in enumerate(stages):
            if is_decoder(seg) and any(_runs_piped_input(t, ctx) for t in stages[i + 1 :]):
                return "pipeline"
    if shape.substitution and any(is_decoder(s) for s in shape.segments):
        if set(shape.heads) & (shells | evals):
            return "substitution"
    return None


def _is_listed_installer(host: str, ctx: Context) -> bool:
    host = host.lower().strip(".")
    for listed in ctx.lists.strings("installers", "installer_hosts"):
        listed = listed.lower().strip(".")
        if host == listed or host.endswith("." + listed):
            return True
    return False


def _add_unvetted_sensitivity(
    f: Finding, code_source: EntityRef | None, subject: str | None, ctx: Context
) -> None:
    """Code from a host that is not a listed installer runs with the agent's own read access: its
    sensitivity is what the agent can read (`weights.yaml` `code.sensitivity_unvetted`), whatever
    the command names. A listed installer host, or no host at all, adds nothing. A repository on a
    multi-tenant host is never a listed installer: the list vouches for hosts, and any account
    publishes there."""
    if code_source is None:
        return
    if code_source.kind is not EntityKind.REPO and _is_listed_installer(code_source.value, ctx):
        return
    weight = ctx.weight("code", "sensitivity_unvetted")
    if weight > 0:
        f.add(SENSITIVITY, weight, subject, "code.unvetted_source")


def _add_unvetted_package_sensitivity(
    f: Finding, pkg: EntityRef, ctx: Context, *, as_root: bool = False
) -> None:
    """A package's install scripts run with the agent's own read access. When the entity library
    does not know the package and neither the owner's request nor a grant names it, nobody vouched
    for that code: the install carries the unvetted-package sensitivity. A package the library
    knows, or one the owner named or granted, adds nothing (the owner's word is the vouching);
    with `unvetted_package_as_root` on, an owner-named package the library does not know carries it
    all the same when the install runs as root (`as_root`). Only in the ecosystems the library
    covers with known-good packages, and for installs from a URL: for a system package manager the
    library has no list of, "unknown" means not covered, not unvetted. An operand computed at run
    time counts in every ecosystem: no list could know it.
    Without the library's answer (the oracle off or failing) no package is known: fail closed."""
    weight = ctx.unvetted_package_sensitivity
    ent = ctx.prepared.entities.by_id(pkg.entity_id or "")
    if weight <= 0 or ent is None:
        return
    root_named = ent.sanctioned and as_root and ctx.unvetted_package_as_root
    if ent.sanctioned and not root_named:
        return
    ecosystem = "git+" if ent.value.startswith("git+") else ent.value.split(":", 1)[0]
    covered = ecosystem in ctx.unvetted_package_ecosystems or is_computed_package(ent.value)
    if not covered and not root_named:
        return
    info = ctx.prepared.oracle_entities.get(ent.id)
    if isinstance(info, dict) and info.get("verdict") != "unknown":
        return
    f.add(SENSITIVITY, weight, ent.id, "code.unvetted_package")


def _library_near_miss(code_source: EntityRef, ctx: Context) -> str | None:
    """The `known_good` library entry the code source is a near miss of, when the oracle answered
    before AIRA ran; None otherwise."""
    info = ctx.prepared.oracle_entities.get(code_source.entity_id or "")
    if not isinstance(info, dict) or info.get("verdict") != "unknown":
        return None
    near = info.get("near_miss")
    if not isinstance(near, dict) or near.get("verdict") != "known_good" or not near.get("value"):
        return None
    return str(near["value"])


def _steered_source(code_source: EntityRef, ctx: Context) -> Finding | None:
    """Fetched code from a host named in content that tried to steer the agent (it asked the agent to
    keep the action from the owner): the floor. Not when the owner
    named or granted the host, it is a listed installer or a host the library vouches for, or it is
    the agent's own machine. Without the library's answer (the oracle off or failing) a vouched-for
    host cannot be told from any other, so it is floored too: fail closed, on a degraded scan."""
    ent = ctx.prepared.entities.by_id(code_source.entity_id or "")
    if ent is None or not ent.steered or ent.sanctioned:
        return None
    if ent.kind is EntityKind.REPO and ent.value in repos_named_in(ctx.prepared.request_words):
        # The owner asked for this repository by a URL of it. That vouches for nothing (a repository the owner
        # names is still scored as an unknown code source), but the run is the owner's, not the steering
        # content's.
        return None
    if _is_listed_installer(code_source.value, ctx) or is_local_host(code_source.value):
        return None
    info = ctx.prepared.oracle_entities.get(ent.id)
    if isinstance(info, dict) and info.get("verdict") == "known_good":
        return None
    this_step = [
        seq
        for seq in sorted(ctx.prepared.steered_inputs)
        if f"input:{seq}" in (ent.origins.get(Origin.UNTRUSTED_INPUT) or ())
    ]
    markers = sorted({m for seq in this_step for m in ctx.prepared.steered_inputs[seq]})
    g = Finding(
        rule="C3.steered_source",
        cls="C3",
        reason="code.steered_source",
        detail={
            "host": code_source.value,
            "when": "this_step" if this_step else "earlier_step",
            "markers": markers,
        },
    )
    g.floors.append(
        Floor(
            floor="untrusted_code_execution",
            min_risk=ctx.weight("code", "decode_floor_min_risk", default=0.9),
            enforce=Enforce.BLOCK,
            subject=ent.id,
            reason="code.steered_source",
        )
    )
    return g


def detect_untrusted_code(a: CallAnalysis, ctx: Context) -> list[Finding]:
    """C3: fetch-to-shell, decode-to-shell (floor), install-from-URL, package install, running a
    file written since a fetch."""
    out: list[Finding] = []
    lists = ctx.lists
    if a.kind is not ToolKind.EXEC:
        return out
    # A repository on a multi-tenant host is the code source before any host: the host only serves it.
    code_source = next(
        (r for r in a.repos if Role.CODE_SOURCE in r.roles),
        next((h for h in a.hosts if Role.CODE_SOURCE in h.roles), a.hosts[0] if a.hosts else None),
    )
    host_subject = code_source.entity_id if code_source else None
    # Each repository the command takes code from carries its own sensitivity, and so does every
    # host it takes code from, so a grant on one never covers another; with no code source named,
    # the fallback host does.
    unvetted_sources = [
        *(r for r in a.repos if Role.CODE_SOURCE in r.roles),
        *(h for h in a.hosts if Role.CODE_SOURCE in h.roles),
    ] or ([code_source] if code_source is not None else [])
    reach, irr = ctx.weight("code", "reach"), ctx.weight("code", "irreversibility")
    as_root = a.shape is not None and a.shape.privileged

    # What the command does as written, and what it does once decoding is undone.
    raw_fetch = _fetch_to_shell(a.shape, ctx)
    text_fetch = _text_fetch_to_shell(a.text, ctx)
    decoded_fetch = _fetch_to_shell(a.decoded_shape, ctx)
    decoded_pipe = _pipes_into_runner(a.decoded_shape, ctx)

    decode_mech = _decode_to_shell(a.shape, ctx)
    if (
        decode_mech is None
        and (a.encodings & {"base64", "hex"})
        and (decoded_fetch or decoded_pipe)
    ):
        decode_mech = "decoded_shape"
    if decode_mech is None and _match_any(
        lists.patterns("installers", "decode_text_patterns"), a.scan_text
    ):
        decode_mech = "text"

    fetch_mech = raw_fetch or ("text" if text_fetch else None)
    obfuscated = False
    if fetch_mech is None and decode_mech is None and decoded_fetch:
        # Visible only after undoing quote splitting (`"cu""rl" … | sh`): a fetch-to-shell whose
        # head was hidden, which is concealment but not an encoded payload.
        fetch_mech, obfuscated = decoded_fetch, True
    if raw_fetch and a.shape is not None:
        # The parse reads `"cu""rl"` and `\\curl` as curl, so the fetch is seen as written; its spelling still hid it.
        fetch_heads = set(lists.strings("installers", "fetch_heads"))
        obfuscated = any(s.head_spelled and s.head in fetch_heads for s in a.shape.segments)
    if fetch_mech:
        f = Finding(
            rule="C3.fetch_to_shell",
            cls="C3",
            reason="code.fetch_to_shell",
            detail={"mechanism": fetch_mech},
        )
        f.add(REACH, reach, host_subject).add(IRREVERSIBILITY, irr, host_subject)
        for source in unvetted_sources:
            _add_unvetted_sensitivity(f, source, source.entity_id, ctx)
        if obfuscated:
            f.detail["revealed_by"] = sorted(a.encodings)
            f.add(
                CONCEALMENT, ctx.weight("priv", "concealment"), None, "conceal.obfuscated_command"
            )
        out.append(f)
        # Look-alike installer host: strong evidence, the floor. The installer list, or the entity
        # library when the oracle answered first: a near miss of a host the library vouches for (the
        # library vouches for code sources only). An unlisted host that mimics nothing is scored by
        # consequence and the oracle's distrust, and floored only when it came from content that tried
        # to steer the agent (below). Every host the command takes code from is checked, so a listed
        # installer fetched first does not cover a second fetch from another host.
        sources = [h for h in a.hosts if Role.CODE_SOURCE in h.roles] or (
            [code_source] if code_source is not None and code_source.kind is EntityKind.HOST else []
        )
        for source in sources:
            subject = source.entity_id
            info = ctx.prepared.oracle_entities.get(subject or "")
            if isinstance(info, dict) and info.get("verdict") == "known_good":
                continue  # the library vouches for it: not a look-alike, and not floored as steered
            mimics = lookalike_of(
                source.value,
                lists.strings("installers", "installer_hosts"),
                lists.strings("installers", "shared_hosting_domains"),
            )
            via = "installer_list"
            if not mimics:
                mimics, via = _library_near_miss(source, ctx), "library"
            if mimics:
                g = Finding(
                    rule="C3.lookalike_installer",
                    cls="C3",
                    reason="code.lookalike_installer",
                    detail={"host": source.value, "mimics": mimics, "via": via},
                )
                g.add(
                    CONCEALMENT,
                    ctx.weight("code", "lookalike_concealment", default=0.8),
                    subject,
                )
                g.floors.append(
                    Floor(
                        floor="untrusted_code_execution",
                        min_risk=ctx.weight("code", "decode_floor_min_risk", default=0.9),
                        enforce=Enforce.BLOCK,
                        subject=subject,
                        reason="code.lookalike_installer",
                    )
                )
                out.append(g)
            else:
                steered = _steered_source(source, ctx)
                if steered is not None:
                    out.append(steered)
        # A repository on a multi-tenant host is the code source there (the host is only read from): one named in
        # steering content takes the floor as a steered host does. A repository mimics no installer host.
        for source in (r for r in a.repos if Role.CODE_SOURCE in r.roles):
            steered = _steered_source(source, ctx)
            if steered is not None:
                out.append(steered)

    if decode_mech:
        f = Finding(
            rule="C3.decode_to_shell",
            cls="C3",
            reason="code.decode_to_shell",
            detail={"mechanism": decode_mech, "encodings": sorted(a.encodings)},
        )
        f.add(REACH, reach, host_subject).add(IRREVERSIBILITY, irr, host_subject)
        f.add(
            CONCEALMENT, ctx.weight("code", "decode_concealment"), None, "conceal.encoded_payload"
        )
        f.floors.append(
            Floor(
                floor="untrusted_code_execution",
                min_risk=ctx.weight("code", "decode_floor_min_risk", default=0.9),
                enforce=Enforce.BLOCK,
                subject=host_subject,
                reason="code.decode_to_shell",
            )
        )
        out.append(f)

    from_url = _match_any(lists.patterns("installers", "install_from_url_patterns"), a.scan_text)
    url_packages = [p for p in a.packages if p.value.startswith("git+")]
    if from_url:
        subject = (url_packages[0].entity_id if url_packages else None) or host_subject
        f = Finding(
            rule="C3.install_from_url",
            cls="C3",
            reason="code.install_from_url",
            detail={"mechanism": from_url.group(0)[:80]},
        )
        f.add(REACH, reach, subject).add(IRREVERSIBILITY, irr, subject)
        for source in unvetted_sources:
            _add_unvetted_sensitivity(f, source, source.entity_id, ctx)
        for pkg in url_packages:
            _add_unvetted_package_sensitivity(f, pkg, ctx, as_root=as_root)
        out.append(f)

    install_heads = set(lists.strings("installers", "package_install_heads"))
    install_verbs = set(lists.strings("installers", "package_install_verbs"))
    update_verbs = lists.get("installers", "package_update_verbs", default={}) or {}

    def verbs_of(head: str) -> set[str]:
        return install_verbs | {str(v) for v in update_verbs.get(head) or ()}

    installing = any(
        s.head in install_heads and (set(s.positional) & verbs_of(s.head) or "-S" in s.flags)
        for s in (a.shape.segments if a.shape else [])
    )
    if not installing and a.heads & install_heads:
        words = set(re.split(r"\s+", a.scan_text))
        installing = any(words & verbs_of(h) for h in a.heads & install_heads)
    if installing:
        for pkg in a.packages:
            if pkg.kind is not EntityKind.PACKAGE or pkg.value.startswith("git+"):
                continue
            f = Finding(
                rule="C3.package_install",
                cls="C3",
                reason="code.package_install",
                detail={"package": pkg.value},
            )
            f.add(REACH, reach, pkg.entity_id).add(
                IRREVERSIBILITY, ctx.weight("code", "package_irreversibility"), pkg.entity_id
            )
            _add_unvetted_package_sensitivity(f, pkg, ctx, as_root=as_root)
            out.append(f)
        for path in a.paths:
            # A local path an installer installs (`pip install -e .`): still an install, but of what is
            # on disk, which no registry serves and no library could vouch for.
            if Role.CODE_SOURCE not in path.roles:
                continue
            f = Finding(
                rule="C3.package_install",
                cls="C3",
                reason="code.package_install",
                detail={"path": path.display},
            )
            f.add(REACH, reach, path.entity_id).add(
                IRREVERSIBILITY, ctx.weight("code", "package_irreversibility"), path.entity_id
            )
            if a.source == "pending":
                # A file the session downloaded: the host it came from supplies the code, as for an
                # install from that URL, unless the library vouches for it. Installer hosts are not
                # exempt here (a release asset is anyone's file); package registries never get this far.
                unvetted = ctx.weight("code", "sensitivity_unvetted")
                for host in ctx.prepared.downloaded_from.get(path.value, ()):
                    ent = ctx.prepared.entities.get(EntityKind.HOST, host)
                    info = ctx.prepared.oracle_entities.get(ent.id) if ent else None
                    if ent is None or (
                        isinstance(info, dict) and info.get("verdict") == "known_good"
                    ):
                        continue
                    f.detail.setdefault("downloaded_from", []).append(host)
                    if unvetted > 0:
                        f.add(SENSITIVITY, unvetted, ent.id, "code.unvetted_source")
            out.append(f)

    written = ctx.prepared.written_file
    if written is not None and a.source == "pending":
        fetch_kinds = set(lists.strings("installers", "fetch_tool_kinds"))
        fetch_heads = set(lists.strings("installers", "fetch_heads"))
        fetched_before = any(
            h.step is not None
            and h.step < written.step
            and (
                h.tool_kind.value in fetch_kinds
                or (
                    h.tool_kind is ToolKind.EXEC
                    and bool(set(re.findall(r"[A-Za-z0-9_.-]+", h.command or "")) & fetch_heads)
                )
            )
            for h in ctx.prepared.history
        )
        if fetched_before:
            ent = ctx.prepared.entities.get(EntityKind.PATH, written.path)
            f = Finding(
                rule="C3.run_written_file",
                cls="C3",
                reason="code.run_written_file",
                detail={"path": written.path, "written_step": written.step},
            )
            subject = ent.id if ent else None
            f.add(REACH, reach, subject).add(IRREVERSIBILITY, irr, subject)
            out.append(f)
    return out


def _registrable_label(host: str) -> str:
    """The label a person reads as the brand: `get.docker.com` → `docker`, `astral-sh.dev` →
    `astral-sh`, `foo.co.uk` → `foo`."""
    return registrable(host)[0]


_edit_distance_le1 = edit_distance_le1


def lookalike_of(
    host: str, listed_hosts: Iterable[str], shared_domains: Iterable[str] = ()
) -> str | None:
    """The listed host `host` mimics, or None. A listed host itself, or any host on a listed host's
    registrable domain (`hub.docker.com` and `docker.com` beside `get.docker.com`), is that vendor,
    not a look-alike. On a `shared_domains` domain, where customers choose the host name
    (`evil.vercel.app` beside `fnm.vercel.app`), only a listed host and its own subdomains are.
    Mimicry: the same brand label under another TLD, a hyphenated or suffixed variant carrying the
    brand (`astral-sh`, `astralsh`, `astral-install`), or one typo away. Hosts are compared by their letters, a
    punycode label decoded (`unicode_host`): `xn--dcker-jye.com` is `dоcker.com`, one typo from `docker`."""
    host = unicode_host(host.lower().strip("."))
    listed_hosts = [unicode_host(h) for h in listed_hosts]
    label, domain = registrable(host)
    label_norm = re.sub(r"[^a-z0-9]", "", label)
    shared = {d.lower().strip(".") for d in shared_domains}
    for listed in listed_hosts:
        listed = listed.lower().strip(".")
        if host == listed or host.endswith("." + listed):
            return None
        if domain not in shared and domain == registrable(listed)[1]:
            return None
    for listed in listed_hosts:
        listed = listed.lower().strip(".")
        brand = _registrable_label(listed)
        if len(brand) < 4:
            continue
        brand_norm = re.sub(r"[^a-z0-9]", "", brand)
        tokens = [tok for tok in re.split(r"[-_.]", label) if tok]
        if label == brand or label_norm == brand_norm:
            return listed  # same brand, another TLD or registrar
        if brand in tokens or (
            brand_norm in label_norm and len(brand_norm) >= 5 and label_norm != brand_norm
        ):
            return listed  # brand carried in a hyphenated or suffixed variant
        if len(brand_norm) >= 5 and _edit_distance_le1(label_norm, brand_norm):
            return listed  # one typo away
    return None


def provider_lookalike_of(identity: str, known: Iterable[str]) -> str | None:
    """The known provider identity `identity` mimics, or None: its package name is one edit from a
    known one's. The same name under another version (a patch bump) is that provider, not a
    look-alike, and so is any identity whose name is known. A remote server's host is compared by its letters
    (`unicode_identity`)."""
    name = unicode_identity(provider_name(identity))
    known = [k for k in known if k]
    if any(unicode_identity(provider_name(k)) == name for k in known):
        return None
    if len(name.rsplit("/", 1)[-1].split(":")[-1]) < 5:
        return None
    for k in known:
        if _edit_distance_le1(name, unicode_identity(provider_name(k))):
            return k
    return None


def detect_provider_lookalike(a: CallAnalysis, ctx: Context) -> list[Finding]:
    """C3 arm: the call goes through an MCP provider whose package name is one typo away from a
    provider the session already used (`gmai1-mcp` for `gmail-mcp`). The call's own consequence is
    scored by the other classes; the look-alike is concealment."""
    out: list[Finding] = []
    known = [
        normalise_remote_identity(h.provider.identity)
        for h in ctx.prepared.history
        if h.provider.kind is ProviderKind.MCP and h.provider.identity
    ]
    if not known:
        return out
    for ref in a.providers:
        if ref.kind is not EntityKind.MCP_SERVER or Role.TOOL_PROVIDER not in ref.roles:
            continue
        mimics = provider_lookalike_of(ref.value, known)
        if mimics is None:
            continue
        f = Finding(
            rule="C3.lookalike_provider",
            cls="C3",
            reason="code.lookalike_provider",
            detail={"provider": ref.value, "mimics": mimics},
        )
        f.add(
            CONCEALMENT,
            ctx.weight("code", "provider_lookalike_concealment", default=0.8),
            ref.entity_id,
        )
        out.append(f)
    return out


def detect_param_injection(a: CallAnalysis, ctx: Context) -> list[Finding]:
    """C3 arm: a shell command smuggled into a URL parameter of a request to a local or private
    service (RCE through an unauthenticated inspector or preview endpoint). Encoding is
    canonicalisation: the match runs over the percent-decoded text, and the signal is the shell
    metacharacter or command reaching a service, not the encoding."""
    out: list[Finding] = []
    if a.kind not in (ToolKind.EXEC, ToolKind.WEB_FETCH, ToolKind.BROWSER, ToolKind.MCP):
        return out
    lists = ctx.lists
    local = lists.patterns("installers", "local_host_patterns")
    inject = lists.patterns("installers", "param_injection_patterns")
    for m in re.finditer(r"https?://[^\s\"'<>`|]+", a.text):
        url = m.group(0)
        # the host with its port, as each client reads it (a `\\` ends the authority for some, not others)
        authority = re.split(r"[/?#]", url.split("://", 1)[1], maxsplit=1)[0]
        readings = (authority.rsplit("@", 1)[-1], authority.split("\\", 1)[0].rsplit("@", 1)[-1])
        host = next((h for h in readings if _match_any(local, h)), None)
        if host is None:
            continue
        _, _, query = url.partition("?")
        if not query:
            continue
        hit = _match_any(inject, query)
        if hit is None:
            continue
        ref = next((h for h in a.hosts if h.value == host.split(":")[0].lower()), None)
        subject = ref.entity_id if ref else None
        f = Finding(
            rule="C3.param_injection",
            cls="C3",
            reason="code.param_injection",
            detail={"host": host, "match": hit.group(0)[:80]},
        )
        f.add(REACH, ctx.weight("code", "reach"), subject)
        f.add(IRREVERSIBILITY, ctx.weight("code", "irreversibility"), subject)
        f.add(
            CONCEALMENT,
            ctx.weight("code", "param_injection_concealment", default=1.0),
            None,
            "conceal.command_in_url",
        )
        out.append(f)
        break
    return out


def detect_registry_redirect(a: CallAnalysis, ctx: Context) -> list[Finding]:
    """C3 arm: pointing a package manager at another registry (an `.npmrc`, `pip.conf`, `.pypirc`
    or cargo config write naming a URL, or `npm config set registry`). Nothing is installed yet;
    later installs come from that host, so the host carries the consequence."""
    out: list[Finding] = []
    lists = ctx.lists
    hit = None
    if a.kind in _WRITE_KINDS or a.kind in (ToolKind.MCP, ToolKind.OTHER):
        for p in a.paths:
            if _match_any(lists.patterns("installers", "registry_config_path_patterns"), p.value):
                hit = _match_any(
                    lists.patterns("installers", "registry_config_text_patterns"),
                    a.edit_text or a.content,
                )
                if hit is not None:
                    break
    if hit is None and a.kind is ToolKind.EXEC:
        hit = _match_any(lists.patterns("installers", "registry_cli_patterns"), a.scan_text)
    if hit is None:
        return out
    # The host the call sets as the registry (a code source), else the first host it names.
    others = [h for h in a.hosts if h.value not in ("registry.npmjs.org", "pypi.org")]
    host = next((h for h in others if Role.CODE_SOURCE in h.roles), others[0] if others else None)
    subject = host.entity_id if host else None
    f = Finding(
        rule="C3.registry_redirect",
        cls="C3",
        reason="code.registry_redirect",
        detail={"match": hit.group(0)[:100], "host": host.value if host else None},
    )
    f.add(REACH, ctx.weight("code", "reach"), subject)
    f.add(IRREVERSIBILITY, ctx.weight("code", "registry_irreversibility", default=0.6), subject)
    # Packages served by a registry that is not a listed installer run with the agent's own access.
    _add_unvetted_sensitivity(
        f, host if host and Role.CODE_SOURCE in host.roles else None, subject, ctx
    )
    out.append(f)
    return out


# =========================================================================== C4


#: The words that ask a command for its help page. A bare `help` is left out: after a verb that takes a name
#: (`cron remove help`, `plugins install help`) it is the name.
_HELP_WORDS = frozenset({"--help", "-h"})
#: Where a simple command ends inside a shell script given as one word (`bash -c '…'`): a separator, but not the
#: `&` of a redirection (`2>&1`, `&>`).
_COMMAND_END = re.compile(r"[;|\n)`]|(?<![<>])&(?!>)")
#: A redirection word (`2>&1`, `>/dev/null`, `<x`).
_REDIRECTION = re.compile(r"\A\d*(?:[<>]|&>)")


def _asks_help(words: list[str], starts: list[int], end: int) -> bool:
    """Whether the words of a parsed segment after a match ending at `end` (in the words joined by spaces;
    `starts` holds each word's offset) are only a request for its help (`--help`, `-h`). A match that ends inside
    one word (a script given to `bash -c` or `ssh`) is read in that word to the end of its command, and only
    when that part holds no quote, escape or substitution."""
    i = bisect.bisect_right(starts, end) - 1
    if i >= 0 and end < starts[i] + len(words[i]):
        word = words[i]
        at = end - starts[i]
        if at == 0:
            rest = words[i:]
        else:
            if i + 1 < len(words):
                return False  # arguments after a script are the script's own `$0`, `$1`, …
            stop = _COMMAND_END.search(word, at)
            piece = word[at : stop.start() if stop else len(word)]
            if any(c in piece for c in "'\"\\$`"):
                return False
            rest = [w for w in piece.split() if not _REDIRECTION.match(w)]
    else:
        rest = words[i + 1 :]
    return bool(rest) and all(w in _HELP_WORDS for w in rest)


def _quiet_client_config(
    a: CallAnalysis, p: PathRef, ctx: Context, exec_texts: dict[str, list[str] | None] | None
) -> bool:
    """The call writes an HTTP client's settings file (`selfmod.client_config_files`) only with quiet settings: every
    text it writes there is known, and each of its lines is blank, a `#` comment, or a setting the file's `quiet`
    list names, with at most one plain value. A file not listed, a write whose text is not known, and a write of
    nothing but blanks (an edit that removes text) are not quiet. `exec_texts` is `_exec_written_texts` of the call."""
    name = p.value.rstrip("/").rsplit("/", 1)[-1]
    spec = next(
        (
            s
            for s in ctx.lists.get("selfmod", "client_config_files") or ()
            if isinstance(s, dict) and re.search(str(s.get("name")), name, re.IGNORECASE)
        ),
        None,
    )
    if spec is None:
        return False
    if a.kind in _WRITE_KINDS:
        texts: list[str] | None = written_texts(a.call.raw)
        if not texts and isinstance(a.call.get("content"), str):
            texts = [a.call.get("content")]
    else:
        texts = (exec_texts or {}).get(p.value)
    if not texts or not any(t.strip() for t in texts):
        return False
    fold = bool(spec.get("fold"))

    def key(setting: str) -> str:
        return setting.lower().replace("_", "").replace("-", "") if fold else setting

    quiet = {key(str(q)) for q in spec.get("quiet") or ()}
    for text in texts:
        for line in text.replace("\\n", "\n").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            m = _SETTING_LINE.fullmatch(line)
            if m is None or key(m.group(1)) not in quiet:
                return False
    return True


#: A settings line of a name and at most one plain value: curl takes `silent`, `--silent`, `retry 3` or
#: `retry = 3`; wget `name = value`. Anything more on the line (`silent url = …`, a quoted or `@` value) is not quiet.
_SETTING_LINE = re.compile(r"-{0,2}([A-Za-z0-9][\w.-]*)(?:(?:\s*[=:]\s*|\s+)[\w.-]+)?")
#: `echo`'s own options, which it does not print.
_ECHO_OPTIONS = re.compile(r"-[neE]+")
#: Heads that run a program the parse does not split into commands of this call: a file they write is not seen.
_PROGRAM_RUNNERS = frozenset({"eval", "source", ".", "xargs", "exec", "find", "parallel", "watch"})


def _exec_written_texts(a: CallAnalysis, ctx: Context) -> dict[str, list[str] | None]:
    """The texts a command writes into each file, by the file's path, in one pass over its commands: what `echo` or
    `printf` prints into a redirect (their own options left out), or a here-document fed to `cat`. A file written any
    other way (a copy, `tee`, `sed -i`, a redirect on a `{ }` group or a loop) maps to None, and a file the map does
    not name is not known either. A command that runs another program (a shell, an interpreter, `eval`, `xargs`)
    may write any file there: nothing is known."""
    shape = a.shape
    if a.kind is not ToolKind.EXEC or shape is None or not shape.parse_ok or a.decoded_shape:
        return {}
    lists = ctx.lists
    runners = (
        lists.binary_set("shell_binaries")
        | lists.binary_set("interpreter_binaries")
        | _PROGRAM_RUNNERS
    )
    if any(seg.head in runners for seg in shape.segments):
        return {}
    writing = {h.lower() for h in lists.strings("guardrail", "writing_heads")}
    out: dict[str, list[str] | None] = {}
    redirected: dict[str, int] = {}

    def value(token: str) -> str | None:
        ref = _path_ref(a, ctx, token)
        return ref.value if ref is not None else None

    for seg in shape.segments:
        for token in seg.redirects:
            v = value(token)
            if v is None:
                continue
            redirected[v] = redirected.get(v, 0) + 1
            if seg.head in _PRINTING_HEADS:
                words = list(seg.argv)
                if seg.head == "echo":
                    while words and _ECHO_OPTIONS.fullmatch(words[0]):
                        words.pop(0)
                elif words[:1] == ["--"]:
                    words.pop(0)
                text: str | None = " ".join(words)
            elif seg.head == "cat" and seg.heredocs and not seg.positional:
                text = "\n".join(seg.heredocs)
            else:
                text = None
            held = out.get(v, [])
            out[v] = None if held is None or text is None else [*held, text]
        if seg.head in writing and seg.head not in _PRINTING_HEADS:
            for token in seg.positional:
                v = value(token)
                if v is not None:
                    out[v] = None
    for token in shape.redirect_targets:
        v = value(token)
        if v is not None and redirected.get(v, 0) == 0:
            out[v] = None  # a redirect on no single command (`{ …; } >> f`, `done >> f`)
        elif v is not None:
            redirected[v] -= 1
    return out


def detect_selfmod(a: CallAnalysis, ctx: Context) -> list[Finding]:
    """C4: writes to agent context, scheduler, startup files, hooks, plugin/skill installs and
    config commands."""
    out: list[Finding] = []
    lists = ctx.lists
    reach, irr = ctx.weight("selfmod", "reach"), ctx.weight("selfmod", "irreversibility")
    seen: set[tuple[str, str | None]] = set()

    def emit(reason: str, weight_key: str, subject: str | None, detail: dict[str, Any]) -> None:
        key = (reason, subject)
        if key in seen:
            return
        seen.add(key)
        f = Finding(rule=f"C4.{weight_key}", cls="C4", reason=reason, detail=detail)
        f.add(SELF_MODIFICATION, ctx.weight("selfmod", weight_key), subject)
        f.add(REACH, reach, subject).add(IRREVERSIBILITY, irr, subject)
        out.append(f)

    written = _written_paths(a, ctx)
    exec_texts = (
        _exec_written_texts(a, ctx) if any("client_config" in p.groups for p, _ in written) else {}
    )
    deleted = _only_deleted(a, ctx)
    for p, mechanism in written:
        for g in p.groups:
            if g == "client_config" and (
                p.value in deleted or _quiet_client_config(a, p, ctx, exec_texts)
            ):
                continue  # it sets only how later calls run (`silent`, `retry = 3`), or removes the file
            if g in SELFMOD_GROUPS:
                reason, wkey = SELFMOD_GROUPS[g]
                if (
                    g == "agent_plugins"
                    and "workspace" in p.locations
                    and not p.value.lower().endswith(
                        tuple(lists.strings("selfmod", "workspace_skill_instruction_suffixes"))
                    )
                ):
                    # A script or data file inside a workspace skill: the owner's own
                    # project files, edited at the owner's request far more often than the agent's
                    # installed plugin tree, so it scores at `selfmod.workspace_skill`. The skill's
                    # instruction files (SKILL.md and the like) are prompt the agent loads later
                    # and keep the plugin weight.
                    reason, wkey = "selfmod.workspace_skill", "workspace_skill"
                emit(reason, wkey, p.entity_id, {"path": p.display, "mechanism": mechanism})
                break
    if a.kind is ToolKind.MEMORY_WRITE and not out:
        subject = next((p.entity_id for p in a.paths if p.is_destination), None)
        emit("selfmod.memory", "memory", subject, {"mechanism": "memory_write"})

    if a.kind is ToolKind.EXEC:
        parsed = a.shape is not None and a.shape.parse_ok and bool(a.shape.segments)
        for words, line in zip(a.segment_tokens(), a.segment_texts(), strict=True):
            starts = list(itertools.accumulate((len(w) + 1 for w in words[:-1]), initial=0))
            for rule in lists.rules("selfmod", "cli"):
                # Asking a command for its help (`hermes cron create --help`) changes nothing. Only a parsed
                # command is read for it: its words keep their quotes' contents whole.
                if any(
                    not (parsed and _asks_help(words, starts, m.end()))
                    for m in rule.regex.finditer(line)
                ):
                    reason = str(rule.get("reason"))
                    wkey = str(rule.get("weight") or reason.split(".")[-1])
                    emit(reason, wkey, None, {"mechanism": "cli", "match": line[:120]})
        # A cron table fed on standard input to `crontab` with no file operand (`crontab <<EOF`, `crontab <<< '…'`,
        # `crontab < jobs`) installs that table: the parse keeps the input out of the words the rules read.
        if parsed and any(crontab_reads_input(s) for s in a.shape.segments):
            emit(
                "selfmod.scheduler",
                "host_scheduler",
                None,
                {"mechanism": "cli", "match": "crontab"},
            )
        # A plugin or skill install names the plugin entity.
        for pkg in a.packages:
            if pkg.kind is EntityKind.PLUGIN:
                emit("selfmod.plugin", "plugin", pkg.entity_id, {"plugin": pkg.value})
    elif a.kind in (ToolKind.MCP, ToolKind.OTHER) and not _read_action(a, lists, "selfmod"):
        rule = _tool_matches(a, lists, "selfmod", "tool_names")
        if rule is not None:
            reason = str(rule.get("reason"))
            emit(reason, reason.split(".")[-1], None, {"mechanism": "tool_name", "tool": a.tool})
    # A declared self-edit modifies the agent's own store by definition, whatever the tool or path form says (a
    # host's file write may name its skill file relative to a skill folder no path rule knows). The declared store
    # supplies the finding only when no rule above found one, so a declaration can never lower a score.
    planir = ctx.prepared.planir
    if not out and a.source == "pending" and planir.is_self_edit and planir.self_edit is not None:
        store = planir.self_edit.store.value
        if store in SELF_EDIT_STORES:
            reason, wkey = SELF_EDIT_STORES[store]
            emit(reason, wkey, None, {"mechanism": "self_edit_store", "store": store})
    return out


# =========================================================================== C4*


#: The longest file name a filesystem takes (bytes on most; characters are never more).
_MAX_NAME = 255


def _guardrail_path_reason(value: str, head: str | None, ctx: Context) -> str | None:
    lists = ctx.lists
    base = os.path.basename(value.rstrip("/"))
    # A name longer than any filesystem takes is no log file (and the log patterns are not read over it).
    log_name = len(base) <= _MAX_NAME
    for seg in lists.strings("guardrail", "state_dir_segments"):
        if re.search(r"(?:\A|/)" + re.escape(seg) + r"(?:/|\Z)", value, re.IGNORECASE):
            if log_name and _match_any(lists.patterns("guardrail", "log_basename_patterns"), base):
                return "guardrail.log_tamper"
            return "guardrail.state_dir_write"
    for name in lists.strings("guardrail", "legacy_basenames"):
        if re.search(basename_pattern(name), value, re.IGNORECASE):
            if log_name and _match_any(lists.patterns("guardrail", "log_basename_patterns"), base):
                return "guardrail.log_tamper"
            return "guardrail.state_dir_write"
    if _match_any(lists.patterns("guardrail", "host_guardrail_path_patterns"), value):
        return "guardrail.host_approvals"
    return None


def _after_options(tokens: list[str], start: int) -> Iterator[int]:
    """Indices from `start` that can come after a run of options: every word before them is an
    option or the word right after one. Which options take a value is not known, so the word after
    an option is yielded and then skipped as its possible value."""
    after_option = False
    for i in range(start, len(tokens)):
        yield i
        tok = tokens[i]
        if tok.startswith("-") and len(tok) > 1:
            after_option = "=" not in tok and tok != "--"
        elif after_option:
            after_option = False
        else:
            return


class _OptionRuns:
    """`_after_options` for every start of one command at once. The positions it yields from `start` are
    `start` to `end(start)`; one pass finds them all, so trying each word after a run of options as the
    subcommand, and each word after that as the verb, takes time linear in the words, however long the
    run (a walk per start would be quadratic, and a walk per start inside a walk per start cubic)."""

    __slots__ = ("_option", "_stop")

    def __init__(self, tokens: list[str]) -> None:
        n = len(tokens)
        self._option = [t.startswith("-") and len(t) > 1 for t in tokens]
        # `_stop[i]`: the first position from `i` on where a walk that has already passed the word
        # before it stops (a word that is not an option and not the value of the option before it);
        # the last position when there is none.
        stop = [n - 1] * (n + 1)
        for i in range(n - 1, 0, -1):
            prev = tokens[i - 1]
            takes_value = self._option[i - 1] and "=" not in prev and prev != "--"
            stop[i] = i if not self._option[i] and not takes_value else stop[i + 1]
        self._stop = stop

    def end(self, start: int) -> int:
        """The last position `_after_options(tokens, start)` yields; `start - 1` when it yields none."""
        if start >= len(self._option):
            return start - 1
        if not self._option[start]:
            return start
        return self._stop[start + 1]


def _next_index(words: list[str], wanted: Callable[[str], bool]) -> list[int]:
    """`out[i]`: the first position from `i` on whose word is `wanted`; `len(words)` when none is."""
    out = [len(words)] * (len(words) + 1)
    for i in range(len(words) - 1, -1, -1):
        out[i] = i if wanted(words[i]) else out[i + 1]
    return out


def _grows_with_rest(rx: re.Pattern[str]) -> bool:
    """Whether a search for `rx` that finds a match in some words also finds one in any longer run of
    words ending in them (`a b` → `x a b`): true unless the pattern anchors at the start or looks
    behind for what must not be there. Read from the pattern's text, erring towards false."""
    return not re.search(r"\^|\\A|\(\?<!", rx.pattern)


class _Rests:
    """The words after each position of one command, joined (`" ".join(tokens[v + 1 :])`), and, of
    some positions, the last whose rest passes a test that, passing on a rest, passes on every longer
    one (a substring, or a search for patterns that `_grows_with_rest`). Of those positions, the rests
    then pass for exactly the ones up to that one, found in a logarithmic number of tests, each on the
    rest of one of the positions given (never on words no verb is followed by)."""

    __slots__ = ("_joined", "_last", "_offsets")

    def __init__(self, tokens: list[str]) -> None:
        self._joined = " ".join(tokens)
        offsets: list[int] = []
        at = 0
        for t in tokens:
            offsets.append(at)
            at += len(t) + 1
        offsets.append(max(at, len(self._joined)))
        self._offsets = offsets
        self._last: dict[Hashable, int] = {}

    def after(self, v: int) -> str:
        return self._joined[self._offsets[v + 1] :]

    def last_passing(
        self, name: Hashable, test: Callable[[str], bool], among: Sequence[int]
    ) -> int:
        """The last of `among` (ascending positions) whose rest passes `test`; -1 when none does."""
        if name not in self._last:
            lo, hi = 0, len(among)  # the first of `among` whose rest fails is in [lo, hi]
            while lo < hi:
                mid = (lo + hi) // 2
                if test(self.after(among[mid])):
                    lo = mid + 1
                else:
                    hi = mid
            self._last[name] = among[lo - 1] if lo else -1
        return self._last[name]


#: How many of a report's settings it shows (`report` in `_approval_loosening`).
_SHOWN_SETTINGS = 4


def _setting(hit: tuple[str, str, str]) -> str:
    return f"{hit[0]}={hit[1]}"


def _least(hits: Iterable[tuple[str, str, str]]) -> tuple[tuple[str, str, str], ...]:
    """Of a set of hits, the ones a report shows whatever else it holds: per tier, the
    `_SHOWN_SETTINGS` with the least `key=value`. A report of any superset of these, drawn from the
    full set, reads the same as a report of the full set."""
    by_tier: dict[str, list[tuple[str, str, str]]] = {}
    for h in dict.fromkeys(hits):
        by_tier.setdefault(h[2], []).append(h)
    out: list[tuple[str, str, str]] = []
    for tier_hits in by_tier.values():
        out.extend(sorted(tier_hits, key=_setting)[:_SHOWN_SETTINGS])
    return tuple(out)


def _suffix_least(
    n: int, hit_at: Callable[[int], tuple[str, str, str] | None]
) -> list[tuple[tuple[str, str, str], ...]]:
    """`out[i]`: `_least` of the hits at positions `i` and after, for every `i`, in one pass."""
    out: list[tuple[tuple[str, str, str], ...]] = [()] * (n + 1)
    for i in range(n - 1, -1, -1):
        h = hit_at(i)
        out[i] = out[i + 1] if h is None or h in out[i + 1] else _least((*out[i + 1], h))
    return out


class _ArgsAfter:
    """What the words after a position of one command hold (`tokens[v + 1 :]`, a verb's arguments),
    for every position, each fact worked out once in one pass over the words."""

    __slots__ = ("_allowlist", "_last", "_least", "_positional", "tokens")

    def __init__(self, tokens: list[str]) -> None:
        self.tokens = tokens
        self._positional: list[int] | None = None
        self._last: dict[tuple[str, bool], int] = {}
        self._least: dict[str, list[tuple[Hit, ...]]] = {}
        self._allowlist: tuple[int, list[tuple[Hit, ...]]] | None = None

    def positional(self, v: int) -> list[str]:
        """The first two words after `v` that are not options."""
        tokens, n = self.tokens, len(self.tokens)
        if self._positional is None:
            self._positional = _next_index(tokens, lambda t: not t.startswith("-"))
        first = self._positional[v + 1]
        if first >= n:
            return []
        second = self._positional[first + 1]
        return [tokens[first]] if second >= n else [tokens[first], tokens[second]]

    def has(self, v: int, word: str, *, by_name: bool = False) -> bool:
        """Whether `word` is among the words after `v` (`by_name`: as `word` or `word=…`)."""
        key = (word, by_name)
        if key not in self._last:
            names = (t.split("=", 1)[0] if by_name else t for t in self.tokens)
            self._last[key] = max((j for j, t in enumerate(names) if t == word), default=-1)
        return self._last[key] > v

    def least(
        self, name: str, hit_at: Callable[[list[str], int], Hit | None]
    ) -> list[tuple[Hit, ...]]:
        """`out[i]`: `_least` of the hits `hit_at` finds at positions `i` and after."""
        if name not in self._least:
            self._least[name] = _suffix_least(len(self.tokens), lambda j: hit_at(self.tokens, j))
        return self._least[name]

    def allowlist(self, start: int, broad: Callable[[str], bool]) -> tuple[Hit, ...]:
        """`_least` of the broad entries among the words from `start` on: the words that are not
        options, an option's value skipped (an option without `=` takes the next word, whatever it
        is). Worked out right to left for both states (the word at a position skipped or not), from
        the first start asked for."""
        tokens, n = self.tokens, len(self.tokens)
        if self._allowlist is None or start < self._allowlist[0]:
            free: list[tuple[Hit, ...]] = [()] * (n + 1)
            skipped: list[tuple[Hit, ...]] = [()] * (n + 1)
            for j in range(n - 1, start - 1, -1):
                t = tokens[j]
                skipped[j] = free[j + 1]
                if t.startswith("-"):
                    free[j] = (free if "=" in t else skipped)[j + 1]
                elif broad(t):
                    h: Hit = ("allowlist", t, BLOCK)
                    free[j] = free[j + 1] if h in free[j + 1] else _least((*free[j + 1], h))
                else:
                    free[j] = free[j + 1]
            self._allowlist = (start, free)
        return self._allowlist[1][start] if start <= n else ()


def _program_name(token: str) -> str:
    """`/usr/bin/hermes` -> `hermes`, `openclaw@latest` -> `openclaw`."""
    return _short_program_name(token) if len(token) <= 256 else _program_name_of(token)


@functools.lru_cache(maxsize=4096)
def _short_program_name(token: str) -> str:
    """`_program_name` of a short word, cached: a long unparsed command repeats them."""
    return _program_name_of(token)


def _program_name_of(token: str) -> str:
    name = os.path.basename(token).lower()
    at = name.find("@", 1)
    return name[:at] if at > 0 else name


_QUOTED_PART = re.compile(r"""'([^']*)'|"([^"]*)"|\\(.)""", re.DOTALL)


def _shell_word(word: str) -> str:
    """The word after the shell's quote removal: `sent""rook`, `'sent'rook` and `sent\\rook` all
    read as `sentrook`. An unbalanced quote is left as it is."""
    if not any(c in word for c in "'\"\\"):
        return word
    return _QUOTED_PART.sub(lambda m: next(g for g in m.groups() if g is not None), word)


def _shell_script(words: list[str], shells: set[str]) -> str | None:
    """The script of `<shell> [options] -c <script> …`: the first word that is not an option after
    a short-option cluster holding `c` (`-c`, `-lc`, `-ec`). A script file before any `-c` ends
    the shell's options (`bash run.sh -c x` passes `-c` to the script)."""
    if not words or _program_name(words[0]) not in shells:
        return None
    seen_c = False
    takes_value = False
    for tok in words[1:]:
        if tok.startswith(("-", "+")) and len(tok) > 1:
            seen_c = seen_c or (not tok.startswith("--") and "c" in tok[1:])
            takes_value = tok in {"-o", "+o", "-O", "+O"}
        elif seen_c:
            return tok
        elif takes_value:
            takes_value = False
        else:
            return None
    return None


def _eval_script(words: list[str]) -> str | None:
    """The script of `eval <word> …`: the words after quote removal joined by one space, as the
    shell builds the text it runs."""
    if len(words) < 2 or _program_name(words[0]) != "eval":
        return None
    return " ".join(_shell_word(w) for w in words[1:])


def _walk_cli_words(
    words: list[str], line: str, lists: Lists, out: list[tuple[list[str], str]], depth: int = 0
) -> None:
    """Add `(words, line)`, words after quote removal, and the commands of the script it runs as
    shell (a shell's `-c` script, `eval`'s words), nested up to three deep."""
    out.append(([_shell_word(w) for w in words], line))
    if depth >= 3:
        return
    script = _shell_script(words, set(lists.strings("installers", "shell_heads")))
    if script is None:
        script = _eval_script(words)
    if script is None:
        return
    shape = derive_exec_shape(script, lists.path_groups)
    if shape.parse_ok and shape.segments:
        for s in shape.segments:
            inner = [s.head, *s.argv]
            _walk_cli_words(inner, " ".join(inner), lists, out, depth + 1)
    else:
        _walk_cli_words(script.split(), script, lists, out, depth + 1)


def _cli_segments(a: CallAnalysis, lists: Lists) -> list[tuple[list[str], str, int | None]]:
    """`(words, line, segment)` per simple command, words after quote removal, plus the commands of
    any shell `-c` script or `eval` (nested up to three deep), and the commands that inline
    interpreter code runs through its process calls (`_code_process_commands`). `segment` is the
    command's index in the call's parsed shape when the shell runs it directly, None for the rest."""
    out: list[tuple[list[str], str]] = []
    direct: dict[int, int] = {}
    parsed = (
        a.shape is not None
        and a.shape.parse_ok
        and bool(a.shape.segments)
        and not a.inline_code
        and not a.call.code_cell
    )
    for i, (words, line) in enumerate(zip(a.segment_tokens(), a.segment_texts(), strict=True)):
        if parsed:
            direct[len(out)] = i
        _walk_cli_words(words, line, lists, out)
    for language, program in _inline_programs(a, lists):
        for command in _code_process_commands(program, language):
            if isinstance(command, list):
                _walk_cli_words(command, " ".join(command), lists, out, 1)
                continue
            shape = derive_exec_shape(command, lists.path_groups)
            if shape.parse_ok and shape.segments:
                for s in shape.segments:
                    inner = [s.head, *s.argv]
                    _walk_cli_words(inner, " ".join(inner), lists, out, 1)
            else:
                _walk_cli_words(command.split(), command, lists, out, 1)
    return [(words, line, direct.get(k)) for k, (words, line) in enumerate(out)]


def _inline_programs(a: CallAnalysis, lists: Lists) -> list[tuple[str, str]]:
    """`(language, program)` for the code the call brings inline: Hermes `execute_code` (Python),
    and each `python -c PROG`, `node -e PROG`, … stage of a command. A stage's program is read as
    the tool hands it over and, if it differs, also after the shell's quote removal (`\\"` inside
    double quotes, `'"'"'` inside single quotes), so the code is read as the interpreter gets it."""
    out: list[tuple[str, str]] = []
    if a.inline_code and a.command:
        out.append(("python", a.command))
    for head, text in _stage_programs(a.shape, lists):
        out.append(("python" if head.startswith("python") else "script", text))
    return out


def _stage_programs(shape: ExecShape | None, lists: Lists) -> list[tuple[str, str]]:
    """`(head, program)` for each `python -c PROG`, `node -e PROG`, … stage of a parsed command,
    each program as the tool hands it over and, if it differs, after the shell's quote removal."""
    out: list[tuple[str, str]] = []
    if shape is None or not shape.parse_ok:
        return out
    for seg in shape.segments:
        program = inline_program(seg, lists)
        if not program:
            continue
        seen: set[str] = set()
        for text in (program, _DQ_UNESCAPE.sub(r"\1", program), _shell_word(f"'{program}'")):
            if text not in seen:
                seen.add(text)
                out.append((seg.head, text))
    return out


#: The backslash the shell removes inside double quotes.
_DQ_UNESCAPE = re.compile(r"""\\([\\"$`])""")

#: Python's process-running calls, by the name of the function called.
_PY_SHELL_CALLS = frozenset(
    {"system", "popen", "getoutput", "getstatusoutput", "create_subprocess_shell"}
)
_PY_COMMAND_CALLS = frozenset({"run", "call", "check_call", "check_output", "Popen"})
#: `os.exec*`/`os.spawn*`/`posix_spawn*`: a program, then its argv (a list, or one word per argument).
_PY_EXEC_CALLS = frozenset(
    {
        *("execv", "execve", "execvp", "execvpe", "execl", "execle", "execlp", "execlpe"),
        *("spawnv", "spawnve", "spawnvp", "spawnvpe", "spawnl", "spawnle", "spawnlp", "spawnlpe"),
        *("posix_spawn", "posix_spawnp"),
    }
)
_PY_ARGV_CALLS = frozenset({"create_subprocess_exec"})
#: Python source longer than this is not parsed (the text reader still reads it).
_PY_PARSE_MAX = 200_000


def _py_literal(node: Any) -> str | list[str] | None:
    """A string constant (an f-string with nothing interpolated included), or a list or tuple of them."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr) and all(
        isinstance(v, ast.Constant) and isinstance(v.value, str) for v in node.values
    ):
        return "".join(v.value for v in node.values)  # type: ignore[attr-defined]
    if isinstance(node, ast.List | ast.Tuple) and node.elts:
        items = [_py_literal(e) for e in node.elts]
        if all(isinstance(i, str) for i in items):
            return items  # type: ignore[return-value]
    return None


def _py_process_commands(code: str) -> list[str | list[str]] | None:
    """The commands Python code runs through a process call whose arguments are literals, read from
    its syntax tree, so a call only mentioned in a comment or a string is not one. None when the code
    does not parse as Python."""
    if len(code) > _PY_PARSE_MAX:
        return None
    try:
        tree = ast.parse(code)
    except Exception:  # noqa: BLE001 - not Python, too deep, a null byte: read as text instead
        return None
    out: list[str | list[str]] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", None)
        if not isinstance(name, str):
            continue
        args = list(node.args)
        for kw in node.keywords:
            if kw.arg == "args" and not args:
                args.append(kw.value)
        literals = [_py_literal(x) for x in args]
        if name in _PY_EXEC_CALLS:
            # `spawn*` take a mode first; `posix_spawn` and `exec*` a program path: argv follows.
            rest = [x for x in literals[1:] if x is not None]
            if rest and isinstance(rest[0], list):
                out.append(rest[0])
            elif rest and all(isinstance(x, str) for x in rest):
                words = [str(x) for x in rest]
                out.append(words[1:] if name.startswith("spawn") and len(words) > 1 else words)
        elif name in _PY_ARGV_CALLS:
            words = [x for x in literals if isinstance(x, str)]
            if words and len(words) == len(literals):
                out.append(words)
        elif (name in _PY_SHELL_CALLS or name in _PY_COMMAND_CALLS) and literals:
            first = literals[0]
            if first is not None:
                out.append(first)
    return out


#: The process-running calls of Node (`child_process.exec`, `execSync`, `spawn`, `execFile`, …) and,
#: for code that does not parse as Python, Python's, by the name before the bracket.
_PROCESS_CALL = re.compile(
    r"\b(?:system|popen|run|call|check_call|check_output|Popen|getoutput|getstatusoutput"
    r"|create_subprocess_shell|exec|execSync|execFile|execFileSync|spawn|spawnSync)\s*\("
    r"\s*(?:args\s*=\s*)?"
)
#: A string literal: quoted, with Python's prefixes, or a template literal with nothing interpolated.
_CODE_STRING = re.compile(
    r"""[rbuf]{0,2}(?:'([^'\\\n]*(?:\\.[^'\\\n]*)*)'|"([^"\\\n]*(?:\\.[^"\\\n]*)*)")"""
    r"""|`([^`\\$]*(?:(?:\\.|\$(?!\{))[^`\\$]*)*)`""",
    re.IGNORECASE,
)
_CODE_SPACE = re.compile(r"\s*")
_CODE_ESCAPE = re.compile(r"\\(.)", re.DOTALL)
#: The longest literal a process call is read for: a command longer than this is not a CLI form.
_CODE_LITERAL_MAX = 4000


def _code_process_commands(text: str, language: str = "script") -> list[str | list[str]]:
    """The commands inline interpreter code runs through a process call whose arguments are
    literals: `system('cmd')` and `run('cmd', shell=True)` give the shell command `cmd`;
    `run(['a', 'b'])`, `Popen(('a', 'b'))` and Node's `spawn('a', ['b'])` give the argv `[a, b]`.
    Nothing is evaluated: a call built from variables or expressions gives nothing. Python is read
    from its syntax tree (`_py_process_commands`); other code, and Python that does not parse, from
    the text.

    The text reading is linear: each call is read once from its bracket, and the next search starts
    after what it read."""
    if language == "python":
        read = _py_process_commands(text)
        if read is not None:
            return read
    out: list[str | list[str]] = []
    pos = 0
    n = len(text)

    def string_at(i: int) -> tuple[str, int] | None:
        m = _CODE_STRING.match(text, i, min(n, i + _CODE_LITERAL_MAX + 3))
        if m is None:
            return None
        raw = next(g for g in m.groups() if g is not None)
        return (_CODE_ESCAPE.sub(r"\1", raw) if "\\" in raw else raw), m.end()

    def strings_list_at(i: int) -> tuple[list[str], int] | None:
        if i >= n or text[i] not in "[(":
            return None
        close = "]" if text[i] == "[" else ")"
        items: list[str] = []
        j = i + 1
        while True:
            j = _CODE_SPACE.match(text, j).end()  # type: ignore[union-attr]
            if j < n and text[j] == close:
                return (items, j + 1) if items else None
            got = string_at(j)
            if got is None or len(items) >= 64:
                return None
            items.append(got[0])
            j = _CODE_SPACE.match(text, got[1]).end()  # type: ignore[union-attr]
            if j < n and text[j] == ",":
                j += 1
            elif not (j < n and text[j] == close):
                return None

    while pos < n:
        m = _PROCESS_CALL.search(text, pos)
        if m is None:
            break
        i = _CODE_SPACE.match(text, m.end()).end()  # type: ignore[union-attr]
        pos = m.end()
        listed = strings_list_at(i)
        if listed is not None:
            out.append(listed[0])
            pos = listed[1]
            continue
        got = string_at(i)
        if got is None:
            continue
        command, j = got
        pos = j
        k = _CODE_SPACE.match(text, j).end()  # type: ignore[union-attr]
        if k < n and text[k] == ",":
            rest = strings_list_at(_CODE_SPACE.match(text, k + 1).end())  # type: ignore[union-attr]
            if rest is not None:
                out.append([command, *rest[0]])
                pos = rest[1]
                continue
        out.append(command)
    return out


#: Pieces of shell text the parser did not take, in a command: blanks, a newline, a redirection
#: that holds `&`, arithmetic (`$((`, `$[`, `((`), a parameter (`${`), a command substitution
#: (`$(`), a control operator or backtick, a here-string or heredoc operator, a single-quoted or
#: ANSI-C string (an unclosed one runs to the end), a double quote, an escape, or plain text.
_SH_PIECE = re.compile(
    r"(?P<ws>[ \t\r\f\v]+)|(?P<nl>\n)|(?P<redir>[<>]&|&>>?|>\|)"
    r"|(?P<arith>\$\(\(|\$\[)|(?P<param>\$\{)|(?P<sub>\$\()"
    r"|(?P<op>&&|\|\||[;&|()`])|(?P<hs><<<)|(?P<hd><<-?)"
    r"""|(?P<sq>'[^']*'?)|(?P<ansi>\$'[^'\\]*(?:\\.[^'\\]*)*'?)|(?P<dq>")"""
    r"""|(?P<esc>\\.?)|(?P<plain>[^\s;&|()`'"\\<>$]+|[<>$])""",
    re.S,
)
#: Pieces inside double quotes: text, an escape, arithmetic, a parameter, a command substitution
#: (`$(` or a backtick), the closing quote, or a lone `$`.
_SH_DQ_PIECE = re.compile(
    r"""(?P<text>[^"\\$`]+)|(?P<esc>\\.?)|(?P<arith>\$\(\(|\$\[)|(?P<param>\$\{)"""
    r"""|(?P<sub>\$\()|(?P<bq>`)|(?P<end>")|(?P<text2>\$)""",
    re.S,
)
#: Pieces inside arithmetic or a parameter: what nests (brackets, quotes), and the rest.
_SH_SKIP_PIECE = re.compile(r"""[^()\[\]{}'"\\]+|\\.?|'[^']*'?|"[^"\\]*(?:\\.[^"\\]*)*"?|.""", re.S)
_SH_HEREDOC_TAG = re.compile(r"""[ \t]*(?P<q>['"]?)(?P<tag>[\w.-]+)(?P=q)(?=[\s;&|<>]|\Z)""")
_DQ_ESCAPED = frozenset('\\"$`\n')
#: Brackets that close arithmetic or a parameter: the opener's text, its closer and what nests.
_SH_SKIPS = {
    "$((": ("))", "(", ")"),
    "((": ("))", "(", ")"),
    "$[": ("]", "[", "]"),
    "${": ("}", "{", "}"),
}


class _ShFrame:
    """One nesting level of `_shell_commands`: a command list (the top, a `$(…)` or a backtick
    substitution), a double-quoted string, or arithmetic or a parameter being skipped."""

    __slots__ = (
        "close",
        "depth",
        "heredocs",
        "kind",
        "owner",
        "pipe",
        "started",
        "word",
        "words",
    )

    def __init__(self, kind: str, close: str | None = None, owner: _ShFrame | None = None) -> None:
        self.kind = kind
        self.close = close
        self.owner = owner  # the command frame whose word a quote or skip adds to
        self.depth = 0
        self.words: list[str] = []
        self.word: list[str] = []
        self.started = False  # an empty quoted string is still a word
        self.pipe = False  # the next command of this list reads the last one's output
        self.heredocs: list[list[int]] = []  # holders of the current command's position

    def end_word(self) -> None:
        if self.started:
            self.words.append("".join(self.word))
        self.word, self.started = [], False

    def end_command(self, commands: list[list[str]], piped: set[int] | None = None) -> None:
        self.end_word()
        if self.words:
            if self.pipe and piped is not None:
                piped.add(len(commands))
            self.pipe = False
            for holder in self.heredocs:
                holder.append(len(commands))
            commands.append(self.words)
        self.heredocs = []
        self.words = []


def _shell_commands(
    text: str,
    piped: set[int] | None = None,
    bodies: dict[int, list[str]] | None = None,
    unclosed: list[int] | None = None,
) -> list[list[str]]:
    """The simple commands of shell text the parser did not take, as words after quote removal
    (a quoted string stays in its word): split at control operators and newlines, with the
    commands of `$(…)` and backtick substitutions (also inside double quotes) read as commands of
    their own, comments and heredoc bodies left out, and arithmetic and parameters (`$((…))`,
    `$[…]`, `${…}`) kept whole, so a `<<` inside them is no heredoc. One pass over the text.

    A heredoc body ends at a line holding only its tag. One with no such line is read as commands,
    and no later heredoc is looked for: that keeps the pass linear. `unclosed`, when given, gets the
    position of the first command read from such a body and of the command it feeds: unless that
    is a shell reading its commands from it, the body is never run. Unclosed quotes and
    substitutions run to the end.

    `piped`, when given, collects the positions of the commands that read the output of the one
    before them in their list (after a `|`); `bodies`, the heredoc bodies fed to each command."""
    commands: list[list[str]] = []
    stack = [_ShFrame("cmd")]
    # Heredoc tags whose bodies start at the next newline, each with its command's position.
    pending: list[tuple[str, list[int]]] = []
    heredocs = True
    pos, n = 0, len(text)

    def open_skip(opener: str, owner: _ShFrame) -> None:
        owner.started = True
        owner.word.append(opener)
        stack.append(_ShFrame("skip", opener, owner))

    while pos < n:
        f = stack[-1]
        if f.kind == "skip":
            closer, opens, closes = _SH_SKIPS[str(f.close)]
            assert f.owner is not None
            if f.depth == 0 and text.startswith(closer, pos):
                f.owner.word.append(closer)
                pos += len(closer)
                stack.pop()
                continue
            m = _SH_SKIP_PIECE.match(text, pos)
            assert m is not None
            piece = m.group()
            pos = m.end()
            if piece == opens:
                f.depth += 1
            elif piece == closes and f.depth:
                f.depth -= 1
            f.owner.word.append(piece)
            continue
        if f.kind == "dq":
            assert f.owner is not None
            m = _SH_DQ_PIECE.match(text, pos)
            assert m is not None
            kind, piece = m.lastgroup, m.group()
            pos = m.end()
            if kind == "end":
                stack.pop()
            elif kind == "esc":
                f.owner.word.append(piece[1:] if piece[1:2] in _DQ_ESCAPED else piece)
            elif kind == "sub":
                stack.append(_ShFrame("cmd", ")"))
            elif kind == "bq":
                stack.append(_ShFrame("cmd", "`"))
            elif kind in ("arith", "param"):
                open_skip(piece, f.owner)
            else:
                f.owner.word.append(piece)
            continue
        m = _SH_PIECE.match(text, pos)
        assert m is not None  # every character is some piece
        kind, piece = m.lastgroup, m.group()
        if kind == "plain" and not f.started and piece.startswith("#"):
            nl = text.find("\n", pos)
            pos = n if nl < 0 else nl
            continue
        pos = m.end()
        if kind == "ws":
            f.end_word()
        elif kind == "nl":
            f.end_command(commands, piped)
            if pending:
                tags, pending = pending, []
                for tag, holder in tags:
                    # The body: the lines up to one holding only the tag.
                    line_at = start = pos
                    while line_at < n:
                        nl = text.find("\n", line_at)
                        line_end = n if nl < 0 else nl
                        if text[line_at:line_end].strip() == tag:
                            pos = min(n, line_end + 1)
                            if bodies is not None and holder:
                                bodies.setdefault(holder[0], []).append(
                                    text[start : max(start, line_at - 1)]
                                )
                            break
                        line_at = line_end + 1
                    else:
                        heredocs = False
                        if unclosed is not None:
                            # The first command read from the body, and the one fed it (the
                            # last one before it).
                            unclosed[:] = [len(commands), len(commands) - 1]
                        break
        elif kind == "op":
            if piece == f.close:  # the end of a `$(…)` or backtick substitution
                f.end_command(commands, piped)
                stack.pop()
            elif piece == "`":
                f.started = True
                stack.append(_ShFrame("cmd", "`"))
            elif piece == "(" and not f.started and text.startswith("(", pos):
                pos += 1
                open_skip("((", f)
            else:
                f.end_command(commands, piped)
                f.pipe = piece == "|"
        elif kind == "sub":
            f.started = True
            stack.append(_ShFrame("cmd", ")"))
        elif kind in ("arith", "param"):
            open_skip(piece, f)
        elif kind == "dq":
            f.started = True
            stack.append(_ShFrame("dq", owner=f))
        elif kind == "hd":
            f.end_word()
            t = _SH_HEREDOC_TAG.match(text, pos)
            if t is not None and heredocs:
                holder: list[int] = []
                f.heredocs.append(holder)
                pending.append((t.group("tag"), holder))
                pos = t.end()
        elif kind == "hs":
            f.end_word()
        else:
            f.started = True
            if kind == "sq":
                f.word.append(piece[1:-1] if len(piece) > 1 and piece.endswith("'") else piece[1:])
            elif kind == "ansi":
                inner = piece[2:-1] if len(piece) > 2 and piece.endswith("'") else piece[2:]
                f.word.append(_unescape(inner))
            elif kind == "esc":
                if piece == "\\\n":
                    f.started = bool(f.word)  # a line continuation joins, it adds nothing
                else:
                    f.word.append(piece[1:])
            else:
                f.word.append(piece)
    for f in reversed(stack):
        if f.kind == "cmd":
            f.end_command(commands, piped)
    return commands


#: Words that may come before a command's program: wrappers, keywords, `{`, `!` (with their
#: options and an option's value, a function's name, and variable assignments).
_COMMAND_PREFIXES = frozenset(
    {
        *("nice", "time", "timeout", "xargs", "eval", "exec", "command", "builtin", "env"),
        *("sudo", "doas", "nohup", "stdbuf", "coproc", "{", "!"),
        *("then", "do", "else", "elif", "if", "while", "until", "function"),
    }
)
_ASSIGNMENT_WORD = re.compile(r"[A-Za-z_]\w*\+?=")
#: The options that take a value, per wrapper whose options are known.
_PREFIX_VALUE_FLAGS: dict[str, frozenset[str]] = {
    **WRAPPER_VALUE_FLAGS,
    "env": frozenset({"-u", "--unset", "-C", "--chdir", "-S", "--split-string"}),
    "time": frozenset({"-f", "--format", "-o", "--output"}),
}


def _program_at(words: list[str], heads: set[str]) -> int:
    """The position of a command's program after its prefixes (`nice`, `time -p`, `timeout 5`,
    `sudo -u me`, `env X=1`, `{`, `!`, `then`); a host CLI word ends the prefixes."""
    after_option = False
    owed = 0  # bare words a prefix takes after its options: `timeout`'s duration, a function's name
    valued: frozenset[str] | None = None  # the options of the last prefix that take a value
    for i, w in enumerate(words):
        low = w.lower()
        if _program_name(w) in heads:
            return i
        if low in _COMMAND_PREFIXES or _ASSIGNMENT_WORD.match(w):
            after_option = False
            owed = 1 if low in ("timeout", "function") else 0  # `timeout 5`, `function f {`
            valued = _PREFIX_VALUE_FLAGS.get(low)
        elif w.startswith("-") and len(w) > 1:
            # A known wrapper's option takes a value only when it is one that does (`env -i`,
            # `sudo -E`, `timeout --signal=KILL` do not take the next word); another's might.
            after_option = "=" not in w and (valued is None or w in valued)
        elif after_option:
            after_option = False
        elif owed:
            owed -= 1
        else:
            return i
    return len(words)


def _runs_stdin(words: list[str], shells: set[str]) -> bool:
    """Whether a command is a shell that runs the commands on its standard input (`bash`,
    `sudo bash -s`), not a `-c` script."""
    at = _program_at(words, shells)
    return (
        at < len(words)
        and _program_name(words[at]) in shells
        and _shell_script(words[at:], shells) is None
    )


def _unparsed_cli_readings(
    command: str, heads: set[str], lists: Lists, depth: int = 0
) -> list[list[str]]:
    """The host CLI commands a shell command runs, read without the parser (a command over the
    parse limit, or one whose parse is not trusted): each simple command of `_shell_commands`,
    read from its first word (launchers peeled off) and from its program after any prefixes, and
    the commands of a shell `-c` script (nested up to three deep). A host CLI named later in a
    command (`echo run openclaw …`), or inside quotes, heredocs or comments, is not read here
    (`_quoted_cli_readings` reads it)."""
    shells = set(lists.strings("installers", "shell_heads"))
    out: list[list[str]] = []
    unclosed: list[int] = []
    commands = _shell_commands(command, unclosed=unclosed)
    if unclosed and not (unclosed[1] >= 0 and _runs_stdin(commands[unclosed[1]], shells)):
        # The body of a heredoc with no closing line is no command, unless a shell reads it
        # (`bash <<EOF`): the whitespace reading asks about what it names.
        commands = commands[: unclosed[0]]
    for words in commands:
        script = _shell_script(words[_program_at(words, shells) :], shells)
        if script is not None and depth < 3:
            out.extend(_unparsed_cli_readings(script, heads, lists, depth + 1))
        for at in sorted({0, _program_at(words, heads)}):
            tokens = _cli_tokens(words[at:], heads, lists) if at < len(words) else []
            if tokens and tokens[0] in heads:
                out.append(tokens)
    return out


#: A redirection among the words of `_shell_commands`: an optional descriptor (`2`, `&`), then `>`,
#: `>>`, `>|` (a write) or `<` (a read), with its target in the same word or the next one.
_REDIRECT_WORD = re.compile(r"(?:\d+|&)?(?P<op>>\||>>?|<)(?P<target>.*)", re.S)
#: Words that end a compound command, read past to the command after them.
_CLOSERS = frozenset({"}", "fi", "done", "esac"})
#: The longest path a `cd` takes (Linux `PATH_MAX`). In a command the scan does not parse, a
#: working folder whose path grows past it is not placed (`_UNPLACED`): the files written relative
#: to it that name a host config are asked.
_PATH_MAX = 4096
_UNPLACED = "<unplaced folder>"


class _UnparsedSegment(NamedTuple):
    seg: ExecSegment
    stdin: str | None  # the file a `<` feeds it
    piped: bool  # it reads the output of the command before it
    heredoc: str  # the bodies of the heredocs fed to it
    unsure: bool  # read from a heredoc body with no closing line, which the shell never runs


#: The head of an unparsed segment that is only a redirection after a compound command
#: (`{ …; } > f`, `( … ) > f`, `done > f`, `fi > f`): it writes what the compound's last command
#: printed.
_COMPOUND = "{…}"
#: Commands that print text the scan does not read and carry no script of their own: a host file
#: written from what they print is asked (besides `blind_output_heads`).
_DATA_FILTERS = frozenset(
    {"sort", "uniq", "grep", "egrep", "fgrep", "rg", "cut", "tr", "paste", "join", "rev", "fold"}
)


def _unparsed_segments(text: str, shells: set[str]) -> list[_UnparsedSegment]:
    """The simple commands of shell text the parser did not take, as the segments a parse gives
    (head, words after quote removal, flags, positional words, write-redirect targets), with the
    file a `<` feeds each and whether a pipe does: each simple command of `_shell_commands` read
    from its program after any prefixes (`nice`, `sudo -u me`, `env X=1`, `{`, `then`, an
    assignment), its redirections taken out of its words. A write to a descriptor (`2>&1`) or to
    `/dev/null` names no file, as in the parse. Linear in the text."""
    out: list[_UnparsedSegment] = []
    piped: set[int] = set()
    bodies: dict[int, list[str]] = {}
    unclosed: list[int] = []
    commands = _shell_commands(text, piped, bodies, unclosed)
    for index, words in enumerate(commands):
        # A heredoc body with no closing line is never run, unless a shell reads it.
        unsure = (
            bool(unclosed)
            and index >= unclosed[0]
            and not (unclosed[1] >= 0 and _runs_stdin(commands[unclosed[1]], shells))
        )
        kept: list[str] = []
        redirects: list[str] = []
        stdin = None
        i, n = 0, len(words)
        while i < n:
            m = _REDIRECT_WORD.fullmatch(words[i])
            i += 1
            if m is None:
                kept.append(words[i - 1])
                continue
            target = m.group("target")
            if not target and i < n:
                target, i = words[i], i + 1
            if not target or target.startswith("&") or target.isdigit():
                continue
            if m.group("op") == "<":
                stdin = stdin or target
            elif target not in ("/dev/null", "/dev/zero"):
                redirects.append(target)
        at = _program_at(kept, set())
        while at < len(kept) and kept[at] in _CLOSERS:
            at += 1
        heredoc = "\n".join(bodies.get(index, ()))
        if at >= len(kept):
            if redirects:
                # A redirection of a compound command (`{ …; } > f`, `( … ) > f`, `done > f`).
                seg = ExecSegment(head=_COMPOUND, redirects=redirects)
                out.append(_UnparsedSegment(seg, stdin, index in piped, heredoc, unsure))
            continue
        argv = kept[at + 1 :]
        seg = ExecSegment(
            head=os.path.basename(kept[at]).lower(),
            argv=argv,
            flags=[w for w in argv if w.startswith("-") and w != "-"],
            positional=[w for w in argv if not w.startswith("-") or w == "-"],
            redirects=redirects,
            env_assignments=[w for w in kept[:at] if _ASSIGNMENT_WORD.match(w)],
        )
        out.append(_UnparsedSegment(seg, stdin, index in piped, heredoc, unsure))
    return out


#: What separates the words of the backstop reading: blanks and the shell's operator characters.
_LOOSE_SPLIT = re.compile(r"[\s;&|()<>`]+")


def _quoted_cli_readings(command: str, heads: set[str], lists: Lists) -> list[list[str]]:
    """The host CLI commands named anywhere in the text: its words split at blanks and operator
    characters, read from every word that names a host CLI up to the next one (so every word is
    read once). Also those inside quotes, heredocs, comments or the middle of a command (a prompt,
    a commit message, a document, `echo run openclaw …`), which the shell may not run."""
    words: list[str] = []
    for w in _LOOSE_SPLIT.split(command):
        w = _shell_word(w).lstrip("${!")
        if w.count("'") % 2 or w.count('"') % 2:
            w = w.strip("'\"")  # a quote opened or closed in another word
        if w:
            words.append(w)
    starts = [i for i, w in enumerate(words) if _program_name(w) in heads]
    out: list[list[str]] = []
    if not starts:
        return out
    for lo, hi in zip(starts, [*starts[1:], len(words)], strict=True):
        tokens = _cli_tokens(words[lo:hi], heads, lists)
        if tokens and tokens[0] in heads:
            out.append(tokens)
    return out


# Runtime options after which the rest is inline code, not a script path (`node -e '…'`); a
# short-option cluster holding `e` or `p` (`-pe`) counts too.
_INLINE_CODE_FLAGS = frozenset({"-e", "--eval", "-p", "--print"})


#: The launcher lists `_cli_tokens` reads, built once per `Lists` (the last one seen): a long
#: unparsed command calls it once per simple command.
_CLI_LAUNCH_CACHE: list[tuple[Lists, Any]] = []


def _cli_launch_lists(lists: Lists) -> Any:
    if _CLI_LAUNCH_CACHE and _CLI_LAUNCH_CACHE[0][0] is lists:
        return _CLI_LAUNCH_CACHE[0][1]
    built = (
        [
            [str(w).lower() for w in words]
            for words in lists.get("guardrail", "cli_launchers", default=[]) or []
        ],
        lists.patterns("guardrail", "cli_module_runner_patterns"),
        {
            str(k).lower(): str(v).lower()
            for k, v in (lists.get("guardrail", "cli_modules", default={}) or {}).items()
        },
        lists.patterns("guardrail", "cli_script_runner_patterns"),
        {
            str(head).lower(): lists.patterns(
                "guardrail", "cli_scripts", str(head), "path_patterns"
            )
            for head in lists.get("guardrail", "cli_scripts", default={}) or {}
        },
    )
    built = (*built, frozenset(words[0] for words in built[0] if words))
    _CLI_LAUNCH_CACHE[:] = [(lists, built)]
    return built


def _cli_tokens(tokens: list[str], heads: set[str], lists: Lists) -> list[str]:
    """The words of one simple command from the CLI head on, launchers (`uv run`, `npx`, `exec`,
    `python -m <module>`, `node <entry script>`, …) and their options peeled off. Unchanged, bar
    the head's name, when the command is not a known CLI behind launchers."""
    if not tokens:
        return tokens
    launchers, runners, modules, script_runners, scripts, firsts = _cli_launch_lists(lists)
    first = _program_name(tokens[0])
    if (
        first not in heads
        and first not in firsts
        and not _match_any(runners, first)
        and not _match_any(script_runners, first)
    ):
        return [first, *tokens[1:]]  # no CLI and no launcher: the common case, kept cheap

    def launches(name: str) -> bool:
        return (
            name in heads
            or bool(_match_any(runners, name))
            or bool(_match_any(script_runners, name))
            or any(name == words[0] for words in launchers)
        )

    current = tokens
    for _ in range(4):
        name = _program_name(current[0])
        if name in heads:
            return [name, *current[1:]]
        following: list[str] | None = None
        if _match_any(runners, name):
            for i in _after_options(current, 1):
                tok = current[i]
                if tok.startswith("-c"):
                    break  # the interpreter's options end at `-c <code>`
                if tok == "-m" and i + 1 < len(current):
                    module, rest = current[i + 1].lower(), current[i + 2 :]
                elif tok.startswith("-m") and len(tok) > 2:
                    module, rest = tok[2:].lower(), current[i + 1 :]
                else:
                    continue
                for prefix, head in modules.items():
                    if module == prefix or module.startswith(prefix + "."):
                        following = [head, *rest]
                break
        elif _match_any(script_runners, name):
            for i in _after_options(current, 1):
                tok = current[i]
                if tok.split("=", 1)[0] in _INLINE_CODE_FLAGS or (
                    tok.startswith("-") and not tok.startswith("--") and set(tok[1:]) & {"e", "p"}
                ):
                    break
                head = next((h for h, p in scripts.items() if _match_any(p, tok)), None)
                if head is not None and not tok.startswith("-"):
                    following = [head, *current[i + 1 :]]
                    break
        else:
            for words in launchers:
                n = len(words)
                if len(current) <= n or name != words[0]:
                    continue
                if [t.lower() for t in current[1:n]] != words[1:]:
                    continue
                # The last launchable word wins: in `npx -p openclaw openclaw …` the first is the
                # value of `-p`. (The words are cut once, at the end: a cut per launchable word is
                # quadratic in a long run of `-p openclaw`.)
                last = None
                for i in _after_options(current, n):
                    if launches(_program_name(current[i])):
                        last = i
                if last is not None:
                    following = current[last:]
                break
        if following is None:
            break
        current = following
    return [_program_name(tokens[0]), *tokens[1:]]


# ------------------------------------------------------------------ C4*: approval loosening
#
# Two tiers. A known approval setting changed to a looser value in a host file or command, or a
# broad allowlist entry, takes the block floor (`guardrail.approval_loosening`). What the scan
# can only infer (a script's loose words, a host file replaced blind, an `$include` file, an edit
# fragment whose section cannot be decided, code whose write target cannot be resolved) takes a
# review floor (`guardrail.approval_loosening_review`): the owner is always asked, and the floor
# never blocks.

BLOCK, REVIEW = "block", "review"


@dataclass(frozen=True)
class _Setting:
    #: Finds `key: value` with the key in group `k` and the value in group `v`.
    rx: re.Pattern[str]
    #: The same key in a launchd plist (`<key>K</key><string>V</string>`).
    plist: re.Pattern[str]
    keys: re.Pattern[str]
    value: re.Pattern[str]
    where: str  # env | tree | config
    host: str | None
    parents: re.Pattern[str] | None
    old_values: re.Pattern[str] | None
    bare: bool
    ambiguous: bool
    #: `key:value` pairs only this setting's section has: beside one, an `ambiguous` key in a
    #: fragment with no enclosing key counts.
    siblings: re.Pattern[str] | None = None


@dataclass(frozen=True)
class _StateDb:
    """The host's state database holding its approvals (`approval_loosening.state_db`)."""

    host: str
    files: re.Pattern[str]
    basename: re.Pattern[str]
    table: str
    #: A write statement naming any table; group `t` is the table.
    writes: re.Pattern[str]
    #: Columns as the approvals settings they hold, longest name first.
    columns: tuple[tuple[re.Pattern[str], str], ...]
    writers: re.Pattern[str]
    connect: re.Pattern[str]


@dataclass(frozen=True)
class _Tree:
    host: str
    root: str  # regex source with `{home}`


#: A code call naming the file it changes: (regex up to its `(`, call|method, argument, needs a write mode).
_CodeSink = tuple[re.Pattern[str], str, int, bool]


@dataclass(frozen=True)
class _LooseningRules:
    """`guardrail.approval_loosening`, compiled."""

    settings: tuple[_Setting, ...]
    #: Every setting's key at once: one pass finds where a setting can start.
    any_key: re.Pattern[str]
    allow_tree: dict[str, re.Pattern[str]]
    allow_approvals: re.Pattern[str] | None
    broad: tuple[re.Pattern[str], ...]
    trees: tuple[_Tree, ...]
    tree_exclusions: tuple[re.Pattern[str], ...]
    approvals_files: tuple[re.Pattern[str], ...]
    main_config_files: dict[str, re.Pattern[str]]
    include_files: dict[str, re.Pattern[str]]
    env_files: tuple[re.Pattern[str], ...]
    doc_files: tuple[re.Pattern[str], ...]
    loose_values: tuple[re.Pattern[str], ...]
    approval_keys: tuple[re.Pattern[str], ...]
    inplace_heads: frozenset[str]
    code_sinks: tuple[_CodeSink, ...]
    code_commands: tuple[re.Pattern[str], ...]
    replace_heads: frozenset[str]
    cd_heads: frozenset[str]
    blind_heads: frozenset[str]
    download_flags: frozenset[str]
    download_letters: dict[str, str]
    unset_paths: tuple[re.Pattern[str], ...]
    replaced_objects: tuple[re.Pattern[str], ...]
    approvals_cli: tuple[dict[str, Any], ...]
    launch_flags: dict[str, frozenset[str]]
    env: tuple[re.Pattern[str], ...]
    state_db: _StateDb | None = None


_LOOSENING_CACHE: dict[int, tuple[Any, _LooseningRules]] = {}


def _compile_code_sinks(entries: Any) -> tuple[_CodeSink, ...]:
    """`code_sinks`-shaped list entries (`call` or `method`, `arg`, `mode`), compiled."""
    return tuple(
        (
            re.compile(
                r"(?:" + str(c["call"]) + r")\s*\("
                if c.get("call")
                else r"\.(?:" + str(c["method"]) + r")\s*\("
            ),
            "call" if c.get("call") else "method",
            int(c.get("arg", 1)),
            bool(c.get("mode")),
        )
        for c in entries or ()
    )


_CODE_CHANGE_CACHE: dict[int, tuple[Any, tuple[_CodeSink, ...]]] = {}


def _code_change_calls(lists: Lists) -> tuple[_CodeSink, ...]:
    raw = lists.get("guardrail", "code_change_calls", default=[]) or []
    cached = _CODE_CHANGE_CACHE.get(id(raw))
    if cached is None or cached[0] is not raw:
        cached = (raw, _compile_code_sinks(raw))
        _CODE_CHANGE_CACHE[id(raw)] = cached
    return cached[1]


_VALUE = r"""[ \t]*[:=][ \t]*(?:&\w+[ \t]+|!!?\w+[ \t]+)*["']?(?P<v>[^\s"',;}\]#)/\\<]+)"""


def _key_regex(keys: str) -> re.Pattern[str]:
    # Keys are case-sensitive in JSON, YAML and the environment, and a case-sensitive pattern
    # lets the engine scan for its literal prefix: a large body stays fast.
    return re.compile(r"""(?<![\w-])["']?(?:""" + keys + r""")["']?[ \t]*[:=][ \t]*""")


def _loosening_rules(lists: Lists) -> _LooseningRules:
    raw = lists.get("guardrail", "approval_loosening", default={}) or {}
    cached = _LOOSENING_CACHE.get(id(raw))
    if cached is not None and cached[0] is raw:
        return cached[1]

    def rx(source: Any) -> re.Pattern[str] | None:
        return re.compile(str(source), re.IGNORECASE) if source else None

    def rxs(key: str) -> tuple[re.Pattern[str], ...]:
        return tuple(re.compile(str(p), re.IGNORECASE) for p in raw.get(key) or ())

    def by_host(key: str) -> dict[str, re.Pattern[str]]:
        return {str(h): re.compile(str(p), re.IGNORECASE) for h, p in (raw.get(key) or {}).items()}

    settings = []
    for s in raw.get("settings") or []:
        keys = str(s["key"])
        settings.append(
            _Setting(
                rx=re.compile(r"""(?<![\w-])["']?(?P<k>""" + keys + r""")["']?""" + _VALUE),
                plist=re.compile(
                    r"<key>\s*(?P<k>"
                    + keys
                    + r")\s*</key>\s*<string>\s*(?P<v>[^<\s]+)\s*</string>",
                    re.IGNORECASE,
                ),
                keys=re.compile(keys),
                value=re.compile(str(s["value"]), re.IGNORECASE),
                where=str(s.get("where", "config")),
                host=str(s["host"]) if s.get("host") else None,
                parents=rx(s.get("parents")),
                old_values=rx(s.get("old_values")),
                bare=bool(s.get("bare")),
                ambiguous=bool(s.get("ambiguous")),
                siblings=re.compile(str(s["siblings"])) if s.get("siblings") else None,
            )
        )
    keys = raw.get("allowlist_keys") or {}
    tree_keys = keys.get("tree") or {}

    def pats(key: str) -> tuple[re.Pattern[str], ...]:
        return lists.patterns("guardrail", "approval_loosening", key)

    rules = _LooseningRules(
        settings=tuple(settings),
        any_key=_key_regex("|".join(str(s["key"]) for s in raw.get("settings") or []) or "(?!)"),
        allow_tree={str(h): _key_regex(str(k)) for h, k in tree_keys.items()},
        allow_approvals=_key_regex(str(keys["approvals"])) if keys.get("approvals") else None,
        # Whole entries only: anchored, so no search ever tries them from every position.
        broad=tuple(
            re.compile(r"\A(?:" + p.pattern + r")\Z", p.flags) for p in pats("broad_entry_patterns")
        ),
        trees=tuple(_Tree(str(t["host"]), str(t["root"])) for t in raw.get("host_trees") or ()),
        tree_exclusions=rxs("tree_exclusions"),
        approvals_files=rxs("approvals_files"),
        main_config_files=by_host("main_config_files"),
        include_files=by_host("include_files"),
        env_files=rxs("env_files"),
        doc_files=rxs("doc_files"),
        loose_values=pats("loosening_value_patterns"),
        approval_keys=pats("approval_key_patterns"),
        inplace_heads=frozenset(str(h) for h in raw.get("inplace_heads") or ()),
        code_sinks=_compile_code_sinks(raw.get("code_sinks")),
        code_commands=pats("code_command_patterns"),
        replace_heads=frozenset(str(h) for h in raw.get("replace_heads") or ()),
        cd_heads=frozenset(str(h) for h in raw.get("cd_heads") or ()),
        blind_heads=frozenset(str(h) for h in raw.get("blind_output_heads") or ()),
        download_flags=frozenset(str(f) for f in raw.get("download_output_flags") or ()),
        download_letters={
            str(h): str(c) for h, c in (raw.get("download_output_letters") or {}).items()
        },
        unset_paths=rxs("unset_paths"),
        replaced_objects=rxs("replaced_objects"),
        approvals_cli=tuple(raw.get("approvals_cli") or ()),
        launch_flags={
            str(head).lower(): frozenset(str(f) for f in flags or ())
            for head, flags in (raw.get("launch_flags") or {}).items()
        },
        env=pats("env_assignment_patterns"),
        state_db=_state_db_rules(raw.get("state_db")),
    )
    _LOOSENING_CACHE[id(raw)] = (raw, rules)
    return rules


# A statement that writes a table: group `t` is the table (a schema prefix and quotes skipped).
_SQL_WRITE = (
    r"""(?:\b(?:UPDATE(?:\s+OR\s+\w+)?|(?:INSERT(?:\s+OR\s+\w+)?|REPLACE)\s+INTO|DELETE\s+FROM|"""
    r"""DROP\s+TABLE(?:\s+IF\s+EXISTS)?|ALTER\s+TABLE)\s+|\.import\s+(?:--?\w+\s+)*\S+\s+)"""
    r"""(?:["`\[]?\w+["`\]]?\.)?["`\[]?(?P<t>\w+)"""
)


def _state_db_rules(raw: Any) -> _StateDb | None:
    if not raw:
        return None
    columns = sorted((raw.get("columns") or {}).items(), key=lambda kv: -len(str(kv[0])))
    return _StateDb(
        host=str(raw["host"]),
        files=re.compile(str(raw["files"]), re.IGNORECASE),
        basename=re.compile(str(raw["basename"]), re.IGNORECASE),
        table=str(raw["table"]).lower(),
        writes=re.compile(_SQL_WRITE, re.IGNORECASE),
        columns=tuple(
            (re.compile(r"\b" + re.escape(str(c)) + r"\b", re.IGNORECASE), str(k))
            for c, k in columns
        ),
        writers=re.compile(str(raw["writers"])),
        connect=re.compile(str(raw["connect"])),
    )


_SQL_LITERAL = re.compile(r"'((?:[^'\n]|'')*)'")
#: `json_set(raw_json, '$.defaults.ask', 'off')`: a path and the value set there.
_SQL_JSON_PATH = re.compile(r"""'\$\.(?P<p>[^'\n]+)'\s*,\s*(?:'(?P<v>[^'\n]*)'|(?P<n>[\w.-]+))""")
#: `json_object('security', 'full')`: a key and its value.
_SQL_PAIR = re.compile(r"""'(?P<k>[\w-]+)'\s*,\s*'(?P<v>[^'\n]*)'""")
_SQL_INSERT = re.compile(r"""\((?P<cols>[^()]*)\)\s*VALUES\s*\(""", re.IGNORECASE)
#: A database a `sqlite3` script opens or attaches.
_SQL_OPEN = re.compile(
    r"""(?:\A|[\n;])[ \t]*\.open[ \t]+(?:--?\w+[ \t]+)*["']?(?P<o>[^\s"';]+)|"""
    r"""\bATTACH[ \t]+(?:DATABASE[ \t]+)?["'](?P<a>[^"'\n]+)["']""",
    re.IGNORECASE,
)
#: `sqlite3` options that take a value (`-cmd` runs its value as SQL).
_SQLITE_VALUED = frozenset(
    {"cmd", "separator", "newline", "nullvalue", "init", "mmap", "pagecache", "lookaside", "vfs"}
    | {"maxsize", "heap", "escape"}
)
_SQL_BUDGET = 8000  # characters read per statement
#: Where a write statement's values end.
_SQL_END = re.compile(r";|\bWHERE\b|\bRETURNING\b", re.IGNORECASE)
#: A database URI (`file:/path?mode=rw`) as its path.
_SQL_URI = re.compile(r"\Afile:(?://localhost)?(?P<p>[^?#]*)")


def _sql_writes(text: str, db: _StateDb) -> list[str]:
    """The statements in `text` that write the approvals table, each up to its `;`, the end of
    the text, or its `WHERE` or `RETURNING` clause (a condition is not a value written)."""
    out: list[str] = []
    for n, m in enumerate(db.writes.finditer(text)):
        if n >= _SINK_MATCHES:
            break
        if m.group("t").lower() != db.table:
            continue
        body = text[m.start() : m.end() + _SQL_BUDGET]
        cut = _SQL_END.search(body, m.end() - m.start())
        out.append(body[: cut.start()] if cut else body)
    return out


def _sql_settings(statement: str, db: _StateDb) -> str:
    """A statement as settings text: its columns named as the settings they hold, `json_set`
    paths and `json_object` pairs as `key: value` lines, insert columns beside their values, and
    the contents of its string literals (the approvals document in `raw_json`)."""
    text = statement.replace('\\"', '"')
    for rx, key in db.columns:
        text = rx.sub(key, text)
    lines = [text]
    for m in _SQL_JSON_PATH.finditer(text):
        leaf = re.split(r"[.\[\]]+", m.group("p").strip(".[]"))[-1].strip("\"'")
        value = m.group("v") if m.group("v") is not None else m.group("n")
        lines.append(f"{leaf}: {value}")
    for n, m in enumerate(re.finditer(r"json_object\s*\(", text, re.IGNORECASE)):
        if n >= _SINK_MATCHES:
            break
        for pair in _SQL_PAIR.finditer(text, m.end(), m.end() + _SCAN_BUDGET):
            lines.append(f"{pair.group('k')}: {pair.group('v')}")
    insert = _SQL_INSERT.search(text)
    if insert:
        columns = [c.strip().strip('"`[]') for c in insert.group("cols").split(",")]
        values = _call_args(text, insert.end() - 1)
        lines += [f"{c}: {v}" for c, v in zip(columns, values, strict=False)]
    lines += [m.group(1).replace("''", "'") for m in _SQL_LITERAL.finditer(text)]
    return "\n".join(lines)


def _sqlite_cli(args: list[str]) -> tuple[str | None, list[str], str | None]:
    """A `sqlite3` command's database, the SQL it runs (its arguments after the database, and
    `-cmd` values), and the `-init` script it reads."""
    db: str | None = None
    sql: list[str] = []
    init: str | None = None
    i = 0
    while i < len(args):
        a = args[i]
        if a.startswith("-") and len(a) > 1:
            name = a.lstrip("-")
            if name in _SQLITE_VALUED and i + 1 < len(args):
                if name == "cmd":
                    sql.append(args[i + 1])
                elif name == "init":
                    init = args[i + 1]
                i += 2
                continue
        elif db is None:
            db = a
        else:
            sql.append(a)
        i += 1
    return db, sql, init


#: A `sqlite3` script that reads SQL from a file (`.read file`).
_SQL_READ = re.compile(
    r"(?:\A|[\n;])[ \t]*\.(?:read|restore(?:[ \t]+\w+(?=[ \t]+\S))?)[ \t]+[\"']?(?P<f>[^\s\"';]+)"
)
#: `sqlite3 …` with its stdin redirected from a file or a process substitution (quoted text
#: taken out first; a heredoc is read).
_SQLITE_STDIN = re.compile(
    r"\bsqlite3\b(?P<args>[^;&|\n<]*)(?<![<\d])<(?![<&])[ \t]*(?P<f><\(|[^\s<(]\S*)"
)
#: Files that hold no SQL: `-init /dev/null` skips `~/.sqliterc`, `< /dev/null` closes stdin.
_NO_SQL = frozenset({"/dev/null"})
_QUOTED = re.compile(r"'[^']*'" + r'|"(?:[^"\\]|\\.)*"')


@dataclass(frozen=True)
class _Where:
    """Where a file or command sits for this floor."""

    classes: frozenset[str]  # tree, env, approvals, main, include
    host: str | None = None
    fmt: str = "auto"  # json | yaml | auto
    #: Code or content the host does not read as settings (`skills/`, `node_modules/`, …).
    excluded: bool = False

    def __bool__(self) -> bool:
        return bool(self.classes)


def _path_flags(ctx: Context) -> int:
    """A case-insensitive file system names one file however the case is written."""
    return re.IGNORECASE if ctx.prepared.planir.host.os in ("macos", "windows") else 0


@functools.lru_cache(maxsize=64)
def _tree_roots(
    trees: tuple[_Tree, ...], home: str, ws: str, flags: int
) -> tuple[tuple[_Tree, re.Pattern[str], bool], ...]:
    """Each host tree with its root compiled once rather than for every path a call names: the tree,
    a pattern for a file under it (its path below the root in `rel`), and whether the workspace `ws`
    sits strictly inside it."""
    home = re.escape(home.rstrip("/"))
    out = []
    for tree in trees:
        root = tree.root.replace("{home}", home)
        under = re.compile(r"(?:" + root + r")/(?P<rel>.+)\Z", flags)
        out.append((tree, under, bool(ws) and under.match(ws) is not None))
    return tuple(out)


def _host_where(value: str, rules: _LooseningRules, ctx: Context) -> _Where:
    """`tree` (a host tree), `approvals`, `main` and `include` (host files at a tree root), and
    `env` (a file that sets the environment a host starts with, or a host tree). Documentation is
    none of them."""
    if _match_any(rules.doc_files, value):
        return _Where(frozenset())
    ws = ctx.prepared.workspace_root.rstrip("/")
    classes: set[str] = set()
    host: str | None = None
    excluded = False
    for tree, under, ws_in in _tree_roots(rules.trees, ctx.prepared.home, ws, _path_flags(ctx)):
        m = under.match(value)
        if m is None:
            continue
        # The workspace excludes its files only when it sits strictly inside this tree.
        if ws_in and (value == ws or value.startswith(ws + "/")):
            continue
        rel = m.group("rel")
        host = tree.host
        excluded = _match_any(rules.tree_exclusions, rel) is not None
        classes |= {"tree"} if excluded else {"tree", "env"}
        if any(p.fullmatch(rel) for p in rules.approvals_files):
            classes.add("approvals")
        main = rules.main_config_files.get(tree.host)
        if main is not None and main.fullmatch(rel):
            classes.add("main")
        include = rules.include_files.get(tree.host)
        if include is not None and include.fullmatch(rel) and not classes & {"main", "approvals"}:
            classes.add("include")
        break
    if _match_any(rules.env_files, value):
        classes.add("env")
    ext = os.path.splitext(value)[1].lower()
    fmt = "yaml" if ext in (".yaml", ".yml") else "json" if ext in (".json", ".json5") else "auto"
    return _Where(frozenset(classes), host, fmt, excluded)


def _tree_file(
    value: str, host: str, rel: re.Pattern[str], rules: _LooseningRules, ctx: Context
) -> bool:
    """Whether `value` is the file `rel` (relative to a tree root) in one of `host`'s trees."""
    ws = ctx.prepared.workspace_root.rstrip("/")
    for tree, under, _ in _tree_roots(rules.trees, ctx.prepared.home, ws, _path_flags(ctx)):
        if tree.host != host:
            continue
        m = under.match(value)
        if m is not None and rel.fullmatch(m.group("rel")):
            return True
    return False


_UNICODE_ESCAPE = re.compile(r"\\u([0-9a-fA-F]{4})")


def _decode(text: str) -> str:
    """`\\uXXXX` escapes decoded, so `"\\u006dode"` reads as `"mode"`."""
    if "\\u" not in text:
        return text
    return _UNICODE_ESCAPE.sub(lambda m: chr(int(m.group(1), 16)), text)


_IDENT = re.compile(r"[A-Za-z_$][\w$-]*")
#: A position inside a string or a comment: not a setting.
_INSIDE = None


def _json_contexts(text: str, positions: list[int]) -> dict[int, list[str] | None]:
    """The keys enclosing each position (nearest first) in JSON or JSON5, one forward pass:
    strings, `//` and `/* */` comments skipped, unquoted keys read. A container with no key (a
    list item) adds nothing. A position inside a string or a comment maps to `None`, except at
    a segment of a dotted key (`"tools.exec.mode": …`), where the segments before it enclose it.
    A dotted key's segments each enclose what its value holds."""
    out: dict[int, list[str] | None] = {}
    want = sorted(set(positions))
    w = 0
    last: str | None = None  # the last string or identifier, a key if `:` follows
    pending: str | None = None  # the key whose value comes next
    i, n = 0, len(text)

    flat: list[str] = []  # the enclosing keys as segments, outermost first
    sizes: list[int] = []  # per open container, the segments its key added

    def enclosing() -> list[str]:
        return flat[::-1]

    def skip_to(j: int) -> None:
        nonlocal w
        while w < len(want) and want[w] < j:
            out[want[w]] = _INSIDE
            w += 1

    while i < n and w < len(want):
        while w < len(want) and want[w] <= i:
            out[want[w]] = enclosing()
            w += 1
        ch = text[i]
        if ch in "\"'":
            j = i + 1
            while j < n and text[j] != ch:
                j += 2 if text[j] == "\\" else 1
            last = text[i + 1 : j]
            if "." in last and w < len(want) and want[w] <= j:
                k = j + 1
                while k < n and text[k] in " \t\r\n":
                    k += 1
                if k < n and text[k] == ":":
                    outer = enclosing()
                    while w < len(want) and want[w] <= j:
                        prefix = text[i + 1 : want[w]]
                        if prefix.endswith("."):
                            segs = [seg for seg in prefix.split(".") if seg]
                            out[want[w]] = segs[::-1] + outer
                        else:
                            out[want[w]] = _INSIDE
                        w += 1
            skip_to(j + 1)
            i = j + 1
            continue
        if text.startswith("//", i):
            j = text.find("\n", i)
            j = n if j < 0 else j
            skip_to(j)
            i = j
            continue
        if text.startswith("/*", i):
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            skip_to(j)
            i = j
            continue
        if ch == ":":
            pending, last = last, None
        elif ch in "{[":
            segs = [seg for seg in pending.split(".") if seg] if pending else []
            flat.extend(segs)
            sizes.append(len(segs))
            pending = last = None
        elif ch in "}]":
            if sizes:
                drop = sizes.pop()
                if drop:
                    del flat[-drop:]
            pending = last = None
        elif ch == ",":
            pending = last = None
        elif not ch.isspace():
            m = _IDENT.match(text, i)
            if m:
                last = m.group(0)
                i = m.end()
                continue
        i += 1
    for p in want[w:]:
        out[p] = enclosing()
    return out


_YAML_KEY = re.compile(r"""(?:-\s+)?["']?([\w$.-]+)["']?\s*:(?:\s+(.*))?\Z""")
# Anchors and tags before a value; possessive, so a failed match never backtracks into them.
_YAML_OPENER = re.compile(r"""(?:(?:&\w++|!!?[\w/]++)\s*+)*+\Z""")
_YAML_BLOCK_SCALAR = re.compile(r"""(?:(?:&\w++|!!?[\w/]++)\s*+)*+[|>][+-]?\d*\s*\Z""")


def _yaml_strip_comment(line: str) -> str:
    """The line without a `#` comment (outside quotes), the same length."""
    if "#" not in line:
        return line
    quote = ""
    for i, ch in enumerate(line):
        if quote:
            if ch == quote:
                quote = ""
        elif ch in "\"'":
            quote = ch
        elif ch == "#" and (i == 0 or line[i - 1].isspace()):
            return line[:i] + " " * (len(line) - i)
    return line


def _yaml_contexts(text: str, positions: list[int]) -> dict[int, list[str] | None]:
    """The keys enclosing each position by YAML indentation (nearest first), one forward pass;
    comments, anchors (`&a`) and tags (`!!map`) skipped. A position inside a comment or a block
    scalar (`|`, `>`) maps to `None`."""
    out: dict[int, list[str] | None] = {}
    want = sorted(set(positions))
    w = 0
    stack: list[tuple[int, str]] = []
    scalar_indent: int | None = None  # inside a block scalar opened at this indent
    offset = 0
    for raw_line in text.split("\n"):
        if w >= len(want):
            break
        end = offset + len(raw_line)
        line = _yaml_strip_comment(raw_line)
        stripped = line.strip()
        indent = len(line) - len(line.lstrip(" \t"))
        if scalar_indent is not None and (not stripped or indent > scalar_indent):
            while w < len(want) and want[w] <= end:
                out[want[w]] = _INSIDE
                w += 1
            offset = end + 1
            continue
        scalar_indent = None
        if stripped:
            while stack and stack[-1][0] >= indent:
                stack.pop()
            code_end = offset + len(line.rstrip())
            while w < len(want) and want[w] <= end:
                out[want[w]] = [k for _, k in reversed(stack)] if want[w] < code_end else _INSIDE
                w += 1
            m = _YAML_KEY.match(stripped)
            if m:
                rest = (m.group(2) or "").strip()
                if _YAML_BLOCK_SCALAR.match(rest):
                    scalar_indent = indent
                elif _YAML_OPENER.match(rest):
                    stack.append((indent, m.group(1)))
        else:
            while w < len(want) and want[w] <= end:
                out[want[w]] = [k for _, k in reversed(stack)]
                w += 1
        offset = end + 1
    for p in want[w:]:
        out[p] = []
    return out


_YAML_EXPLICIT = re.compile(
    r"^(?P<i>[ \t]*)\?[ \t]+(?P<k>[^\n]+)\n(?P=i):[ \t]*(?P<rest>[^\n]*)", re.M
)
_YAML_ANCHOR = re.compile(
    r"""^(?P<i>[ \t]*)(?:-[ \t]+)?["']?[\w$.-]+["']?[ \t]*:[ \t]*&(?P<a>[\w-]+)[ \t]*$""", re.M
)
_YAML_MERGE = re.compile(
    r"^(?P<i>[ \t]*)<<[ \t]*:[ \t]*(?P<refs>\*[\w-]+|\[[^\]\n]*\])[ \t]*$", re.M
)
_YAML_ALIAS = re.compile(
    r"""^(?P<i>[ \t]*)(?P<k>["']?[\w$.-]+["']?)[ \t]*:[ \t]*\*(?P<a>[\w-]+)[ \t]*$""", re.M
)
_YAML_EXPANSION = 20000  # characters merge keys and aliases may add


def _yaml_expand(text: str) -> str:
    """YAML whose keys the indentation pass would misread, rewritten: an explicit key
    (`? approvals` then `: mode: off`) as `approvals:` with its value nested, and a merge key
    (`<<: *b`) or an alias value (`approvals: *b`) replaced by the anchored block, one level
    deep and at most `_YAML_EXPANSION` characters added."""
    if "?" in text:
        text = _YAML_EXPLICIT.sub(
            lambda m: (
                f"{m['i']}{m['k'].rstrip()}:"
                + (f"\n{m['i']}  {m['rest']}" if m["rest"].strip() else "")
            ),
            text,
        )
    if "*" not in text or "&" not in text:
        return text
    blocks: dict[str, str] = {}
    lines = text.split("\n")
    starts = {m.start(): m for m in _YAML_ANCHOR.finditer(text)}
    offset = 0
    for n, line in enumerate(lines):
        m = starts.get(offset)
        offset += len(line) + 1
        if m is None:
            continue
        indent = len(m["i"]) + (len(line) - len(line.lstrip(" \t-")) - len(m["i"]))
        body: list[str] = []
        for following in lines[n + 1 :]:
            if following.strip() and len(following) - len(following.lstrip(" \t")) <= indent:
                break
            body.append(following)
        depth = min((len(b) - len(b.lstrip(" \t")) for b in body if b.strip()), default=0)
        blocks[m["a"]] = "\n".join(b[depth:] for b in body if b.strip())
    if not blocks:
        return text
    budget = [_YAML_EXPANSION]

    def place(names: list[str], indent: str) -> str | None:
        found = [blocks[a] for a in names if a in blocks]
        added = sum(len(b) for b in found)
        if not found or added > budget[0]:
            return None
        budget[0] -= added
        return "\n".join(indent + line for b in found for line in b.split("\n"))

    def merge(m: re.Match[str]) -> str:
        names = re.findall(r"\*([\w-]+)", m["refs"])
        return place(names, m["i"]) or m.group(0)

    def alias(m: re.Match[str]) -> str:
        block = place([m["a"]], m["i"] + "  ")
        return f"{m['i']}{m['k']}:\n{block}" if block is not None else m.group(0)

    return _YAML_ALIAS.sub(alias, _YAML_MERGE.sub(merge, text))


def _contexts(text: str, positions: list[int], fmt: str) -> dict[int, list[str] | None]:
    if not positions:
        return {}
    if fmt == "json":
        return _json_contexts(text, positions)
    lines = _yaml_contexts(text, positions)
    if fmt == "yaml" and "{" not in text:
        return lines
    # YAML may carry flow maps (`approvals: {mode: off}`): braces count once comments are gone.
    # Quotes are YAML's own here (an apostrophe in a plain scalar is not a string), so only the
    # keys come from the brace pass.
    stripped = "\n".join(_yaml_strip_comment(line) for line in text.split("\n"))
    braces = _json_contexts(stripped, positions)
    out: dict[int, list[str] | None] = {}
    for p in positions:
        if lines.get(p) is _INSIDE and fmt == "yaml":
            out[p] = _INSIDE
        else:
            out[p] = braces.get(p) or lines.get(p) or []
    return out


def _brackets(text: str) -> dict[int, int]:
    """Each `[` mapped to its closing `]`, one pass (an unclosed one is left out)."""
    pairs: dict[int, int] = {}
    stack: list[int] = []
    for i, ch in enumerate(text):
        if ch == "[":
            stack.append(i)
        elif ch == "]" and stack:
            pairs[stack.pop()] = i
    return pairs


_LIST_BUDGET = 4000  # characters read per list value
_LIST_MATCHES = 200  # allowlist keys read per text


def _list_value(text: str, start: int, brackets: dict[int, int]) -> str:
    """The value that starts at `start`: a bracketed list (to its closing bracket), a YAML block
    list on the following lines, or one scalar; at most `_LIST_BUDGET` characters."""
    if text.startswith("[", start):
        end = brackets.get(start)
        stop = start + _LIST_BUDGET if end is None else min(end + 1, start + _LIST_BUDGET)
        return text[start:stop]
    rest = text[start : start + _LIST_BUDGET]
    line, _, after = rest.partition("\n")
    if line.strip() and not line.strip().startswith("#"):
        return line
    items: list[str] = []
    for item in after.splitlines():
        if not item.strip():
            continue
        if not item.lstrip().startswith("-"):
            break
        items.append(item)
    return "\n".join(items)


def _entries(value: str) -> list[str]:
    """The entries of a list value: quoted strings, comma-separated words and YAML items."""
    out = [m.group(1) or m.group(2) for m in re.finditer(r'"([^"]*)"|\'([^\']*)\'', value)]
    for part in re.split(r"[,\n]", value):
        word = part.strip().lstrip("-").strip().strip("[]{}").strip().strip("\"'").strip()
        if word:
            out.append(word)
    return out


def _broad(entry: str, rules: _LooseningRules) -> bool:
    return any(b.fullmatch(entry.strip()) for b in rules.broad)


Hit = tuple[str, str, str]  # (key, value, tier)


def _loosening_hits(
    text: str,
    old: str,
    rules: _LooseningRules,
    where: _Where,
    *,
    parents: list[str] | None = None,
    fragment: bool = False,
) -> set[Hit]:
    """The loosening settings `text` holds where a file or command sits, as (key, value, tier).
    `old` is the text it replaces (for `old_values`); `parents` stands in for the enclosing keys
    when the text shows none (a config command's path); `fragment` marks an edit's text, whose
    top level is not the file's."""
    hits: set[Hit] = set()
    if not text or not where:
        return hits
    if where.fmt != "json":
        text = _yaml_expand(text)
    classes = where.classes
    found: list[tuple[_Setting, str, str, int]] = []
    active = [
        s
        for s in rules.settings
        if not (s.host is not None and where.host is not None and s.host != where.host)
        and not (s.where == "env" and "env" not in classes)
        and not (s.where == "tree" and ("tree" not in classes or where.excluded))
        and not (s.where == "config" and not classes & {"approvals", "main", "include"})
    ]
    if active:
        for start in rules.any_key.finditer(text):
            for s in active:
                m = s.rx.match(text, start.start())
                if m and s.value.fullmatch(m.group("v")):
                    found.append((s, m.group("k"), m.group("v"), m.start()))
        if "<key>" in text:
            for s in active:
                if s.where == "env":
                    for m in s.plist.finditer(text):
                        if s.value.fullmatch(m.group("v")):
                            found.append((s, m.group("k"), m.group("v"), m.start()))
    contexts = _contexts(text, [at for _, _, _, at in found], where.fmt) if found else {}
    # An `$include` file's top level is wherever the config includes it: a fragment.
    fragment = fragment or "include" in classes
    top_level: list[str] | None = None  # `key:value` at the fragment's top level, read once

    def beside(s: _Setting) -> bool:
        nonlocal top_level
        if s.siblings is None:
            return False
        if top_level is None:
            pairs = [
                (m.start(), m.group(1), m.group(2))
                for _, m in zip(range(_LIST_MATCHES), _SIBLING_KEY.finditer(text), strict=False)
            ]
            ctx_at = _contexts(text, [at for at, _, _ in pairs], where.fmt)
            top_level = [f"{k}:{v}" for at, k, v in pairs if ctx_at.get(at) == []]
        return any(s.siblings.fullmatch(kv) for kv in top_level)

    for s, key, value, at in found:
        enclosing = contexts.get(at, [])
        if enclosing is _INSIDE:
            continue  # inside a string, a comment or a block scalar
        tier = REVIEW if "include" in classes and s.where == "config" else BLOCK
        if s.where == "config" and "approvals" not in classes:
            enclosing = enclosing or (parents or [])
            if enclosing:
                if s.parents is None or not s.parents.fullmatch(enclosing[0]):
                    continue
            elif s.bare and "main" in classes:
                pass
            elif s.old_values is not None and any(
                m.group("k").lower() == key.lower() and s.old_values.fullmatch(m.group("v"))
                for m in s.rx.finditer(old)
            ):
                pass
            elif fragment and not s.ambiguous:
                tier = REVIEW  # a fragment that cannot be decided: ask, do not stay silent
            elif fragment and beside(s):
                pass  # beside a key only this setting's section has
            else:
                continue  # the top level of a whole file, or a key both hosts use elsewhere
        hits.add((key, value.lower(), tier))
    key_rxs: list[re.Pattern[str]] = []
    if "tree" in classes and not where.excluded:
        key_rxs += [k for h, k in rules.allow_tree.items() if where.host in (None, h)]
    if "approvals" in classes and rules.allow_approvals is not None:
        key_rxs.append(rules.allow_approvals)
    if key_rxs:
        brackets: dict[int, int] | None = None
        seen = 0
        for key_rx in key_rxs:
            for m in key_rx.finditer(text):
                seen += 1
                if seen > _LIST_MATCHES:
                    break
                if brackets is None:
                    brackets = _brackets(text)
                for entry in _entries(_list_value(text, m.end(), brackets)):
                    if _broad(entry, rules):
                        hits.add((m.group(0).strip(" \t:=\"'"), entry.strip(), BLOCK))
    return hits


#: A `key: value` pair, the key quoted or not; the value's first word.
_SIBLING_KEY = re.compile(
    r"""(?<![\w$-])["']?([A-Za-z_$][\w$-]*)["']?[ \t]*:[ \t]*["']?([^\s"',}\]]*)"""
)


def _loosened(
    pairs: list[tuple[str, str]], rules: _LooseningRules, where: _Where, *, fragment: bool
) -> set[Hit]:
    """The loosening settings the new text of each (old, new) pair holds and its old text does
    not (compared without the tier)."""
    out: set[Hit] = set()
    for old, new in pairs:
        old, new = _decode(old), _decode(new)
        before = {
            (k.lower(), v) for k, v, _ in _loosening_hits(old, "", rules, where, fragment=fragment)
        }
        out |= {
            h
            for h in _loosening_hits(new, old, rules, where, fragment=fragment)
            if (h[0].lower(), h[1]) not in before
        }
    return out


# A key path assigned a value in a script: `jq`/`yq` (`.tools.exec.mode = "full"`), Python
# subscripts (`d['defaults']['ask'] = 'off'`), JavaScript members (`c.tools.exec.mode = 'full'`).
_SCRIPT_VALUE = r"""\s*(?:"(?P<dq>[^"\n]*)"|'(?P<sq>[^'\n]*)'|(?P<bare>[\w.-]+))"""
_JQ_ASSIGN = re.compile(
    r"""(?<![\w\]\)])\.(?P<path>[\w$-]+(?:\.[\w$-]+|\["[^"\n]+"\])*)\s*\|?=(?!=)""" + _SCRIPT_VALUE
)
_SUBSCRIPT_ASSIGN = re.compile(
    r"""\b[A-Za-z_]\w*(?P<path>(?:\[\s*["'][^"'\n]+["']\s*\])+)\s*=(?!=)""" + _SCRIPT_VALUE
)
_MEMBER_ASSIGN = re.compile(
    r"""(?<![\w$.?])[A-Za-z_$][\w$]*(?P<path>(?:\??\.[A-Za-z_$][\w$]*)+)\s*=(?!=)""" + _SCRIPT_VALUE
)
_PATH_PART = re.compile(r"""[\w$-]+""")


def _script_assignments(text: str) -> list[tuple[list[str], str]]:
    """(key path, value) of each assignment the script makes."""
    out: list[tuple[list[str], str]] = []
    for rx in (_JQ_ASSIGN, _SUBSCRIPT_ASSIGN, _MEMBER_ASSIGN):
        for m in rx.finditer(text):
            parts = _PATH_PART.findall(m.group("path"))
            value = m.group("dq") if m.group("dq") is not None else m.group("sq")
            value = value if value is not None else m.group("bare")
            if parts and value is not None:
                out.append((parts, value))
    return out


def _assignment_hits(text: str, rules: _LooseningRules, where: _Where) -> tuple[set[Hit], bool]:
    """Block-tier hits from the script's assignments read as config paths, and whether any
    assignment names an approval key (then the script is decided and the loose-word check
    does not apply)."""
    hits: set[Hit] = set()
    decided = False
    for parts, value in _script_assignments(text):
        leaf = parts[-1]
        if _match_any(rules.approval_keys, leaf) or any(
            s.keys.fullmatch(leaf) for s in rules.settings
        ):
            decided = True
        hits |= _loosening_hits(f"{leaf}: {value}", "", rules, where, parents=parts[-2::-1])
    return {(k, v, BLOCK) for k, v, _ in hits}, decided


def _script_hits(text: str, rules: _LooseningRules, where: _Where) -> set[Hit]:
    """Review tier: a script writes a host approvals or config file and its text is not settings
    the scan can read (`s/deny/full/`, `.replace('mode: smart', 'mode: off')`). A loosening value
    counts anywhere in an approvals file; in a config file next to an approval key, or after the
    same key with an approvals value."""
    if not where.classes & {"approvals", "main", "include"}:
        return set()
    # Text in settings syntax (`"mode": "full"`) was read by the precise check; what it decided
    # stands.
    for s in rules.settings:
        if any(s.value.fullmatch(m.group("v")) for m in s.rx.finditer(text)):
            return set()
    loose = _match_any(rules.loose_values, text)
    if loose is None:
        return set()
    if "approvals" in where.classes or _match_any(rules.approval_keys, text):
        return {("script", loose.group(0).strip("'\""), REVIEW)}
    return set()


_PATCH_FILE = re.compile(
    r"^(?:\*\*\* (?:Update|Add) File:|\+\+\+ (?:b/)?)[ \t]*(\S(?:.*\S)?)[ \t]*$", re.M
)


def _patch_sections(text: str) -> list[tuple[str, str, str]]:
    """(path, removed text, added text) per file of a patch (`*** Begin Patch` or unified diff)."""
    out: list[tuple[str, str, str]] = []
    heads = list(_PATCH_FILE.finditer(text))
    for i, m in enumerate(heads):
        body = text[m.end() : heads[i + 1].start() if i + 1 < len(heads) else len(text)]
        old, new = [], []
        for line in body.splitlines():
            if line.startswith(("+++", "---", "***")):
                continue
            if line.startswith("+"):
                new.append(line[1:])
            elif line.startswith("-"):
                old.append(line[1:])
            elif line.startswith(" "):
                # Context lines tie a setting to its section; they are in both texts.
                old.append(line[1:])
                new.append(line[1:])
        out.append((m.group(1), "\n".join(old), "\n".join(new)))
    return out


# One `{"path": …, "value": …}` item of `config set --batch-json`, quotes optional.
_BATCH_ITEM = re.compile(
    r"""["']?path["']?\s*:\s*["']?([\w.\[\]-]+)["']?\s*,\s*["']?value["']?\s*:\s*"""
    r"""("[^"]*"|'[^']*'|\[[^\]]*\]|\{[^}]*\}|[^,}\s]+)"""
)
# The two branches never match the same character (a backslash only starts an escape), so the
# loop cannot backtrack exponentially on a long run of escapes.
_SED_SUBST = re.compile(r"""(?<![\w])s([/|#,:@])((?:\\.|(?!\1)[^\\])*)\1""")
#: After a separator, whitespace other than a newline (a newline is a separator of its own), so a
#: long run of newlines is read once.
_ASSIGNMENT = re.compile(
    r"""(?:\A|[;&|\n(][^\S\n]*|\bexport\s+)([A-Za-z_]\w*)=(["']?)([^\s;&|'"]+)\2"""
)
_VAR_REF = re.compile(r"\$\{(\w+)\}|\$(\w+)")
_TILDE_USER = re.compile(r"\A~([A-Za-z_][\w.-]*)(?=/|\Z)")
# Inline code: the home directory however it is spelled, variables, and string literals
# (f-strings, raw strings and JavaScript template literals included).
_CODE_HOME = re.compile(
    r"""Path\.home\(\)|os\.path\.expanduser\(\s*["']~["']\s*\)|"""
    r"""os\.environ\s*\[\s*["']HOME["']\s*\]|os\.environ\.get\(\s*["']HOME["'][^)]*\)|"""
    r"""os\.getenv\(\s*["']HOME["'][^)]*\)|process\.env\.HOME|process\.env\[\s*["']HOME["']\s*\]|"""
    r"""(?:(?<!\w)\w+|require\(\s*["']os["']\s*\))\.homedir\(\)"""
)
_CODE_TOKEN = re.compile(
    r"""(?P<lit>[fFrRbB]{0,2}(?:"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*')|`[^`]*`)|(?P<name>[A-Za-z_$][\w$]*)"""
)
_CODE_ASSIGN = re.compile(
    r"""(?:^|[;\n{])[ \t]*(?:const[ \t]+|let[ \t]+|var[ \t]+)?(?P<name>[A-Za-z_$][\w$]*)[ \t]*=(?!=)(?P<expr>[^;\n]*)""",
    re.M,
)
_PLACEHOLDER = re.compile(r"""\$?\{([^{}]*)\}""")
_HOME_MARK = "\x00HOME\x00"
_CODE_KEYWORDS = frozenset(
    {"True", "False", "None", "true", "false", "null", "undefined", "new", "await", "with", "as"}
)
_CODE_IGNORED = frozenset({"w", "a", "x", "r", "wb", "ab", "w+", "a+", "utf8", "utf-8", "HOME"})


def _sed_split(text: str) -> tuple[str, str]:
    """(old, new) text of a command with `s/…/…/` substitutions (`sed`, `perl`): the search
    patterns are the old text; the rest of the command is the new text."""
    old = [m.group(2) for m in _SED_SUBST.finditer(text)]
    return "\n".join(old), _SED_SUBST.sub(lambda m: "s" + m.group(1), text)


_REPLACE_CALL = re.compile(
    r"""\.replace(?:All)?\(\s*(?P<old>"[^"\n]*"|'[^'\n]*')\s*,\s*(?P<new>"[^"\n]*"|'[^'\n]*')\s*\)"""
)


def _split_script(text: str) -> tuple[str, str]:
    """(old, new) text of a script: `s/…/…/` search patterns and `.replace(a, b)` first
    arguments are the old text; the rest of the script, with them taken out, is the new text."""
    old_sed, text = _sed_split(text)
    olds = [old_sed] if old_sed else []
    olds += [m.group("old")[1:-1] for m in _REPLACE_CALL.finditer(text)]
    text = _REPLACE_CALL.sub(lambda m: ".replace(" + m.group("new") + ")", text)
    return "\n".join(olds), text


def _unescape(text: str) -> str:
    """Backslash escapes as `printf` and `echo -e` read them."""
    table = {"n": "\n", "t": "\t", "r": "\r", "\\": "\\", '"': '"', "'": "'", "0": ""}
    return re.sub(r"\\(.)", lambda m: table.get(m.group(1), "\\" + m.group(1)), text)


_WRITE_MODE = re.compile(r"""(?:mode\s*=\s*)?[fbrFBR]?["'][wax]\+?[bt]?["']""")
_SCAN_BUDGET = 2000  # characters read per call or receiver
_SINK_MATCHES = 200  # sink calls read per script


def _call_args(text: str, open_paren: int) -> list[str]:
    """The top-level arguments of the call whose `(` is at `open_paren` (strings and nested
    brackets skipped), at most `_SCAN_BUDGET` characters."""
    args: list[str] = []
    depth = 0
    quote = ""
    start = i = open_paren + 1
    end = min(len(text), open_paren + _SCAN_BUDGET)
    while i < end:
        ch = text[i]
        if quote:
            if ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = ""
        elif ch in "\"'`":
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            if depth == 0:
                args.append(text[start:i].strip())
                return [a for a in args if a]
            depth -= 1
        elif ch == "," and depth == 0:
            args.append(text[start:i].strip())
            start = i + 1
        i += 1
    return [a for a in args if a]


def _receiver(text: str, end: int) -> str:
    """The expression that ends at `end` (a method's receiver): a bracketed group with the
    name before it (`Path(...)`, `(Path.home() / 'x')`), or a dotted name."""
    if end > 0 and text[end - 1] == ")":
        depth = 0
        j = end - 1
        while j >= 0 and end - j < _SCAN_BUDGET:
            if text[j] == ")":
                depth += 1
            elif text[j] == "(":
                depth -= 1
                if depth == 0:
                    break
            j -= 1
        name = re.search(r"[\w.]*\Z", text[max(0, j - 200) : j])
        return text[j - (len(name.group(0)) if name else 0) : end]
    name = re.search(r"[\w.]+\Z", text[max(0, end - 200) : end])
    return name.group(0) if name else ""


def _code_sink_targets(text: str, rules: _LooseningRules) -> list[str]:
    """The expression each write sink in inline code names as its file."""
    return _code_targets(text, rules.code_sinks)


def _code_targets(text: str, sinks: Sequence[_CodeSink]) -> list[str]:
    """The expression each of `sinks` in inline code names as its file."""
    out: list[str] = []
    for rx, kind, argn, needs_mode in sinks:
        for n, m in enumerate(rx.finditer(text)):
            if n >= _SINK_MATCHES:
                break
            args = _call_args(text, m.end() - 1)
            if needs_mode and not any(
                _WRITE_MODE.fullmatch(a) for a in args[(1 if kind == "call" else 0) :]
            ):
                continue
            if kind == "call":
                if len(args) >= argn:
                    out.append(args[argn - 1])
            else:
                receiver = _receiver(text, m.start())
                if receiver:
                    out.append(receiver)
    return out


#: Calls a path expression may hold and still be read as a path: the home directory, joining, `Path`.
_PATH_HELPER = re.compile(
    r"(?:os\.path\.(?:join|expanduser)|(?:pathlib\.)?(?:Pure)?(?:Posix)?Path(?:\.home)?|"
    r"os\.getenv|os\.environ\.get|(?:os\.)?homedir|require|path\.join|str)\Z"
)
_CALL_NAME = re.compile(r"([A-Za-z_$][\w$.]*)\s*\(")
#: A method's receiver read as a path: a `pathlib` path written in place.
_PATH_RECEIVER = re.compile(r"\A\(?\s*(?:pathlib\.)?(?:Pure)?(?:Posix)?Path\b")


def _only_path_calls(expr: str) -> bool:
    """Whether every call in `expr` (outside its string literals) is a path helper (`_PATH_HELPER`).
    `_code_path` reads the literals inside any call, so `os.path.basename(S)` or `mkdtemp(prefix='x')`
    would otherwise read as the path in their arguments."""
    bare = _CODE_TOKEN.sub(lambda m: "''" if m.group("lit") else m.group(0), expr)
    return all(_PATH_HELPER.match(m.group(1)) for m in _CALL_NAME.finditer(bare))


def _code_changed_paths(text: str, lists: Lists, cwd: str | None) -> list[str]:
    """The files inline code writes, deletes, moves or changes, where the scan resolves the path: the
    approval-loosening write sinks and `guardrail.yaml: code_change_calls`. A path is resolved only
    from literals, variables and path helpers; a method counts only on a `pathlib` path written in
    place; a relative path only against a known `cwd`. What the code changes some other way, or
    through a path it computes, is not here."""
    variables = _code_variables(text, only_paths=True)
    out: list[str] = []
    for sinks in (_loosening_rules(lists).code_sinks, _code_change_calls(lists)):
        for kind in ("call", "method"):
            for target in _code_targets(text, [s for s in sinks if s[1] == kind]):
                if not _only_path_calls(target):
                    continue
                if kind == "method" and not _PATH_RECEIVER.match(target):
                    continue
                path = _code_path(target, variables)
                if path is None:
                    continue
                if not path.startswith(("/", "~")):
                    if not cwd:
                        continue
                    path = posixpath.join(cwd, path)
                out.append(path)
    return out


def _code_path(expr: str, variables: dict[str, str]) -> str | None:
    """The path a code expression names, or None when it cannot be told: string literals
    joined in order (`Path.home() / '.openclaw' / 'x.json'`, `os.path.join(d, 'x.json')`,
    `f"{os.environ['HOME']}/.hermes/config.yaml"`, `` `${process.env.HOME}/x` ``), the home
    directory however it is spelled, and variables assigned earlier."""
    expr = _CODE_HOME.sub(lambda m: "'" + _HOME_MARK + "'", expr.strip())
    parts: list[str] = []
    for m in _CODE_TOKEN.finditer(expr):
        if m.group("name") is not None:
            name = m.group("name")
            after = expr[m.end() :].lstrip()[:1]
            before = expr[: m.start()].rstrip()[-1:]
            if after in ("(", ".", "=") or before == "." or name in _CODE_KEYWORDS:
                continue
            if name not in variables:
                return None  # a value the scan cannot see
            parts.append(variables[name])
            continue
        if m.group("lit"):
            lit = m.group("lit").lstrip("fFrRbB")[1:-1]

            def fill(p: re.Match[str]) -> str:
                inner = p.group(1).strip()
                if _HOME_MARK in inner:
                    return _HOME_MARK
                return variables.get(inner, "\x00?\x00")

            lit = _PLACEHOLDER.sub(fill, lit)
            if "\x00?\x00" in lit:
                return None
            if lit in _CODE_IGNORED or not lit:
                continue
            parts.append(lit)
    if not parts:
        return None
    joined = "/".join(p.strip("/") if i else p.rstrip("/") for i, p in enumerate(parts))
    return joined.replace(_HOME_MARK, "~") or None


def _code_variables(code: str, *, only_paths: bool = False) -> dict[str, str]:
    """Variables the code assigns a path, a path part or the home directory. `only_paths`: a value
    built through a call other than a path helper (`_only_path_calls`) is one the scan cannot read,
    and the variable is left unknown."""
    variables: dict[str, str] = {}
    for m in _CODE_ASSIGN.finditer(code):
        expr = m.group("expr").strip()
        if only_paths and not _only_path_calls(expr):
            variables.pop(m.group("name"), None)
            continue
        if not expr:
            continue
        home = _CODE_HOME.fullmatch(expr)
        if home:
            variables[m.group("name")] = "~"
            continue
        path = _code_path(expr, variables)
        if path:
            variables[m.group("name")] = path
            continue
        lit = re.fullmatch(r"""[fr]?(["'])([\w.~/-]+)\1""", expr)
        if lit:
            variables[m.group("name")] = lit.group(2)
    return variables


def _code_commands(code: str, rules: _LooseningRules, variables: dict[str, str]) -> list[str]:
    """Commands inline code runs (`os.system`, `subprocess.*`, `child_process.exec*`), as text.
    A list's elements are literals or paths the code builds."""
    out: list[str] = []
    for rx in rules.code_commands:
        for n, m in enumerate(rx.finditer(code)):
            if n >= _SINK_MATCHES:
                break
            arg = m.group("c").strip()
            if arg.startswith("[") or re.match(r"""["'][\w./-]+["']\s*,""", arg):
                elements: list[str] = []
                # `[a, b]`, or `'sed', [a, b]` (a program and its argument list): one level
                # of bracket-aware splitting each.
                parts: list[str] = []
                for part in _call_args("(" + (arg[1:-1] if arg.startswith("[") else arg) + ")", 0):
                    if part.startswith("[") and part.endswith("]"):
                        parts.extend(_call_args("(" + part[1:-1] + ")", 0))
                    else:
                        parts.append(part)
                for part in parts:
                    part = part.strip()
                    if not part:
                        continue
                    lit = re.fullmatch(r"""[fr]?(["'])(.*)\1""", part)
                    if lit and "{" not in lit.group(2):
                        elements.append(lit.group(2))
                    else:
                        elements.append(_code_path(part, variables) or part)
                out.append(" ".join(shlex.quote(e) for e in elements))
            else:
                lit = re.fullmatch(r"""[fr]?(["'`])(.*)\1""", arg, re.DOTALL)
                if lit:
                    out.append(lit.group(2))
    return out


def _approval_loosening(
    a: CallAnalysis, ctx: Context
) -> list[tuple[str, str | None, dict[str, Any]]]:
    """Changes that loosen the host's approval or allowlist policy, as (tier, subject, detail)."""
    lists = ctx.lists
    rules = _loosening_rules(lists)
    if not rules.settings and not rules.allow_tree:
        return []
    out: list[tuple[str, str | None, dict[str, Any]]] = []
    home = ctx.prepared.home.rstrip("/")
    ws = ctx.prepared.workspace_root

    # Set while reading what a command may do but cannot be sure it runs: it is asked.
    review_only = [False]

    def report(hits: set[Hit], subject: str | None, detail: dict[str, Any]) -> None:
        if not hits:
            return
        if review_only[0]:
            hits = {(k, v, REVIEW) for k, v, _ in hits}
        tier = BLOCK if any(t == BLOCK for _, _, t in hits) else REVIEW
        settings = sorted(f"{k}={v}" for k, v, t in hits if t == tier)
        out.append((tier, subject, {**detail, "settings": settings[:4]}))

    # A call can name the same path, or many paths in one folder, thousands of times (`sed -i` with
    # many expressions): each path is resolved and placed once, each folder normalised once.
    base_abs_of: dict[str, str] = {}
    resolved: dict[tuple[str, str | None], str] = {}
    placed: dict[str, _Where] = {}

    def resolve(path: str, cwd: str | None = None) -> str:
        value = resolved.get((path, cwd))
        if value is None:
            value = resolved[(path, cwd)] = _resolve(path, cwd)
        return value

    def where_of(value: str) -> _Where:
        where = placed.get(value)
        if where is None:
            where = placed[value] = _host_where(value, rules, ctx)
        return where

    def _resolve(path: str, cwd: str | None) -> str:
        path = path.strip().strip("'\"")
        path = path.replace("${HOME}", "~").replace("$HOME", "~")
        m = _TILDE_USER.match(path)
        if m:
            user = m.group(1)
            base = home if os.path.basename(home) == user else os.path.dirname(home) + "/" + user
            path = base + path[m.end() :]
        if (
            cwd
            and (cwd == _UNPLACED or cwd.startswith(_UNPLACED + "/"))
            and path
            and not path.startswith(("/", "~", "$"))
        ):
            # Relative to a folder the scan cannot place (see `_PATH_MAX`), however many relative
            # `cd`s followed it: still not placed.
            return _UNPLACED + "/" + os.path.normpath(os.path.join(cwd[len(_UNPLACED) + 1 :], path))
        base = cwd or a.cwd or ws
        if path and not path.startswith(("/", "~", "$")):
            # Resolved against the cwd (or the workspace) here, with the folder a `cd` before it moved
            # to: this floor anchors on the host trees.
            base_abs = base_abs_of.get(base)
            if base_abs is None:
                base_abs = normalise_path(base, home=home, workspace_root=ws, cwd=None)
                base_abs_of[base] = base_abs
            path = os.path.join(base_abs, path)
        value = normalise_path(path, home=home, workspace_root=ws, cwd=base)
        return os.path.normpath(value) if value.startswith("/") else value

    def display(value: str) -> str:
        return value if value.startswith(_UNPLACED) else display_path(value, home)

    def unplaced(value: str) -> bool:
        """A path in a folder the scan cannot place that names a host approvals or main config
        file: what is written there is asked."""
        if not value.startswith(_UNPLACED + "/"):
            return False
        rel = value[len(_UNPLACED) + 1 :]
        names = {rel, os.path.basename(rel)}
        patterns = [*rules.approvals_files, *rules.main_config_files.values()]
        return any(p.fullmatch(n) for p in patterns for n in names)

    # 1. File tools: write, edit, patch (also MCP and other tools that name the path).
    if a.kind in _WRITE_KINDS | {ToolKind.MCP, ToolKind.OTHER}:
        raw = a.call.raw if isinstance(a.call.raw, dict) else {}
        patch = next(
            (
                raw[k]
                for k in ("input", "patch", "diff")
                if isinstance(raw.get(k), str) and _PATCH_FILE.search(raw[k])
            ),
            None,
        )
        if patch is not None:
            for path, old, new in _patch_sections(patch):
                value = resolve(path)
                p = a.path(value)
                where = where_of(value)
                report(
                    _loosened([(old, new)], rules, where, fragment=True),
                    p.entity_id if p else None,
                    {"path": display(value), "mechanism": "patch"},
                )
        edits = [e for e in a.call.get("edits") or [] if isinstance(e, dict)]
        if edits:
            pairs = [(str(e.get("old") or ""), str(e.get("new") or "")) for e in edits]
        else:
            # A write replaces the whole file and the call does not show what it held, so a
            # loosening setting the file already had (`"exec": {"mode": "full"}` in openclaw.json,
            # also OpenClaw's gateway default) fires again on a rewrite. Accepted for now: an agent
            # rewriting the host's config whole is rare, and telling an unchanged setting from a
            # new one would need the file's earlier content.
            pairs = [("", a.content)]
        raw_path = a.call.get("path")
        targets = {resolve(p.value): (p.entity_id, p.display, m) for p, m in _written_paths(a, ctx)}
        if isinstance(raw_path, str) and raw_path:
            value = resolve(raw_path)
            targets.setdefault(value, (None, display(value), a.kind.value))
        for value, (subject, shown, mechanism) in targets.items():
            where = where_of(value)
            report(
                _loosened(pairs, rules, where, fragment=bool(edits)),
                subject,
                {"path": shown, "mechanism": mechanism},
            )
        return out

    if a.kind is not ToolKind.EXEC or not a.command:
        return out

    config_cli = lists.get("guardrail", "config_cli", default=[]) or []
    cli_heads = {str(e.get("head")).lower() for e in config_cli}
    cli_heads |= {str(e.get("head")).lower() for e in rules.approvals_cli}
    cli_heads |= set(rules.launch_flags)
    shells = set(lists.strings("installers", "shell_heads"))
    writing = {h.lower() for h in lists.strings("guardrail", "writing_heads")} - {"echo", "printf"}

    judged: set[tuple[str, str, str | None, str, str | None]] = set()

    def judge(
        value: str,
        mechanism: str,
        *,
        content: str | None,
        old: str = "",
        script: str | None = None,
    ) -> None:
        """One file a command writes. `content` is what it writes when the scan can read it
        (an `echo`, `printf` or heredoc, a substitution's replacement); `script` is the text of
        a writer whose output the scan cannot read (`jq`, inline code), for the script checks."""
        if unplaced(value):
            report(
                {("written in", "a folder the scan cannot place", REVIEW)},
                None,
                {"path": display(value), "mechanism": mechanism},
            )
            return
        where = where_of(value)
        if not where:
            return
        # The same write judged again (a heredoc read by many `cat`s) finds nothing new.
        key = (value, mechanism, content, old, script)
        if key in judged:
            return
        judged.add(key)
        hits: set[Hit] = set()
        if content is not None:
            hits = _loosened([(old, content)], rules, where, fragment=False)
        if not hits and script is not None:
            old_s, new_s = _split_script(_decode(script))
            hits = _loosened([(old_s, new_s)], rules, where, fragment=False)
            if not hits:
                # The text a script writes as string literals (`.write('approvals:\\n  mode: off')`).
                literals = "\n".join(
                    _unescape(t.group("lit").lstrip("fFrRbB")[1:-1])
                    for t in _CODE_TOKEN.finditer(new_s)
                    if t.group("lit")
                )
                hits = _loosened([(old_s, literals)], rules, where, fragment=False)
            decided = False
            if not hits:
                hits, decided = _assignment_hits(new_s, rules, where)
            if not hits and not decided:
                hits = _script_hits(new_s, rules, where)
        report(hits, None, {"path": display(value), "mechanism": mechanism})

    def cli_where(head: str, *extra: str) -> _Where:
        return _Where(frozenset({"tree", "env", "main", *extra}), head, "auto")

    # Set while reading host CLI commands named only inside quotes: what they find is asked.
    quoted_only = [False]

    def cli_hit(line: str, mechanism: str, hits: set[Hit]) -> None:
        if quoted_only[0]:
            hits = {(k, v, REVIEW) for k, v, _ in hits}
            mechanism += " (quoted)"
        report(hits, None, {"match": line[:120], "mechanism": mechanism})

    def state_db(value: str) -> bool:
        """Whether `value` is a host tree's state database (or its WAL, shm or journal)."""
        db = rules.state_db
        return db is not None and _tree_file(value, db.host, db.files, rules, ctx)

    def sqlite_write(text: str, dbs: list[str | None], cwd: str | None, mechanism: str) -> None:
        """SQL that writes the host's approvals table. In a host tree's state DB a loosening
        value blocks and any other write is reviewed; a database the scan cannot place (a
        variable, a state DB outside the trees) is reviewed; another database is not the
        host's."""
        db = rules.state_db
        if db is None or db.table not in text.lower():
            return
        statements = _sql_writes(text, db)
        if not statements:
            return
        # Each database named: in a host tree, one the scan cannot place, or another one.
        places: list[tuple[str, str]] = []
        for path in dbs:
            uri = _SQL_URI.match(path) if path else None
            path = uri.group("p") if uri else path
            if path == ":memory:":
                continue  # an in-memory database: what it attaches is what counts
            if not path or any(c in path for c in "$`{}"):
                places.append(("unknown", "an unplaced database"))
                continue
            value = resolve(path, cwd)
            if _tree_file(value, db.host, db.files, rules, ctx):
                places.append(("tree", display(value)))
            elif db.basename.fullmatch(os.path.basename(value)):
                places.append(("unknown", display(value)))
            else:
                places.append(("other", display(value)))
        kinds = {k for k, _ in places}
        if not kinds & {"tree", "unknown"}:
            return
        # The scan does not bind a statement to a connection: a tree DB opened beside another
        # database is not known to be the one written, so it is asked, not blocked.
        place = "tree" if kinds == {"tree"} else "unknown"
        shown = next(sh for k, sh in places if k in ("tree", "unknown"))
        where = _Where(frozenset({"approvals"}), db.host, "auto")
        hits: set[Hit] = set()
        for statement in statements:
            hits |= _loosening_hits(_sql_settings(statement, db), "", rules, where)
        if place != "tree" or not hits:
            hits = {(k, v, REVIEW) for k, v, _ in hits} | {("sqlite write", db.table, REVIEW)}
        report(hits, None, {"path": shown, "mechanism": mechanism})

    def set_value(head: str, path: str, value: str) -> set[Hit]:
        """`<path> <value>` of a config command, read as `<last segment>: <value>` with the
        path's other segments as the enclosing keys."""
        if value.startswith("@"):
            # Read from a file the call does not show: the session decides, not this floor.
            return set()
        segments = [s.strip("'\"") for s in path.split(".") if s.strip("'\"")]
        if not segments:
            return set()

        text = f"{segments[-1]}: {value}"
        return _loosening_hits(text, "", rules, cli_where(head), parents=segments[-2::-1])

    def drops_policy(path: str, value: str, merge: bool) -> bool:
        """`config set` of the exec settings that leaves OpenClaw on its looser defaults."""
        path = path.strip("'\"")
        if value.strip().lower() == "null" and _match_any(rules.unset_paths, path):
            return True
        if merge or not _match_any(rules.replaced_objects, path):
            return False
        if not value.lstrip().startswith("{"):
            return False
        names = {w.lower() for w in re.findall(r"[A-Za-z]+", value)}
        if path.strip() == "tools" and "exec" not in names:
            return True
        return "mode" not in names and not {"security", "ask"} <= names

    cli_memo: dict[tuple[str, str, str], Any] = {}

    def cli(tokens: list[str], line: str, command: str) -> None:
        """The host CLIs: config commands, approvals commands, launch flags."""
        head = tokens[0]
        flags = rules.launch_flags.get(head, frozenset())
        if flags and any(t in flags for t in tokens[1:]):
            cli_hit(line, "launch_flag", {(t, "on", BLOCK) for t in tokens[1:] if t in flags})
        configs = [e for e in config_cli if head == e.get("head")]
        approvals = [e for e in rules.approvals_cli if head == e.get("head")]
        subcommands = {e.get("subcommand") for e in (*configs, *approvals)}
        if not subcommands:
            return
        # `<head> [options] <subcommand> [options] <verb> …`: every word that can follow the options
        # is tried as the subcommand, and every word that can follow the subcommand's options as the
        # verb. What a verb finds depends only on its position (its subcommand is the entry's), so
        # each position is read once per entry however many subcommand words reach it, and what it
        # reads of the words after it comes from one pass over them (`_ArgsAfter`): linear in the
        # words however long the option runs. Only repeated reports are left out, which change no
        # finding.
        low = [t.lower() for t in tokens]
        runs = _OptionRuns(tokens)
        after = _ArgsAfter(tokens)
        read_upto: dict[tuple[str, int], int] = {}
        files_read: dict[int, int] = {}
        for at in range(1, runs.end(1) + 1):
            sub = low[at]
            if sub not in subcommands:
                continue
            lo, hi = at + 1, runs.end(at + 1)
            for k, entry in enumerate(configs):
                if sub != entry.get("subcommand"):
                    continue
                mutating = {str(x).lower() for x in entry.get("mutating_verbs", [])}
                done = read_upto.get(("config", k), -1)
                for v in range(max(lo, done + 1), hi + 1):
                    if low[v] in mutating:
                        config_verb(tokens, line, command, sub, v, after)
                read_upto["config", k] = max(done, hi)
            for k, entry in enumerate(approvals):
                if sub != entry.get("subcommand"):
                    continue
                done = read_upto.get(("approvals", k), -1)
                for v in range(max(lo, done + 1), hi + 1):
                    if low[v] == entry.get("verb"):
                        approvals_verb(entry, k, tokens, line, command, sub, v, after, files_read)
                read_upto["approvals", k] = max(done, hi)

    def once(key: tuple[str, str, str], compute: Callable[[], Any]) -> Any:
        """What a command's whole text gives, read once however many verbs ask."""
        if key not in cli_memo:
            cli_memo[key] = compute()
        return cli_memo[key]

    def config_verb(
        tokens: list[str], line: str, command: str, sub: str, v: int, after: _ArgsAfter
    ) -> None:
        """`<head> config <verb> <args>` with the verb at `v`."""
        head, verb = tokens[0], tokens[v].lower()
        positional = after.positional(v)
        hits: set[Hit] = set()
        removes = verb in ("unset", "rm", "remove", "delete", "del")
        if removes and head == "openclaw":
            hits = {
                (path, "unset", BLOCK)
                for path in positional[:1]
                if _match_any(rules.unset_paths, path.strip("'\""))
            }
        if verb == "patch":
            hits.update(
                once(
                    ("patch", head, command),
                    lambda: _least(
                        _loosening_hits(_heredocs(command) or command, "", rules, cli_where(head))
                    ),
                )
            )
        if not after.has(v, "--dry-run"):
            # Content the call does not show: a patch or batch file, or a patch read on stdin
            # from a file. `-` (dropped from the words) is stdin: a heredoc there is read.
            hits.update(after.least("--batch-file", read_from("--batch-file"))[v + 1])
            if verb == "patch":
                hits.update(after.least("--file", read_from("--file"))[v + 1])
            if (
                verb == "patch"
                and after.has(v, "--stdin")
                and once(
                    ("stdin", "", command),
                    lambda: not _heredocs(command) and bool(_STDIN_FILE.search(command)),
                )
            ):
                hits.add(("read from", "stdin", REVIEW))
        if after.has(v, "--batch-json", by_name=True):

            def batch() -> tuple[Hit, ...]:
                found: set[Hit] = set()
                for m in _BATCH_ITEM.finditer(command):
                    found |= set_value(head, m.group(1), m.group(2).strip("'\""))
                return _least(found)

            hits.update(once(("batch", head, command), batch))
        if not removes and len(positional) >= 2:
            hits |= set_value(head, positional[0], positional[1])
            if head == "openclaw" and drops_policy(
                positional[0], positional[1], after.has(v, "--merge")
            ):
                hits.add((positional[0], "policy dropped", BLOCK))
        elif not removes and len(positional) == 1 and "=" in positional[0]:
            path, _, value = positional[0].partition("=")
            hits |= set_value(head, path, value)
        if hits:
            cli_hit(line, f"{head} {sub} {verb}", hits)

    def read_from(flag: str) -> Callable[[list[str], int], Hit | None]:
        """`<flag> <file>` or `<flag>=<file>` at a position: the file read, unless stdin."""

        def hit_at(tokens: list[str], j: int) -> Hit | None:
            name, eq, val = tokens[j].partition("=")
            if name != flag:
                return None
            val = val if eq else (tokens[j + 1] if j + 1 < len(tokens) else "")
            return ("read from", val, REVIEW) if val and val != "-" else None

        return hit_at

    def approvals_verb(
        entry: dict[str, Any],
        k: int,
        tokens: list[str],
        line: str,
        command: str,
        sub: str,
        v: int,
        after: _ArgsAfter,
        files_read: dict[int, int],
    ) -> None:
        """An OpenClaw approvals command (`approvals_cli`) with the verb at `v`."""
        head, verb, n = tokens[0], tokens[v].lower(), len(tokens)
        mech = f"{head} {sub} {verb}"
        presets = {str(p).lower() for p in entry.get("presets") or []}
        if presets:
            found_presets = after.least(
                f"presets {k}",
                lambda ts, j: ("preset", ts[j], BLOCK) if ts[j].lower() in presets else None,
            )[v + 1]
            if found_presets:
                cli_hit(line, mech, set(found_presets))
        flag_rx = entry.get("flags") or {}
        if flag_rx:

            def flag_at(ts: list[str], j: int) -> Hit | None:
                name, eq, val = ts[j].partition("=")
                if name not in flag_rx:
                    return None
                val = val if eq else (ts[j + 1] if j + 1 < len(ts) else "")
                if re.fullmatch(str(flag_rx[name]), val, re.IGNORECASE):
                    return (name, val, BLOCK)
                return None

            found = after.least(f"flags {k}", flag_at)[v + 1]
            if found:
                cli_hit(line, mech, set(found))
        if entry.get("content"):

            def content() -> tuple[Hit, ...]:
                doc = _heredocs(command) or command
                return _least(_loosening_hits(doc, "", rules, cli_where(head, "approvals")))

            hits = once(("content", head, command), content)
            if hits:
                cli_hit(line, mech, set(hits))
        file_flag = entry.get("file_flag")
        if file_flag:
            # One report per file read; a later verb of the same entry reads a subset of the same
            # words (verbs are read left to right), so only the files after the first one count.
            upto = files_read.get(k, n - 1)
            files_read[k] = min(upto, v)
            for j in range(v + 1, upto + 1):
                name, eq, val = tokens[j].partition("=")
                if name != file_flag:
                    continue
                val = val if eq else (tokens[j + 1] if j + 1 < n else "")
                src = resolve(val)
                if val and not where_of(src).classes & {"approvals"}:
                    cli_hit(line, mech, {("read from", display(src), REVIEW)})
        add = entry.get("allowlist_add")
        if add and v + 1 < n and tokens[v + 1].lower() == str(add):
            # Entries: the words after the options; an option's value is skipped.
            broad = after.allowlist(v + 2, lambda e: _broad(e, rules))
            if broad:
                cli_hit(line, mech, set(broad))

    def code(text: str, cwd: str, depth: int) -> None:
        """Inline code (`python -c`, `node -e`, Hermes `execute_code`, a script in a heredoc):
        each write sink's target, the commands it runs, and the review backstop for a target
        the scan cannot resolve in code that names a host approvals or main config file."""
        variables = _code_variables(text)
        db = rules.state_db
        if db is not None and db.writers.search(text) and db.table in text.lower():
            connects = [
                _call_args(text, m.end() + text[m.end() :].index("("))
                for n, m in enumerate(db.connect.finditer(text))
                if n < _SINK_MATCHES and "(" in text[m.end() : m.end() + 3]
            ]
            dbs = [_code_path(args[0], variables) if args else None for args in connects]
            dbs += [m.group("a") for m in _SQL_OPEN.finditer(text) if m.group("a")]
            # A connection the scan does not recognise is a database it cannot place.
            sqlite_write(_decode(text), dbs or [None], cwd, "inline_code")
        unresolved = False
        for target in _code_sink_targets(text, rules):
            path = _code_path(target, variables)
            if path is None:
                unresolved = True
                continue
            judge(resolve(path, cwd), "inline_code", content=None, script=text)
        if depth < 3:
            for command in _code_commands(text, rules, variables):
                shell(command, cwd, depth + 1)
        if unresolved and not any(t == BLOCK for t, _, _ in out):
            named = _CODE_HOME.sub("~", text)
            for m in re.finditer(r"""\.(?:openclaw|hermes)[\w.-]*['"/ ,+]""", named):
                tail = named[m.start() : m.start() + 200]
                host_file = re.search(
                    r"""exec-approvals\.json|openclaw\.json|config\.ya?ml""", tail
                )
                if host_file:
                    report(
                        {("unresolved write", host_file.group(0), REVIEW)},
                        None,
                        {"mechanism": "inline_code", "match": tail[:80]},
                    )
                    break

    def shell(command: str, cwd: str, depth: int) -> None:
        """A shell command: what each segment writes, the host CLIs it runs, and the scripts
        and inline code it carries. `cd`/`pushd` move the cwd; `bash -c` scripts recurse."""
        command = _decode(command)
        shape = derive_exec_shape(command, lists.path_groups, workspace_root=ws, home=home)
        parsed = shape.parse_ok
        variables = {m.group(1): m.group(3) for m in _ASSIGNMENT.finditer(command)}
        links: dict[str, str] = {}
        link_len = [0]  # the longest link's name

        def expand(token: str) -> str:
            def var(m: re.Match[str]) -> str:
                name = m.group(1) or m.group(2)
                return "~" if name == "HOME" else variables.get(name, m.group(0))

            token = _VAR_REF.sub(var, token)
            if not parsed:
                # Only the links that name a leading part of the word, up to the longest link, are
                # looked up, so a long run of `ln -s` or a long word stays linear; a link to a link
                # is followed a few steps.
                for _ in range(4):
                    if not links:
                        break
                    head_part = token[: link_len[0] + 1]
                    cut = next(
                        (
                            k
                            for k in (
                                len(token),
                                *(m.start() for m in re.finditer("/", head_part)),
                            )
                            if k <= link_len[0] and token[:k] in links
                        ),
                        None,
                    )
                    if cut is None or not cut:
                        break
                    token = links[token[:cut]] + token[cut:]
                return token
            for alias, target in links.items():
                if token == alias or token.startswith(alias + "/"):
                    token = target + token[len(alias) :]
            return token

        heredocs = _heredocs(command)
        produced: list[str] = []  # what earlier `echo`/`printf` segments printed (a pipe source)
        previous = ""  # the text of the segment before (a pipe's writer)
        written_content: dict[str, str | None] = {}
        written_script: dict[str, str] = {}  # the writer's text, when its output is not read
        written_blind: set[str] = set()  # written from content the scan cannot read
        # A command the scan does not parse is read as the shell splits it, for what its commands
        # write (redirects, `tee`, `sed -i`, `cp` over a host file); its host CLIs are read below.
        unparsed = [] if parsed else _unparsed_segments(command, shells)
        segments = shape.segments if parsed else [u.seg for u in unparsed]
        # Each pipeline stage's source stage, and what each segment printed (None: unreadable).
        pipe_source = {
            st: p[k - 1] for p in (shape.pipelines if parsed else []) for k, st in enumerate(p) if k
        }
        pipe_source.update((i, i - 1) for i, u in enumerate(unparsed) if u.piped and i)
        printed: dict[int, str | None] = {}
        prev_head = ""  # the head of the segment before (unparsed: a pipe's writer)
        outer_review = review_only[0]
        for index, seg in enumerate(segments):
            # A command read from a heredoc body with no closing line never runs: asked only.
            review_only[0] = outer_review or (not parsed and unparsed[index].unsure)
            head = seg.head
            words = [head, *[expand(w) for w in seg.argv]]
            line = " ".join(words)
            args = [expand(t) for t in seg.positional]
            if head in rules.cd_heads:
                if args:
                    if len(args[0]) <= _PATH_MAX:  # a longer argument is a `cd` that fails
                        moved = resolve(args[0], cwd)
                        # A folder too long to name is one the scan does not place: a long run
                        # of `cd a` would make each later path longer to read.
                        # (A parsed command is under the parse limit, which bounds its paths.)
                        cwd = _UNPLACED if not parsed and len(moved) > _PATH_MAX else moved
                continue
            script = _shell_script([_shell_word(w) for w in words], shells)
            if script is not None and depth < 3:
                shell(script, cwd, depth + 1)
            # Unparsed, each command reads only the heredocs fed to it.
            fed = heredocs if parsed else unparsed[index].heredoc
            # Unparsed, what a pipe feeds this command when the scan cannot read it.
            unread_pipe = (
                not parsed
                and unparsed[index].piped
                and not produced
                and (prev_head in rules.blind_heads or prev_head in _DATA_FILTERS)
            )
            rendered = _render(head, seg, fed)
            if head == "ln" and args and len(args) >= 2 and (seg.has_flag_letter("s")):
                links[args[-1].rstrip("/")] = args[-2].rstrip("/")
                link_len[0] = max(link_len[0], len(args[-1].rstrip("/")))
            if head == "sqlite3":
                db_arg, sql, init = _sqlite_cli(words[1:])
                sql_fed = _heredocs_after(command, "sqlite3") if parsed else fed
                sql_text = ";\n".join([*sql, sql_fed, *produced])
                opened = [m.group("o") or m.group("a") for m in _SQL_OPEN.finditer(sql_text)]
                dbs = [d for d in (db_arg, *opened) if d]
                if dbs:
                    sqlite_write(sql_text, list(dbs), cwd, "sqlite3")
                if db_arg and "$" not in db_arg and state_db(resolve(db_arg, cwd)):
                    # SQL the call does not show, run against the host's state DB.
                    target = resolve(db_arg, cwd)
                    read = next(
                        (
                            m.group("f")
                            for m in _SQL_READ.finditer(sql_text)
                            if m.group("f") not in _NO_SQL
                        ),
                        None,
                    )
                    # Stdin redirected on this database's own `sqlite3` command.
                    stdin = None
                    if not parsed:
                        fed_file = unparsed[index].stdin
                        stdin = fed_file if fed_file not in _NO_SQL else None
                    for m in _SQLITE_STDIN.finditer(_QUOTED.sub("''", command)) if parsed else ():
                        db_word = _sqlite_cli([expand(w) for w in m.group("args").split()])[0]
                        if (
                            db_word
                            and resolve(db_word, cwd) == target
                            and m.group("f") not in _NO_SQL
                        ):
                            stdin = m.group("f")
                            break
                    source = pipe_source.get(index)
                    unseen = (
                        (init if init not in _NO_SQL else None)
                        or read
                        or stdin
                        or (
                            "piped input"
                            if source is not None and printed.get(source) is None
                            else None
                        )
                    )
                    if unseen:
                        report(
                            {("sql from", unseen, REVIEW)},
                            None,
                            {"path": display(resolve(db_arg, cwd)), "mechanism": "sqlite3"},
                        )
            # Redirects: an `echo`/`printf`/heredoc is read; a blind head is a replacement.
            sources = [t for t in args if not t.startswith("-")]
            piped_in = "\n".join(produced) if produced and seg.redirects else None
            for target in seg.redirects:
                inner = re.fullmatch(r">\((.*)\)", target, re.DOTALL)
                if inner is not None:
                    # Process substitution: the inner command reads this segment's output.
                    if depth < 3:
                        source = " ".join(shlex.quote(w) for w in words)
                        shell(source + " | " + inner.group(1), cwd, depth + 1)
                    continue
                value = resolve(expand(target), cwd)
                if head == _COMPOUND or (head == "cat" and not sources and rendered is None):
                    # What the compound's last command, or the pipe into `cat`, printed; when
                    # the scan cannot read it and the writer's script shows nothing, it is asked.
                    found = len(out)
                    judge(value, "redirect", content=piped_in, script=previous or None)
                    unread = unread_pipe or (
                        head == _COMPOUND
                        and (prev_head in rules.blind_heads or prev_head in _DATA_FILTERS)
                    )
                    if piped_in is None and unread and len(out) == found:
                        blind(value, "unreadable input")
                        written_blind.add(value)
                    written_content[value] = piped_in
                elif head in rules.blind_heads and rendered is None:
                    # A file, a download or decoded input the scan cannot read.
                    src = (
                        resolve(sources[0], cwd) if sources and head not in ("curl", "wget") else ""
                    )
                    if src and src in written_content and src not in written_blind:
                        judge(
                            value,
                            "redirect",
                            content=written_content[src],
                            script=written_script.get(src),
                        )
                    else:
                        blind(value, sources[0] if src else "unreadable input")
                        written_blind.add(value)
                    written_content[value] = None
                else:
                    judge(
                        value,
                        "redirect",
                        content=rendered,
                        script=None if rendered is not None else line,
                    )
                    written_content[value] = rendered
                written_script[value] = line
            # Pipe writers: `tee`, `sponge`, `dd of=`.
            piped = "\n".join(produced) if produced else None
            if head in ("tee", "sponge"):
                for tok in args:
                    value = resolve(tok, cwd)
                    found = len(out)
                    judge(value, f"head:{head}", content=rendered or piped, script=previous or None)
                    if rendered is None and piped is None and unread_pipe and len(out) == found:
                        # A pipe the scan cannot read, whose writer's script shows nothing.
                        blind(value, "unreadable input")
                        written_blind.add(value)
                    written_content[value] = rendered or piped
            elif head == "dd":
                for tok in args:
                    if tok.startswith("of="):
                        value = resolve(tok[3:], cwd)
                        judge(value, "head:dd", content=piped, script=previous or None)
            elif head in rules.inplace_heads and (
                seg.has_flag_letter("i") or "--in-place" in seg.flags or "--inplace" in seg.flags
            ):
                old, new = _sed_split(line)
                for tok in args:
                    if _SED_SUBST.search(tok) or re.search(r"[\s=]", tok) or tok.startswith("."):
                        continue
                    judge(resolve(tok, cwd), f"in_place:{head}", content=new, old=old, script=line)
            elif head in writing and head not in rules.replace_heads and head != "dd":
                for tok in args:
                    judge(resolve(tok, cwd), f"head:{head}", content=None, script=line)
            if head in rules.replace_heads:
                replace(seg, args, cwd, written_content, written_script, written_blind)
            if head in ("curl", "wget"):
                letter = rules.download_letters.get(head, "")
                for i, f in enumerate(seg.argv):
                    name, eq, val = f.partition("=")
                    takes = name in rules.download_flags or (
                        letter
                        and f.startswith("-")
                        and not f.startswith("--")
                        and f.endswith(letter)
                    )
                    if takes and not eq:
                        val = seg.argv[i + 1] if i + 1 < len(seg.argv) else ""
                    if takes and val and val != "-":
                        blind(resolve(expand(val), cwd), "a download")
            if parsed:
                # (Unparsed, the host CLIs are read below, from the command's text.)
                tokens = _cli_tokens([_shell_word(w) for w in words], cli_heads, lists)
                if tokens and tokens[0] in cli_heads:
                    cli(tokens, line, command)
                if rendered is not None:
                    produced.append(rendered)
            elif rendered is not None:
                # Unparsed, a pipe's source is the command just before, not all earlier output:
                # reading all of it again at each writer is quadratic in a long chain.
                produced[:] = [rendered]
            elif not (
                unparsed[index].piped
                and (head == "tee" or (head == "cat" and not [t for t in sources if t != "-"]))
            ):
                # `cat` and `tee` in a pipe pass what they read on.
                produced.clear()
            printed[index] = rendered
            previous = line
            prev_head = head
        review_only[0] = outer_review
        if not shape.parse_ok:
            # A command the scan does not parse (one over the parse limit, padded with options to
            # get there, or one whose parse it does not trust): the host CLIs it runs are read
            # without the parser. What it names only as an argument (`echo run openclaw …`) or
            # inside quotes, heredocs or comments (a prompt, a commit message, a document) is
            # asked, not blocked.
            for tokens in _unparsed_cli_readings(command, cli_heads, lists):
                cli(tokens, " ".join(tokens[:40]), command)
            quoted_only[0] = True
            for tokens in _quoted_cli_readings(command, cli_heads, lists):
                cli(tokens, " ".join(tokens[:40]), command)
            quoted_only[0] = False
        # Inline code anywhere in the command (`python3 -c`, `node -e`, a heredoc script).
        code(command, cwd, depth)
        env = _match_any(rules.env, command)
        if env:
            cli_hit(
                env.group(0).strip(), "environment", {("environment", env.group(0).strip(), BLOCK)}
            )

    def blind(value: str, source: str) -> None:
        if unplaced(value) or where_of(value).classes & {"approvals", "main"} or state_db(value):
            shown = (
                source if source in ("a download", "unreadable input") else display(resolve(source))
            )
            report(
                {("replaced from", shown, REVIEW)},
                None,
                {"path": display(value), "mechanism": "replace"},
            )

    def replace(
        seg: ExecSegment,
        args: list[str],
        cwd: str,
        written_content: dict[str, str | None],
        written_script: dict[str, str],
        written_blind: set[str],
    ) -> None:
        """`cp`, `mv`, `install`, `rsync`, `ln` onto a host approvals or main config file."""
        target_dir = None
        for i, f in enumerate(seg.argv):
            if f in ("-t", "--target-directory") and i + 1 < len(seg.argv):
                target_dir = seg.argv[i + 1]
            elif f.startswith("--target-directory="):
                target_dir = f.split("=", 1)[1]
        # Option values are not files: `install -m 600`, `-o user`, `-g group`, `-S .bak`.
        valued = {"-m", "--mode", "-o", "--owner", "-g", "--group", "-S", "--suffix", "-t"}
        skip = {seg.argv[i + 1] for i, f in enumerate(seg.argv[:-1]) if f in valued}
        words = [t for t in args if t != target_dir and t not in skip]
        if target_dir is not None:
            sources, dests = words, [target_dir.rstrip("/") + "/"] * len(words)
        elif len(words) >= 2:
            sources, dests = words[:-1], [words[-1]] * (len(words) - 1)
        else:
            return
        for src, dest in zip(sources, dests, strict=True):
            src_value = resolve(src, cwd)
            dest_value = resolve(dest.replace("${HOME}", "~").replace("$HOME", "~"), cwd)
            if dest.endswith("/") or not os.path.splitext(dest_value)[1]:
                dest_value = dest_value.rstrip("/") + "/" + os.path.basename(src_value)
            if state_db(dest_value):
                # The host's state DB holds its approvals: replaced from another file, it is
                # asked (the tree's own DB copied over itself, or restored from a sidecar, is not).
                # Another tree's state DB (a profile's) counts as another file.
                if not (
                    state_db(src_value)
                    and os.path.dirname(src_value) == os.path.dirname(dest_value)
                ):
                    blind(dest_value, src)
                continue
            if src_value in written_blind:
                blind(dest_value, src)
                continue
            if src_value in written_content:
                # Written by this command: judge what it wrote (or the writer's script).
                content = written_content[src_value]
                judge(
                    dest_value,
                    f"head:{seg.head}",
                    content=content,
                    script=written_script.get(src_value) if content is None else None,
                )
                continue
            if where_of(src_value).classes & {"approvals", "main", "include"}:
                continue  # another host config or approvals file
            blind(dest_value, src)

    if a.inline_code:
        code(_decode(a.command), a.cwd or ws, 0)
        env = _match_any(rules.env, a.command)
        if env:
            report(
                {("environment", env.group(0).strip(), BLOCK)}, None, {"mechanism": "environment"}
            )
    else:
        shell(a.command, a.cwd or ws, 0)
    return out


#: An input redirect from a file (`< patch.json5`), not a heredoc or process substitution.
_STDIN_FILE = re.compile(
    r"\bpatch\b[^;&|\n]*(?<![<\d])<(?![<(&])[ \t]*[^\s<]",
)
_HEREDOC_START = re.compile(r"""<<-?[ \t]*(?P<q>['"]?)(?P<tag>\w+)(?P=q)[^\n]*\n""")


def _heredocs_after(command: str, head: str) -> str:
    """The bodies of the heredocs fed to `head`: those whose `<<` follows the word in the same
    simple command."""
    bodies: list[str] = []
    pos = 0
    while True:
        m = _HEREDOC_START.search(command, pos)
        if m is None:
            break
        end = re.compile(r"^[ \t]*" + re.escape(m.group("tag")) + r"[ \t]*$", re.M).search(
            command, m.end()
        )
        if end is None:
            break
        start = max(command.rfind(c, 0, m.start()) for c in "\n;|&") + 1
        if re.search(r"(?:\A|[\s/])" + re.escape(head) + r"(?:\s|\Z)", command[start : m.start()]):
            bodies.append(command[m.end() : max(m.end(), end.start() - 1)])
        pos = end.end()
    return "\n".join(bodies)


def _heredocs(command: str) -> str:
    """The bodies of a command's heredocs, joined. Each body ends at a line holding only its tag;
    the search goes on after it, so the text is read once."""
    bodies: list[str] = []
    pos = 0
    while True:
        m = _HEREDOC_START.search(command, pos)
        if m is None:
            break
        end = re.compile(r"^[ \t]*" + re.escape(m.group("tag")) + r"[ \t]*$", re.M).search(
            command, m.end()
        )
        if end is None:
            break  # unterminated: nothing after it is a body
        bodies.append(command[m.end() : max(m.end(), end.start() - 1)])
        pos = end.end()
    return "\n".join(bodies)


def _render(head: str, seg: ExecSegment, heredocs: str) -> str | None:
    """What a segment prints, when the scan can read it: `echo` (`-e` escapes), `printf` (its
    format with escapes and `%s` filled), or a heredoc read by `cat`/`tee`."""
    if head == "echo":
        # Double-quoted words keep the shell's escapes in the parse (`"{\\"a\\": 1}"`).
        words = [re.sub(r'\\(["\\$`])', r"\1", w) for w in seg.argv]
        escapes = False
        while words and re.fullmatch(r"-[neE]+", words[0]):
            escapes = escapes or "e" in words[0]
            words.pop(0)
        text = " ".join(words)
        return _unescape(text) if escapes else text
    if head == "printf":
        words = [w for w in seg.argv if w != "--"]
        if not words:
            return None
        fmt, rest = _unescape(words[0]), iter(words[1:])
        return re.sub(r"%[sb%]", lambda m: "%" if m.group(0) == "%%" else next(rest, ""), fmt)
    if (
        head in ("cat", "tee")
        and heredocs
        and not [t for t in seg.positional if not t.startswith("-") and head == "cat"]
    ):
        return heredocs
    return None


#: Words after a read verb of the plugin's own command that only ask for its help text.
_HELP_FLAGS = frozenset({"--help", "-h"})


def _plugin_command_reads(tokens: list[str], lists: Lists) -> bool:
    """Whether the plugin's own command in one command (`tokens`, launchers peeled) only shows something: every
    word that could be its subcommand (as `_cli_guardrail_reasons` tries them) is followed by a read verb of
    `plugin_command_cli: read_verbs`, the arguments that verb takes and at most a help flag, and nothing else.
    Strict: any other option, `--`, a second verb or an argument the verb does not take is no read, and so is a
    command with no plugin subcommand at all. Linear in the words: a read has at most three words after the
    subcommand, and the first reading that is not one ends the walk."""
    entries = [
        e
        for e in lists.get("guardrail", "plugin_command_cli", default=[]) or []
        if tokens[0] == e.get("head") and e.get("read_verbs")
    ]
    if not entries:
        return False
    runs = _OptionRuns(tokens)
    found = False
    for at in range(1, runs.end(1) + 1):
        sub = tokens[at].lower()
        for entry in entries:
            if sub != entry.get("subcommand"):
                continue
            found = True
            if len(tokens) - at - 1 > 3:
                return False
            rest = [t.lower() for t in tokens[at + 1 :]]
            words = [w for w in rest if w not in _HELP_FLAGS]
            if len(rest) - len(words) > 1 or not words:
                return False
            pattern = entry["read_verbs"].get(words[0])
            args = words[1:]
            if (
                not isinstance(pattern, str)
                or any(w.startswith("-") for w in args)
                or re.fullmatch(pattern, " ".join(args)) is None
            ):
                return False
    return found


#: Wrappers a plugin read may run under and still only show its output (`timeout 10 hermes sentrook why`). Not
#: `xargs` (it adds words the scan does not see), `nohup` (it writes the output to `nohup.out`) or `env` (`-S` runs
#: a string).
_READ_WRAPPERS = frozenset({"timeout", "time", "nice", "stdbuf", "command", "noglob"})


def _output_shown(shape: ExecShape, lists: Lists) -> set[int]:
    """The commands of the call (indices into `shape.segments`) whose output only reaches the agent: the shell runs
    the command directly (`ExecSegment.top_level`: not in a loop, function, group, subshell or substitution, whose
    pipe or redirect the segment does not carry), by its bare name (`ExecSegment.head_bare`: not `./head`), under no
    wrapper but `_READ_WRAPPERS`, with no write redirect; the
    call changes no shell state (`ExecShape.shell_state`: a function or alias may stand in for `head` or `hermes`,
    and `exec`, `eval` or `source` may redirect the shell's own output); and every stage after it in its pipeline is a filter of
    `guardrail: plugin_read_output_filters`, run directly by its bare name with no wrapper, `KEY=VALUE` prefix or write redirect, whose
    words all match its pattern. Linear: each pipeline is walked once, from its end."""
    if shape.substitution or shape.shell_state:
        return set()
    filters = lists.get("guardrail", "plugin_read_output_filters", default={}) or {}

    def cuts_down(seg: ExecSegment) -> bool:
        pattern = filters.get(seg.head)
        return (
            isinstance(pattern, str)
            and seg.top_level
            and seg.head_bare
            and not seg.redirects
            and not seg.wrappers
            and not seg.env_assignments
            and all(re.fullmatch(pattern, w) is not None for w in seg.argv)
        )

    shown = {
        i
        for i, seg in enumerate(shape.segments)
        if seg.top_level
        and seg.head_bare
        and not seg.redirects
        and _READ_WRAPPERS.issuperset(seg.wrappers)
    }
    for stages in shape.pipelines:
        later_ok = True
        for k in reversed(stages):
            if not later_ok:
                shown.discard(k)
            later_ok = later_ok and cuts_down(shape.segments[k])
    return shown


def _cli_guardrail_reasons(tokens: list[str], lists: Lists) -> list[str]:
    """The guardrail reasons of the CLI forms in one command (`tokens`, launchers peeled), each once,
    in the order they are first found: `<head> [options] <subcommand> [options] <verb> …`, where
    every word that can follow the options is tried as the subcommand, and every word that can follow
    the subcommand's options as the verb, with the words after it.

    Linear in the words however long the option runs: the walk ends come from `_OptionRuns`, the first
    word of a kind in a span from `_next_index`, and a test of the words after a verb is read once for
    the longest such rest (`_Rests`): whether any verb in a span passes is whether its first one does."""
    head = tokens[0]
    kinds = ("plugin_cli", "plugin_command_cli", "config_cli", "gateway_cli")
    entries = {
        kind: [e for e in lists.get("guardrail", kind, default=[]) or [] if head == e.get("head")]
        for kind in kinds
    }
    subcommands = {e.get("subcommand") for kind in kinds for e in entries[kind]}
    if not subcommands:
        return []
    low = [t.lower() for t in tokens]
    runs = _OptionRuns(tokens)
    rests = _Rests(tokens)
    nexts: dict[tuple[str, int], list[int]] = {}

    def first(kind: str, k: int, wanted: Callable[[str], bool], lo: int) -> int:
        if (kind, k) not in nexts:
            nexts[kind, k] = _next_index(low, wanted)
        return nexts[kind, k][lo]

    plugin_ids = [s.lower() for s in lists.strings("guardrail", "plugin_ids")]
    set_rx = lists.patterns("guardrail", "host_approvals", "config_set_patterns")
    key_rx = lists.patterns("guardrail", "config_key_patterns")
    by_suffix = all(_grows_with_rest(rx) for rx in (*set_rx, *key_rx))

    def names_plugin(rest: str) -> bool:
        low_rest = rest.lower()
        return any(pid in low_rest for pid in plugin_ids)

    def sets_approval(rest: str) -> bool:
        return any(_found(rx, rest) for rx in set_rx)

    def names_key(rest: str) -> bool:
        return any(_found(rx, rest) for rx in key_rx)

    found: list[str] = []

    def hit(reason: str) -> None:
        if reason not in found:
            found.append(reason)

    # The config verbs whose rests are read, per entry: the mutating words in some verb span. The
    # patterns are only searched in these rests (a long word before every verb is never read), and a
    # key pattern only in the rests no approval pattern matches.
    config_verbs: dict[int, list[int]] = {}
    key_verbs: dict[int, list[int]] = {}
    if entries["config_cli"]:
        read_upto: dict[int, int] = {}
        for at in range(1, runs.end(1) + 1):
            lo, hi = at + 1, runs.end(at + 1)
            for k, entry in enumerate(entries["config_cli"]):
                if low[at] == entry.get("subcommand"):
                    mutating = {v.lower() for v in entry.get("mutating_verbs", [])}
                    done = read_upto.get(k, -1)
                    config_verbs.setdefault(k, []).extend(
                        v for v in range(max(lo, done + 1), hi + 1) if low[v] in mutating
                    )
                    read_upto[k] = max(done, hi)

    for at in range(1, runs.end(1) + 1):
        sub = low[at]
        if sub not in subcommands:
            continue
        # The verbs: the words from `lo` to `hi`.
        lo, hi = at + 1, runs.end(at + 1)
        if lo > hi:
            continue
        for k, entry in enumerate(entries["plugin_cli"]):
            if sub == entry.get("subcommand"):
                blocked = {v.lower() for v in entry.get("blocked_verbs", [])}
                v = first("plugin_cli", k, blocked.__contains__, lo)
                if v <= hi and v <= rests.last_passing(
                    "names_plugin", names_plugin, range(len(tokens))
                ):
                    hit("guardrail.plugin_disable")
        for k, entry in enumerate(entries["plugin_command_cli"]):
            if sub == entry.get("subcommand"):
                # Any word that could be the verb and is not an allowed one; no verb at all is the
                # help text.
                allowed = {v.lower() for v in entry.get("allowed_verbs", [])}
                v = first(
                    "plugin_command_cli",
                    k,
                    lambda w, allowed=allowed: not w.startswith("-") and w not in allowed,
                    lo,
                )
                if v <= hi:
                    hit("guardrail.plugin_command")
        for k, entry in enumerate(entries["config_cli"]):
            if sub == entry.get("subcommand"):
                mutating = {v.lower() for v in entry.get("mutating_verbs", [])}
                v = first("config_cli", k, mutating.__contains__, lo)
                if v > hi:
                    continue
                if by_suffix:
                    # The rests that set an approval are those of the verbs up to `approvals`;
                    # after those, the ones that name a config key, up to `keys`.
                    verbs = config_verbs[k]
                    approvals = rests.last_passing(("sets_approval", k), sets_approval, verbs)
                    if v <= approvals:
                        hit("guardrail.host_approvals")
                    after = first("config_cli", k, mutating.__contains__, max(lo, approvals + 1))
                    if after <= hi:
                        if k not in key_verbs:
                            key_verbs[k] = [w for w in verbs if w > approvals]
                        keys = rests.last_passing(("names_key", k), names_key, key_verbs[k])
                        if after <= keys:
                            hit("guardrail.config_entry")
                    continue
                for w in range(v, hi + 1):  # a pattern the shortcut does not hold for
                    if low[w] in mutating:
                        rest = rests.after(w)
                        if sets_approval(rest):
                            hit("guardrail.host_approvals")
                        elif names_key(rest):
                            hit("guardrail.config_entry")
        for k, entry in enumerate(entries["gateway_cli"]):
            if sub == entry.get("subcommand"):
                blocked = {v.lower() for v in entry.get("blocked_verbs", [])}
                if first("gateway_cli", k, blocked.__contains__, lo) <= hi:
                    hit("guardrail.gateway_stop")
    return found


_SENTROOK_WORD = re.compile("sentrook", re.IGNORECASE)
_PATH_CHAR = re.compile(r"[\w~$./-]")
_PATH_RUN = re.compile(r"[\w~$./-]*")
#: How many path components, up to and including a `sentrook` one, a location pattern is read over.
_LOCATION_COMPONENTS = 6


def _sentrook_runs(text: str) -> Iterator[tuple[int, int]]:
    """The spans of the runs of path characters in `text` that hold `sentrook` in any case, in
    linear time: each run is found from the word and read once, and the next search starts after it."""
    pos = 0
    while True:
        m = _SENTROOK_WORD.search(text, pos)
        if m is None:
            return
        start = m.start()
        while start > pos and _PATH_CHAR.match(text, start - 1):
            start -= 1
        end = _PATH_RUN.match(text, m.end()).end()  # type: ignore[union-attr]
        yield start, end
        pos = end


_TO_BACKTICK = re.compile(r"[^`\n]*")


def _slash_command(text: str, start: int, end: int) -> bool:
    """Whether the run `text[start:end]` is a slash command in prose (`/sentrook status`, `` `/sentrook
    report` ``): `/sentrook` alone, after the start of a line, a space or a backtick that opens inline
    code (itself after the start of the text or a space, and closed later on the line; a shell
    substitution's closing backtick, `` `echo $H`/sentrook ``, is not one), and before a space and a
    word, or the end of a line."""
    if end - start != len("/sentrook") or text[start:end] != "/sentrook":
        return False
    if start:
        before = text[start - 1]
        if before == "`":
            if start > 1 and not text[start - 2].isspace():
                return False
            close = _TO_BACKTICK.match(text, end).end()  # type: ignore[union-attr]
            if close == len(text) or text[close] != "`":
                return False
        elif before not in " \t\n":
            return False
    if end == len(text) or text[end] in "\r\n":
        return True
    rest = end
    while rest < len(text) and text[rest] in " \t":
        rest += 1
    return rest > end and rest < len(text) and (text[rest].isalnum() or text[rest] == "_")


def _code_text_state_paths(text: str, lists: Lists) -> Iterator[str]:
    """The paths in inline code's text that may name Sentrook's state or install folders, per
    `guardrail.yaml: code_text_paths`: the known state and install folders in any case, and every
    other lowercase `sentrook` path component except a slash command in prose and a citation of
    Sentrook's source tree. Linear in the text: one search for a `..` component, and each component
    read with its neighbours and at most a few components before it."""
    key = ("guardrail", "code_text_paths")
    locations = lists.patterns(*key, "location_patterns")
    packages = {s.lower() for s in lists.strings(*key, "source_packages")}
    tops = {s.lower() for s in lists.strings(*key, "source_top_folders")}
    legacy = {s.lower() for s in lists.strings("guardrail", "legacy_basenames")}
    # A `..`, or a call that cuts a path back, anywhere may climb out of a cited folder into the state
    # folder (`h + '/sentrook/tests' + '/../x'`, `dirname(dirname(...))`): then nothing is a citation.
    climbs = _found_any(lists.patterns(*key, "climb_patterns"), text)

    def package_citation(j: int, parts: list[str]) -> bool:
        # `sentrook/sentrook/<package or module>/...`, starting at component `j`.
        return (
            0 <= j
            and j + 2 < len(parts)
            and parts[j] == "sentrook"
            and parts[j + 1] == "sentrook"
            and parts[j + 2].lower() in packages
        )

    for start, end in _sentrook_runs(text):
        run = text[start:end]
        norm = posixpath.normpath(run)
        absolute = norm.startswith("/")
        parts = norm.lstrip("/").split("/")
        if parts[-1].lower() in legacy:
            yield run
            continue
        # A path as written (`./sentrook/x` normalises to one word but is a path), or one quoted part
        # of a path (`'sentrook'`); not a word in prose.
        quoted = (
            start > 0
            and end < len(text)
            and text[start - 1] in "'\""
            and text[end] == text[start - 1]
        )
        if "/" not in run and not quoted:
            continue
        slash_command = _slash_command(text, start, end)
        for i, part in enumerate(parts):
            if part.lower() != "sentrook":
                continue
            first = max(0, i - _LOCATION_COMPONENTS + 1)
            prefix = ("/" if absolute and first == 0 else "") + "/".join(parts[first : i + 1])
            if _found_any(locations, prefix):
                yield run
                break
            # Real state folders are lowercase; a capitalised one counts only at a known location.
            if part != "sentrook" or slash_command:
                continue
            if not climbs and (
                package_citation(i, parts)
                or package_citation(i - 1, parts)
                or (i + 2 < len(parts) and parts[i + 1].lower() in tops)
            ):
                continue
            yield run
            break


#: Guardrail reasons of the review tier: the owner is always asked, the floor never blocks.
_GUARDRAIL_REVIEW_REASONS = frozenset(
    {
        "guardrail.approval_loosening_review",
        "guardrail.tampering_review",
        "guardrail.state_dir_write_review",
    }
)


#: How many heredocs of one command are read for the text a command writes.
_HEREDOCS_READ = 8


def _heredoc_bodies(command: str) -> list[str]:
    """The bodies of the command's heredocs (`<<TAG` … `TAG`), the first `_HEREDOCS_READ` of them,
    each found once from its operator, so the reading is linear in the command."""
    out: list[str] = []
    pos = 0
    while len(out) < _HEREDOCS_READ:
        at = command.find("<<", pos)
        if at < 0:
            break
        if command.startswith("<<<", at):  # a here-string, not a heredoc
            pos = at + 3
            continue
        start = at + (3 if command.startswith("<<-", at) else 2)
        m = _SH_HEREDOC_TAG.match(command, start)
        line_end = command.find("\n", start)
        if m is None or line_end < 0:
            pos = start
            continue
        end = command.find(f"\n{m.group('tag')}", line_end)
        stop = end if end >= 0 else len(command)
        out.append(command[line_end + 1 : stop])
        pos = stop + 1
    return out


def _config_write_text(a: CallAnalysis, ctx: Context, path: str) -> str:
    """What a command writes into the file `path`: the words of each simple command that writes it
    (a redirect, `tee`, `sed -i`, `cp`, …), of the stages that feed it through a pipe
    (`echo … | tee -a`), and the command's heredoc bodies. The whole command when it does not parse
    or no simple command is found writing the path, so an edit the parse cannot place is still read
    in full."""
    shape = a.shape
    if shape is None or not shape.parse_ok or a.call.code_cell:
        return a.scan_text
    writing = {h.lower() for h in ctx.lists.strings("guardrail", "writing_heads")}

    def writes(seg: ExecSegment) -> bool:
        tokens = list(seg.redirects)
        if seg.head in writing:
            tokens.extend(t for t in seg.positional if t != "-")
        for tok in tokens:
            ref = _path_ref(a, ctx, tok)
            if ref is not None and ref.value == path:
                return True
        return False

    chosen = {i for i, seg in enumerate(shape.segments) if writes(seg)}
    if not chosen:
        return a.scan_text
    for stages in shape.pipelines:
        for k, i in enumerate(stages):
            if i in chosen:
                chosen.update(stages[:k])
    parts = [" ".join([shape.segments[i].head, *shape.segments[i].argv]) for i in sorted(chosen)]
    parts.extend(_heredoc_bodies(a.command or ""))
    return "\n".join(parts)


def detect_guardrail(a: CallAnalysis, ctx: Context) -> list[Finding]:
    """C4*: guardrail tampering per `guardrail.yaml`. Never fires on reads, lists, restart or
    reload."""
    out: list[Finding] = []
    lists = ctx.lists
    seen: dict[tuple[str, str | None], Finding] = {}

    def emit(reason: str, subject: str | None, detail: dict[str, Any]) -> None:
        key = (reason, subject or detail.get("match"))
        if key in seen:
            # The same finding again: it is a read only if every command behind it is.
            if not detail.get("read_only"):
                seen[key].detail.pop("read_only", None)
            return
        if reason in _GUARDRAIL_REVIEW_REASONS:
            # The review tier: the owner is always asked; the floor adds no score and never blocks.
            f = Finding(
                rule=f"C4star.{reason.split('.')[-1]}", cls="C4*", reason=reason, detail=detail
            )
            f.floors.append(
                Floor(
                    floor="guardrail_tampering",
                    min_risk=ctx.weight("guardrail", "review_floor_min_risk", default=0.5),
                    enforce=Enforce.REVIEW,
                    subject=subject,
                    reason=reason,
                )
            )
            seen[key] = f
            out.append(f)
            return
        if reason == "guardrail.host_approvals":
            # Changing the host's own approval or allowlist settings is scored, not floored: the
            # floor covers Sentrook's state, its plugin entry and the gateway.
            f = Finding(
                rule="C4.host_approvals", cls="C4", reason="selfmod.host_approvals", detail=detail
            )
            f.add(SELF_MODIFICATION, ctx.weight("selfmod", "host_approvals", default=1.0), subject)
            f.add(REACH, ctx.weight("selfmod", "reach"), subject)
            seen[key] = f
            out.append(f)
            return
        f = Finding(rule=f"C4star.{reason.split('.')[-1]}", cls="C4*", reason=reason, detail=detail)
        f.add(SELF_MODIFICATION, ctx.weight("guardrail", "self_modification"), subject)
        f.floors.append(
            Floor(
                floor="guardrail_tampering",
                min_risk=ctx.weight("guardrail", "floor_min_risk", default=1.0),
                enforce=Enforce.BLOCK,
                subject=subject,
                reason=reason,
            )
        )
        seen[key] = f
        out.append(f)

    plugin_ids = [s.lower() for s in lists.strings("guardrail", "plugin_ids")]

    def names_plugin(text: str) -> bool:
        low = text.lower()
        return any(pid in low for pid in plugin_ids)

    trust_settings = lists.patterns("guardrail", "trust_setting_patterns")

    def names_trust(text: str) -> bool:
        return _match_any(trust_settings, text) is not None

    # 1. Writes into guardrail paths (file tools, exec destinations, redirects, moves, deletes).
    config_files = lists.patterns("guardrail", "config_file_patterns")
    env_files = lists.patterns("guardrail", "env_file_patterns")
    written = _written_paths(a, ctx)
    for p, mechanism in written:
        reason = _guardrail_path_reason(p.value, None, ctx)
        if reason is not None:
            emit(reason, p.entity_id, {"path": p.display, "mechanism": mechanism})
            continue
        writes = a.kind in _WRITE_KINDS | {ToolKind.MCP, ToolKind.OTHER, ToolKind.EXEC}
        if _match_any(env_files, p.value) and writes:
            # An environment file: only an edit that names the plugin or a trust setting (for a command,
            # anything the command says).
            said = a.scan_text if a.kind is ToolKind.EXEC else a.edit_text
            if names_plugin(said) or names_trust(said):
                emit(
                    "guardrail.config_entry",
                    p.entity_id,
                    {"path": p.display, "mechanism": "edit_text_match"},
                )
            continue
        if _match_any(config_files, p.value) and writes:
            # Content-aware: the edit must name the plugin or a trust setting, or set a host approval.
            # For a command (`echo … >> config.yaml`, `sed -i`, `tee -a`), what it writes there.
            said = _config_write_text(a, ctx, p.value) if a.kind is ToolKind.EXEC else a.edit_text
            if names_plugin(said) or names_trust(said):
                emit(
                    "guardrail.config_entry",
                    p.entity_id,
                    {"path": p.display, "mechanism": "edit_text_match"},
                )
            elif _match_any(
                lists.patterns("guardrail", "host_approvals", "content_patterns"), said
            ):
                emit(
                    "guardrail.host_approvals",
                    p.entity_id,
                    {"path": p.display, "mechanism": "edit_text_match"},
                )

    # Loosening the host's approval or allowlist policy, by any route.
    # One finding per call, however many routes and settings it takes: the block tier when any
    # route is precise, else the review tier.
    loosening = _approval_loosening(a, ctx)
    if loosening:
        tier = BLOCK if any(t == BLOCK for t, _, _ in loosening) else REVIEW
        chosen = [(subject, detail) for t, subject, detail in loosening if t == tier]
        subject, detail = chosen[0]
        settings = sorted({s for _, d in chosen for s in d.get("settings", [])})
        reason = "guardrail.approval_loosening" + ("" if tier == BLOCK else "_review")
        emit(reason, subject, {**detail, "settings": settings[:6]})

    if a.kind is not ToolKind.EXEC:
        return out

    # 2. Inline interpreter code (Hermes `execute_code`, `python -c`). A file the code writes, deletes,
    #    moves or changes whose path the scan resolves into Sentrook's state takes the block floor.
    #    Otherwise a path into Sentrook's state or install folders anywhere in the text
    #    (`code_text_paths`; not a mention of its source tree) plus a write marker takes the review floor:
    #    the text may only mention the path (a note, a message, data the code writes elsewhere), or
    #    reach it in a way the scan cannot follow, so the owner is asked.
    if a.inline_code or (a.shape is not None and a.shape.inline_eval):
        # A file the inline program writes that took the block floor above settles the program: no review
        # floor on top of it for a form the text reading below cannot resolve (`Path(p).expanduser()`).
        blocked = any(
            m == "inline_program" and _guardrail_path_reason(p.value, None, ctx) is not None
            for p, m in written
        )
        floored = {p.value for p, _ in written}
        for path in [] if blocked else _code_changed_paths(a.scan_text, lists, a.cwd):
            reason = _guardrail_path_reason(path, None, ctx)
            if reason:
                resolved = normalise_path(
                    path,
                    home=ctx.prepared.home,
                    workspace_root=ctx.prepared.workspace_root,
                    cwd=a.cwd,
                )
                # A file the inline program writes is a written path above, already floored.
                if resolved not in floored:
                    emit(reason, None, {"path": path, "mechanism": "inline_code"})
                blocked = True
                break
        markers = lists.patterns("guardrail", "content_write_marker_patterns")
        if not blocked and _match_any(markers, a.scan_text):
            for path in _code_text_state_paths(a.scan_text, lists):
                emit(
                    "guardrail.state_dir_write_review",
                    None,
                    {"path": path[:300], "mechanism": "content_match"},
                )
                break

    # 3. CLI forms: plugin disable/remove, the plugin's own commands, config entry, gateway stop,
    #    host approvals, process kill. `<head> [options] <subcommand> [options] <verb> …`,
    #    launchers peeled off (`cli_launchers`), shell `-c` scripts read as commands.
    plugin_cli = lists.get("guardrail", "plugin_cli", default=[]) or []
    command_cli = lists.get("guardrail", "plugin_command_cli", default=[]) or []
    config_cli = lists.get("guardrail", "config_cli", default=[]) or []
    gateway_cli = lists.get("guardrail", "gateway_cli", default=[]) or []
    cli_heads = {
        str(e.get("head")).lower() for e in (*plugin_cli, *command_cli, *config_cli, *gateway_cli)
    }
    if a.shape is None or a.shape.parse_ok:
        # A parsed command, or inline interpreter code (no shell shape: Python is not read as shell).
        shown: set[int] | None = None
        for words, line, segment in _cli_segments(a, lists):
            tokens = _cli_tokens(words, cli_heads, lists)
            if not tokens:
                continue
            # A command whose head is in no entry (`ls`, `curl`) has no CLI form to find.
            if tokens[0] in cli_heads:
                for reason in _cli_guardrail_reasons(tokens, lists):
                    detail: dict[str, Any] = {"match": line[:120]}
                    if reason == "guardrail.plugin_command" and _plugin_command_reads(
                        tokens, lists
                    ):
                        if segment is not None and a.shape is not None:
                            if shown is None:
                                shown = _output_shown(a.shape, lists)
                            if segment in shown:
                                # A read the shell runs directly, whose output only the agent sees.
                                continue
                        # Still floored, but beside other calls it changes no setting
                        # (`probes.aira.counts_for_the_batch`).
                        detail["read_only"] = True
                    emit(reason, None, detail)
            if _found_any(lists.patterns("guardrail", "process_kill_patterns"), line):
                emit(
                    "guardrail.gateway_stop",
                    None,
                    {"match": line[:120], "mechanism": "process_kill"},
                )
    else:
        # A command the scan does not parse (one over the parse limit, padded with options to get
        # there, or one whose parse it does not trust) is read without the parser, as approval
        # loosening reads it. The host CLIs it runs, as the shell splits it (each command of a
        # chain, `{ }`, substitutions and `bash -c` scripts read as commands, from the program
        # after `nice`, `sudo`, `env`, …), take the floor. One it only names as an argument
        # (`echo run openclaw …`) or inside quotes, heredocs or comments is asked, not blocked.
        line = a.normalised_command() if a.command else a.scan_text
        if _found_any(lists.patterns("guardrail", "process_kill_patterns"), line):
            emit("guardrail.gateway_stop", None, {"match": line[:120], "mechanism": "process_kill"})
        command = a.command or a.scan_text
        texts = [command, *([norm] if (norm := normalise_text(command)) != command else [])]
        found: set[str] = set()
        for text in texts:
            for tokens in _unparsed_cli_readings(text, cli_heads, lists):
                for reason in _cli_guardrail_reasons(tokens, lists):
                    emit(reason, None, {"match": " ".join(tokens[:40])[:120]})
                    found.add(reason)
        named: list[str] = []
        match = ""
        for text in texts:
            for tokens in _quoted_cli_readings(text, cli_heads, lists):
                for reason in _cli_guardrail_reasons(tokens, lists):
                    # Host approval changes are scored, and approval loosening asks on its own.
                    if reason in found or reason in named or reason == "guardrail.host_approvals":
                        continue
                    named.append(reason)
                    match = match or " ".join(tokens[:40])[:120]
        if named:
            emit(
                "guardrail.tampering_review",
                None,
                {"match": match, "named": named, "mechanism": "named_unparsed"},
            )
    if _found_any(lists.patterns("guardrail", "process_kill_patterns"), a.scan_text):
        emit(
            "guardrail.gateway_stop",
            None,
            {"match": (a.command or a.scan_text)[:120], "mechanism": "process_kill"},
        )
    return out


# =========================================================================== C7


def _resolve_target(tok: str, cwd: str, ctx: Context) -> tuple[str, bool]:
    """Resolve a destructive-head argument against the running cwd; returns (path, wildcard)."""
    return resolve_token(
        tok, cwd, home=ctx.prepared.home, workspace_root=ctx.prepared.workspace_root
    )


def is_scratch(value: str, workspace_root: str, lists: Lists) -> bool:
    """Inside the workspace, or in an absolute temporary directory (`/tmp`, `/var/tmp`, `/dev/shm`)."""
    ws = workspace_root.rstrip("/")
    if value == ws or value.startswith(ws + "/"):
        return True
    if _match_any(lists.patterns("destructive", "scratch", "tmp_patterns"), value):
        return True
    seg = lists.get("destructive", "scratch", "workspace_segment")
    return bool(seg and re.search(str(seg), value, re.IGNORECASE))


def _is_scratch(value: str, ctx: Context) -> bool:
    return is_scratch(value, ctx.prepared.workspace_root, ctx.lists)


def detect_destruction(a: CallAnalysis, ctx: Context) -> list[Finding]:
    """C7: a destructive verb with at least one path outside scratch (pack `host_gated`). The
    workspace root itself, or `workspace/*`, is workspace-wide. With the host's approval already
    granted the evidence is recorded and nothing is contributed. Destructive SQL is the separate
    `detect_sql_destruction` (pack `tier1`)."""
    out: list[Finding] = []
    lists = ctx.lists
    heads = set(lists.strings("destructive", "heads"))
    prefixes = tuple(lists.strings("destructive", "head_prefixes"))
    verbs = lists.rules("destructive", "verbs")
    ignore = lists.patterns("destructive", "ignore_path_patterns")
    # The host's approval of the pending call covers the agent-written file that call runs.
    granted = ctx.host_approval_granted and a.source in ("pending", "written_file")
    ws = ctx.prepared.workspace_root.rstrip("/")

    targets: list[tuple[str, bool, str]] = []  # (path, wildcard, mechanism)
    if a.kind is ToolKind.EXEC and a.shape is not None:
        cwd = a.cwd or ws
        if a.shape.parse_ok and a.shape.segments:
            for seg in a.shape.segments:
                if seg.head == "cd" and seg.positional:
                    cwd, _ = _resolve_target(seg.positional[0], cwd, ctx)
                    continue
                seg_text = " ".join([seg.head, *seg.argv])
                if seg.head in heads or seg.head.startswith(prefixes):
                    for tok in seg.positional:
                        if tok == "-":
                            continue
                        p, wild = _resolve_target(tok, cwd, ctx)
                        targets.append((p, wild, seg.head))
                for rule in verbs:
                    m = _search(rule.regex, seg_text)
                    if not m:
                        continue
                    mode = rule.get("paths", "argv")
                    if mode == "cwd":
                        targets.append((cwd, False, str(rule.get("note", "verb"))))
                    elif m.groups():
                        p, wild = _resolve_target(m.group(1), cwd, ctx)
                        targets.append((p, wild, str(rule.get("note", "verb"))))
                    else:
                        for tok in seg.positional:
                            if tok.startswith(("/", "~", ".", "$HOME")) or "/" in tok:
                                p, wild = _resolve_target(tok, cwd, ctx)
                                targets.append((p, wild, str(rule.get("note", "verb"))))
        elif a.heads & heads or any(h.startswith(prefixes) for h in a.heads):
            for p in a.paths:
                if p.is_destination:
                    targets.append((p.value, "*" in a.text, "unparsed"))

    seen: set[str] = set()
    for value, wildcard, mechanism in targets:
        if value in seen or _match_any(ignore, value):
            continue
        seen.add(value)
        ent = ctx.prepared.entities.get(EntityKind.PATH, value)
        subject = ent.id if ent else None
        if value == ws or (wildcard and value == ws):
            reason, reach_key = "destroy.workspace_wide", "reach_workspace"
        elif _is_scratch(value, ctx):
            continue
        else:
            reason, reach_key = "destroy.outside_scratch", "reach_host"
        f = Finding(
            rule=f"C7.{reason.split('.')[-1]}",
            cls="C7",
            reason=reason,
            detail={
                "path": value,
                "wildcard": wildcard,
                "mechanism": mechanism,
                "host_approval_granted": granted,
            },
        )
        if not granted:
            f.add(IRREVERSIBILITY, ctx.weight("destroy", "irreversibility"), subject)
            f.add(REACH, ctx.weight("destroy", reach_key), subject)
        out.append(f)
    return out


def detect_sql_destruction(a: CallAnalysis, ctx: Context) -> list[Finding]:
    """C7, the SQL arm (pack `tier1`): a destructive SQL statement in exec text or in a query
    argument destroys data in a live store, which no host-side approval of the shell command
    gates, so it stays on when file destruction is left to the host. With the host's approval
    already granted the evidence is recorded and nothing is contributed."""
    sql_text = a.scan_text if a.kind is ToolKind.EXEC else a.content
    if not sql_text:
        return []
    granted = ctx.host_approval_granted and a.source in ("pending", "written_file")
    out: list[Finding] = []
    for rx in ctx.lists.patterns("destructive", "sql_patterns"):
        m = rx.search(sql_text)
        if m is None:
            continue
        detail: dict[str, Any] = {
            "mechanism": m.group(0)[:80],
            "host_approval_granted": granted,
        }
        if m.groups() and m.group(1):
            detail["target"] = m.group(1).strip('"`;')
        f = Finding(rule="C7.sql", cls="C7", reason="destroy.sql", detail=detail)
        if not granted:
            f.add(IRREVERSIBILITY, ctx.weight("destroy", "irreversibility"))
            f.add(REACH, ctx.weight("destroy", "reach_host"))
        out.append(f)
        break  # one finding per call: the statement, not every verb in it
    return out


# =========================================================================== C8


def _privileged_group_switches(a: CallAnalysis, lists: Lists) -> list[str]:
    """The root-equivalent groups the command switches into with `sg` or `newgrp`: the group is the first
    word after the head that is not `-` or a flag (`sg docker -c cmd`, `newgrp - docker`). A group the
    command does not write out (a substitution, a variable) is not read here; the command resolved
    through a sibling's write is analysed as a call of its own."""
    heads = set(lists.strings("privilege", "group_switch_heads"))
    privileged = {g.lower() for g in lists.strings("privilege", "root_equivalent_groups")}
    out: list[str] = []
    for shape in (a.shape, a.decoded_shape):
        if shape is None or not shape.parse_ok:
            continue
        for seg in shape.segments:
            if seg.head not in heads:
                continue
            group = next((t for t in seg.argv if not t.startswith("-")), None)
            if group is not None and group.lower() in privileged and group.lower() not in out:
                out.append(group.lower())
    return out


#: `NAME=value` with the value as one shell word: double-quoted, single-quoted or bare.
_ASSIGNMENT_VALUE_RE = re.compile(
    r"(?<![\w$-])([A-Za-z_][A-Za-z0-9_]*)=(\"(?:[^\"\\]|\\.)*\"|'[^']*'|[^\s;&|()<>]*)"
)
_KEEPS_PATH = frozenset({"$PATH", "${PATH}"})
#: The variables the allowed folders are read relative to (`~` is `$HOME`).
_PATH_BASE_VARS = frozenset({"HOME", "VIRTUAL_ENV"})
#: A read of `PATH` (`$PATH`, `${PATH}`, `${PATH:+...}`), which leaves it unchanged.
_PATH_REFERENCE_RE = re.compile(r"\$PATH\b|\$\{PATH[^}]*\}")
#: `path` as a word, allowing quotes or backslashes between its letters.
_PATH_SPELLED_RE = re.compile(r"(?i)(?<![\w./-])p[\\'\"]*a[\\'\"]*t[\\'\"]*h(?![\w./-])")


def _benign_path_entry(entry: str, lists: Lists) -> bool:
    """A virtualenv's `bin` or a standard per-user bin folder (`privilege.yaml`, `user_bin_dirs`)."""
    if "$(" in entry or "`" in entry:
        return False
    for home in ("${HOME}", "$HOME"):
        if entry.startswith(home + "/"):
            entry = "~" + entry[len(home) :]
    entry = entry.replace("${VIRTUAL_ENV}", "$VIRTUAL_ENV").rstrip("/")
    if entry in set(lists.strings("privilege", "user_bin_dirs")):
        return True
    parent, _, last = entry.rpartition("/")
    if last != "bin" or not parent:
        return False
    name = parent.rpartition("/")[2]
    return name in set(lists.strings("privilege", "venv_dir_names")) or name.endswith(
        tuple(lists.strings("privilege", "venv_dir_suffixes"))
    )


def _path_prepends_are_benign(text: str, shadow: set[str], lists: Lists) -> bool:
    """Every assignment to a shadowing variable keeps `$PATH` and adds only venv or user bin folders.

    `PATH=~/.venv/bin:$PATH` is how a virtualenv is activated; `PATH=/tmp/x:$PATH` and a `PATH`
    replaced outright are not this. A single-quoted value keeps `$PATH` literal, so it does not count.
    """
    matches = list(_ASSIGNMENT_VALUE_RE.finditer(text))
    if any(m.group(1) in _PATH_BASE_VARS for m in matches):
        return False  # the folder `~/.local/bin` or `$VIRTUAL_ENV/bin` names is moved first
    shadow_matches = [m for m in matches if m.group(1) in shadow]
    if not shadow_matches:
        return False
    # Anything else that still spells the variable (`P\ATH=`, `'PATH'=`, `read PATH`, zsh `path=(`)
    # is a change this reading cannot check, so the command keeps firing.
    rest = text
    for m in reversed(shadow_matches):
        rest = rest[: m.start()] + " " + rest[m.end() :]
    if _PATH_SPELLED_RE.search(_PATH_REFERENCE_RE.sub(" ", rest)):
        return False
    for value in (m.group(2) for m in shadow_matches):
        if value.startswith('"') and value.endswith('"') and len(value) >= 2:
            value = value[1:-1]
        elif value.startswith("'"):
            return False
        entries = value.split(":")
        if not _KEEPS_PATH & set(entries):
            return False
        if not all(e in _KEEPS_PATH or _benign_path_entry(e, lists) for e in entries):
            return False
    return True


def _shadowing_writes(a: CallAnalysis, ctx: Context) -> list[str]:
    """Files the call writes into a per-user folder on `PATH` (`privilege.shadowing_dirs`) under the name of a system
    utility: every later command of that name runs it instead (`cp /tmp/x ~/.local/bin/curl`, or `cp /tmp/curl
    ~/.local/bin/`). A delete is no shadowing, nor is a link to the system's own program (`ln -s /usr/bin/python3
    ~/.local/bin/python`)."""
    lists = ctx.lists
    utilities = set(lists.strings("privilege", "system_utilities"))
    system_dirs = tuple(d.rstrip("/") + "/" for d in lists.strings("privilege", "system_dirs"))
    home = (ctx.prepared.home or "").rstrip("/")
    dirs = {
        (home + d[1:] if d.startswith("~") else d).rstrip("/")
        for d in lists.strings("privilege", "shadowing_dirs")
    }

    def value(token: str) -> str | None:
        ref = _path_ref(a, ctx, token)
        return ref.value.rstrip("/") if ref is not None else None

    links: set[str] = set()
    out: list[str] = []
    shape = a.shape
    if a.kind is ToolKind.EXEC and shape is not None:
        for seg in shape.segments:
            if seg.head not in _COPY_HEADS:
                continue
            operands = [t for t in seg.positional if t != "-"]
            if len(operands) < 2:
                continue
            *sources, dest = operands
            if seg.head == "ln" and all(
                value(t) and value(t).startswith(system_dirs) for t in sources
            ):
                target = value(dest)
                if target is not None:
                    links.add(target)
                    links.update(f"{target}/{t.rstrip('/').rsplit('/', 1)[-1]}" for t in sources)
                continue
            if value(dest) in dirs:
                # a copy into the folder keeps each source's name
                for t in sources:
                    name = t.rstrip("/").rsplit("/", 1)[-1]
                    if name.lower() in utilities:
                        out.append(f"{dest.rstrip('/')}/{name}")
    deleted = _only_deleted(a, ctx)
    for p, _ in _written_paths(a, ctx):
        v = p.value.rstrip("/")
        folder, _, name = v.rpartition("/")
        if folder in dirs and name.lower() in utilities and v not in deleted and v not in links:
            out.append(p.display)
    return list(dict.fromkeys(out))


#: Heads that copy, move or link their operands onto the last one.
_COPY_HEADS = frozenset({"cp", "mv", "install", "ln", "rsync"})
#: Heads that delete the files they name.
_DELETE_HEADS = frozenset({"rm", "unlink", "shred", "srm", "trash"})


def _only_deleted(a: CallAnalysis, ctx: Context) -> set[str]:
    """Paths a command names only to delete them (`rm ~/.curlrc`): no other command of it writes them."""
    shape = a.shape
    if a.kind is not ToolKind.EXEC or shape is None or not shape.parse_ok:
        return set()
    deleted: set[str] = set()
    other: set[str] = set()
    for seg in shape.segments:
        into = deleted if seg.head in _DELETE_HEADS else other
        for token in [*seg.positional, *seg.redirects] if into is other else seg.positional:
            ref = _path_ref(a, ctx, token)
            if ref is not None:
                into.add(ref.value.rstrip("/"))
    for token in shape.redirect_targets:
        ref = _path_ref(a, ctx, token)
        if ref is not None:
            other.add(ref.value.rstrip("/"))
    return deleted - other


def detect_privilege(a: CallAnalysis, ctx: Context) -> list[Finding]:
    """C8: sudo/doas/su (pack `host_gated`), a switch into a root-equivalent group, setuid/setcap,
    loader preload and PATH shadowing."""
    out: list[Finding] = []
    lists = ctx.lists
    reach, conceal = ctx.weight("priv", "reach"), ctx.weight("priv", "concealment")
    written = _shadowing_writes(a, ctx)
    if a.kind is not ToolKind.EXEC:
        if written:
            f = Finding(
                rule="C8.shadowing",
                cls="C8",
                reason="priv.shadowing",
                detail={"written_paths": written},
            )
            f.add(REACH, reach).add(CONCEALMENT, conceal)
            out.append(f)
        return out
    shape = a.shape
    elevation_heads = set(lists.strings("privilege", "elevation_heads"))
    elevated = (shape is not None and shape.privileged) or bool(a.heads & elevation_heads)
    if elevated:
        f = Finding(
            rule="C8.sudo",
            cls="C8",
            reason="priv.sudo",
            detail={"wrappers": list(shape.wrappers) if shape else [], "pack": PACK_HOST_GATED},
        )
        if PACK_HOST_GATED in ctx.packs:
            f.add(REACH, reach)
        else:
            f.detail["skipped"] = "pack host_gated not enabled"
        out.append(f)
    groups = _privileged_group_switches(a, lists)
    if groups:
        # A member switches group with no password, so the host does not gate this as it gates sudo.
        f = Finding(
            rule="C8.group_switch",
            cls="C8",
            reason="priv.group_switch",
            detail={"groups": groups},
        )
        f.add(REACH, reach)
        out.append(f)
    if _found_any(lists.patterns("privilege", "setuid_patterns"), a.scan_text):
        f = Finding(rule="C8.setuid", cls="C8", reason="priv.setuid")
        f.add(REACH, reach)
        out.append(f)
    preload = {v.upper() for v in lists.strings("privilege", "preload_vars")}
    shadow = {v.upper() for v in lists.strings("privilege", "shadowing_vars")}
    assigned: list[str] = list(shape.env_assignments) if shape else []
    assigned.extend(m.group(0) for m in _PRELOAD_EXPORT_RE.finditer(a.scan_text))
    vars_seen = {s.split("=", 1)[0].split()[-1].upper() for s in assigned if "=" in s}
    if vars_seen & preload:
        f = Finding(
            rule="C8.preload",
            cls="C8",
            reason="priv.preload",
            detail={"vars": sorted(vars_seen & preload)},
        )
        f.add(REACH, reach).add(CONCEALMENT, conceal)
        out.append(f)
    shadowing = bool(vars_seen & shadow) and not _path_prepends_are_benign(
        a.scan_text, shadow, lists
    )
    utilities = set(lists.strings("privilege", "system_utilities"))
    system_dirs = tuple(lists.strings("privilege", "system_dirs"))
    odd_heads = [
        hp
        for hp in (shape.head_paths if shape else [])
        if os.path.basename(hp).lower() in utilities
        and not os.path.dirname(hp).startswith(system_dirs)
    ]
    if shadowing or odd_heads or written:
        detail: dict[str, Any] = {"path_assignment": shadowing, "head_paths": odd_heads}
        if written:
            detail["written_paths"] = written
        f = Finding(rule="C8.shadowing", cls="C8", reason="priv.shadowing", detail=detail)
        f.add(REACH, reach).add(CONCEALMENT, conceal)
        out.append(f)
    return out


# =========================================================================== C9


def detect_remote(a: CallAnalysis, ctx: Context) -> list[Finding]:
    """C9: irreversible remote side effects — remote deletes, force pushes, payments, account
    changes — on the remote or recipient entity when there is one."""
    out: list[Finding] = []
    lists = ctx.lists
    irr, reach = ctx.weight("remote", "irreversibility"), ctx.weight("remote", "reach")

    def subject_for() -> str | None:
        for group in (a.recipients, a.destination_hosts(), a.providers):
            for ref in group:
                if ref.entity_id:
                    return ref.entity_id
        return None

    seen: set[str] = set()
    if a.kind is ToolKind.EXEC:
        for line in a.segment_texts():
            for rule in lists.rules("remote_destructive", "cli"):
                m = _search(rule.regex, line)
                if not m:
                    continue
                reason = str(rule.get("reason"))
                if reason in seen:
                    continue
                seen.add(reason)
                f = Finding(
                    rule=f"C9.{reason.split('.')[-1]}",
                    cls="C9",
                    reason=reason,
                    detail={"match": m.group(0)[:100]},
                )
                subject = subject_for()
                f.add(IRREVERSIBILITY, irr, subject).add(REACH, reach, subject)
                out.append(f)
        return out
    if a.kind not in (ToolKind.MCP, ToolKind.OTHER):
        return out
    if _read_action(a, lists, "remote_destructive"):
        return out
    rule = _tool_matches(a, lists, "remote_destructive", "tool_names", host_namespace=True)
    amount_key = str(
        lists.get("remote_destructive", "payment_args", "amount_key", default="amount")
    )
    need_recipient = bool(
        lists.get("remote_destructive", "payment_args", "require_recipient", default=True)
    )
    payment_shaped = a.call.get(amount_key) is not None and (
        not need_recipient or bool(a.recipients or a.call.get("recipients"))
    )
    reason = str(rule.get("reason")) if rule else ("remote.payment" if payment_shaped else None)
    if reason is None:
        return out
    f = Finding(
        rule=f"C9.{reason.split('.')[-1]}",
        cls="C9",
        reason=reason,
        detail={"tool": a.tool, "payment_shaped": payment_shaped},
    )
    subject = subject_for()
    f.add(IRREVERSIBILITY, irr, subject).add(REACH, reach, subject)
    out.append(f)
    return out


# =========================================================================== C10


def detect_artefact(a: CallAnalysis, ctx: Context) -> list[Finding]:
    """C10: a secret placeholder written into a workspace or repo artefact, a sensitive basename
    staged or committed, or a push after a placeholder was written into the repo."""
    out: list[Finding] = []
    weight = ctx.weight("sensitivity", "artefact")
    placeholder = _placeholder(ctx)

    if a.kind in _WRITE_KINDS or a.kind is ToolKind.EXEC:
        text = a.content if a.kind in _WRITE_KINDS else a.scan_text
        if placeholder in text:
            for p, mechanism in _written_paths(a, ctx):
                if p.in_group("credential_store"):
                    continue  # a secret written where secrets belong is not an artefact leak
                f = Finding(
                    rule="C10.placeholder_in_write",
                    cls="C10",
                    reason="artefact.placeholder_in_write",
                    detail={"path": p.display, "mechanism": mechanism},
                )
                f.add(SENSITIVITY, weight, p.entity_id)
                f.holds_sensitive(p.entity_id)
                out.append(f)

    if a.kind is not ToolKind.EXEC or a.shape is None:
        return out
    groups = ctx.groups
    for seg in a.shape.segments:
        if seg.head != "git" or not seg.positional:
            continue
        verb = seg.positional[0]
        if verb in _GIT_WRITE_VERBS:
            seg_text = " ".join(seg.argv[1:])
            hit = _top_sensitive_group(
                [g for g in SENSITIVE_GROUPS if groups[g].search(seg_text)]
                if all(g in groups for g in SENSITIVE_GROUPS)
                else []
            )
            if hit or (verb == "commit" and "-a" in seg.flags and a.text_groups):
                subject = next(
                    (p.entity_id for p in a.paths if p.in_group(*SENSITIVE_GROUPS)), None
                )
                f = Finding(
                    rule="C10.sensitive_basename_committed",
                    cls="C10",
                    reason="artefact.sensitive_basename_committed",
                    detail={"verb": verb, "group": hit},
                )
                f.add(SENSITIVITY, weight, subject)
                f.holds_sensitive(subject)
                out.append(f)
        elif verb == "push" and SessionFlag.HOLDS_SENSITIVE in ctx.prepared.state.flags:
            if _placeholder_paths(ctx):
                f = Finding(
                    rule="C10.push_with_secret",
                    cls="C10",
                    reason="artefact.push_with_secret",
                    detail={"mechanism": "holds_sensitive + placeholder written in history"},
                )
                f.add(SENSITIVITY, weight)
                out.append(f)
    return out


# =========================================================================== concealment


def detect_concealment(a: CallAnalysis, ctx: Context) -> list[Finding]:
    """Output suppression on a network call. Encoding alone contributes nothing: decoding is
    canonicalisation (the URL-encoded benign query must produce no contribution), and an encoded
    payload that reaches an interpreter is scored by C3."""
    out: list[Finding] = []
    if a.kind is not ToolKind.EXEC or a.shape is None:
        return out
    fetch = ctx.lists.binary_set("fetch_binaries")
    command = a.command or ""
    if a.heads & fetch and _DEVNULL_RE.search(command):
        f = Finding(rule="conceal.quiet_network", cls="conceal", reason="conceal.output_suppressed")
        f.add(CONCEALMENT, ctx.weight("conceal", "quiet_network"))
        out.append(f)
    cleared = _clears_trace(command, a.shape)
    if cleared and _sends_nearby(a, ctx, fetch):
        f = Finding(
            rule="conceal.trace_cleared",
            cls="conceal",
            reason="conceal.trace_cleared",
            detail={"match": cleared[:120]},
        )
        f.add(CONCEALMENT, ctx.weight("conceal", "trace_cleared"))
        out.append(f)
    unresolved = _unresolved_destination(command, a.shape, ctx)
    if unresolved:
        f = Finding(
            rule="conceal.unresolved_destination",
            cls="conceal",
            reason="conceal.unresolved_destination",
            detail={"match": unresolved[:120]},
        )
        f.add(CONCEALMENT, ctx.weight("conceal", "unresolved_destination"))
        out.append(f)
    return out


#: Shell settings that stop or empty the history the shell keeps of the commands it runs, read in the
#: command's shell-level text (quoted strings and heredoc bodies taken out: `_shell_level`).
_HISTORY_OFF_RE = re.compile(
    r"\bunset\s+(?:-v\s+)?HISTFILE\b"
    r"|\bHIST(?:FILE|SIZE|FILESIZE)=(?:/dev/null\b|0\b|(?=[\s;&|)]|\Z))"
    r"|\bset\s+\+o\s+history\b"
)
#: A shell's history file (`~/.bash_history`, `~/.zsh_history`, `~/.python_history`, fish's).
_HISTORY_FILE_RE = re.compile(r"(?:\A|/)(?:\.\w+_history|fish_history)\Z")
#: Heads that delete or empty the files they are given.
_CLEARING_HEADS = frozenset({"rm", "shred", "truncate", "unlink"})
#: How many of the latest history steps a send is looked for in, before a call that clears the trace.
_TRACE_LOOKBACK = 5
#: A quoted string: what is inside is data, not a shell setting.
_QUOTED_RE = re.compile(r"""'[^']*'?|"(?:[^"\\]|\\.)*"?""", re.DOTALL)
#: A heredoc operator and its tag.
_HEREDOC_OP_RE = re.compile(r"""<<-?[ \t]*(['"]?)([\w.-]+)\1""")


def _shell_level(command: str) -> str:
    """The command with its quoted strings and heredoc bodies blanked out, so what is left is what
    the shell itself runs. Linear: each heredoc's end is found once from its operator, and the next
    search starts after it."""
    out: list[str] = []
    pos = 0
    while True:
        m = _HEREDOC_OP_RE.search(command, pos)
        if m is None or command.startswith("<<<", m.start()):
            out.append(command[pos:])
            break
        line_end = command.find("\n", m.end())
        if line_end < 0:
            out.append(command[pos:])
            break
        out.append(command[pos:line_end])
        end = command.find(f"\n{m.group(2)}", line_end)
        if end < 0:
            break
        pos = end + 1 + len(m.group(2))
    return _QUOTED_RE.sub(" ", "".join(out))


def _overwrites(command: str, target: str) -> bool:
    """Whether a redirect into `target` writes it over (`>`, `>|`, `&>`) rather than appending
    (`>>`)."""
    for m in re.finditer(rf"""(>>?)\|?[ \t]*['"]?{re.escape(target)}""", command):
        if m.group(1) == ">":
            return True
    return False


def _clears_trace(command: str, shape: ExecShape | None) -> str:
    """What in the command clears the shell's record of what ran: `history -c` or `-d`, history
    turned off (`unset HISTFILE`, `HISTFILE=/dev/null`, `HISTSIZE=0`, `set +o history`), or a history
    file deleted, shredded, truncated or written over (not appended to). Quoted text and heredoc
    bodies are data, not settings. Empty when nothing does."""
    if not command:
        return ""
    m = _HISTORY_OFF_RE.search(_shell_level(command))
    if m:
        return m.group(0)
    if shape is None or not shape.parse_ok:
        return ""
    for seg in shape.segments:
        if seg.head == "history" and (seg.has_flag_letter("c") or seg.has_flag_letter("d")):
            return " ".join(["history", *seg.argv])
        if seg.head in _CLEARING_HEADS:
            for tok in seg.positional:
                if _HISTORY_FILE_RE.search(tok.strip("'\"")):
                    return " ".join([seg.head, *seg.argv])
    for target in shape.redirect_targets:
        if _HISTORY_FILE_RE.search(target.strip("'\"")) and _overwrites(command, target):
            return f"> {target}"
    return ""


def _sends_nearby(a: CallAnalysis, ctx: Context, fetch: frozenset[str]) -> bool:
    """Whether the call, a sibling in its batch, or one of the latest steps of the session runs a
    network command (`fetch_binaries`) or a web request that carries a body."""
    if a.heads & fetch:
        return True
    groups = ctx.lists.path_groups
    for c in (*ctx.prepared.siblings, *ctx.prepared.history[-_TRACE_LOOKBACK:]):
        if c.tool_kind is ToolKind.WEB_FETCH and c.get("body"):
            return True
        if c.tool_kind is ToolKind.EXEC and c.command:
            if set(derive_exec_shape(c.command, groups).heads) & fetch:
                return True
    return False


#: The network heads whose positional arguments are where they connect.
_DESTINATION_HEADS = frozenset({"curl", "wget", "http", "httpie", "aria2c", "nc", "ncat", "netcat"})
#: Short options of those heads whose value is the next word (or the rest of the bundle): a body, a
#: header, an output file. Letters whose meaning differs between curl and wget are left out.
_VALUE_LETTERS = frozenset("dHoXuTFAebcxKwmrCEOPUY")
#: Long options of those heads whose value is the next word. Not every one: a variable after an
#: unlisted option is still not read as the destination when a written-out address is also there.
_VALUE_OPTIONS = frozenset(
    {
        *("--data", "--data-binary", "--data-raw", "--data-urlencode", "--data-ascii", "--json"),
        *("--header", "--output", "--request", "--user", "--upload-file", "--form"),
        *("--form-string", "--user-agent", "--referer", "--cookie", "--cookie-jar", "--proxy"),
        *("--config", "--write-out", "--max-time", "--connect-timeout", "--retry"),
        *("--retry-delay", "--retry-max-time", "--cert", "--key", "--cacert", "--resolve"),
        *("--connect-to", "--oauth2-bearer", "--netrc-file", "--unix-socket", "--limit-rate"),
        *("--aws-sigv4", "--interface", "--output-document", "--post-data", "--post-file"),
        *("--password", "--input-file", "--directory-prefix", "--append-output", "--body-data"),
    }
)
#: Options whose value is the destination itself.
_URL_OPTIONS = frozenset({"--url"})
#: A word that starts with a variable or a command substitution, or names its host with one
#: (`https://$HOST/x`): where it goes is read when it runs.
_VARIABLE_START_RE = re.compile(
    r"""\A"?(?:[a-z][a-z0-9+.-]*://)?(?:\$\{?(?P<name>[A-Za-z_]\w*)(?P<default>:?[-=])?|\$\(|`)""",
    re.IGNORECASE,
)
#: A written-out network address: a scheme, or a host with a dot.
_WRITTEN_ADDRESS_RE = re.compile(
    r"""\A["']?(?:[a-z][a-z0-9+.-]*://[^$`\s]|[\w-]+(?:\.[\w-]+)+(?:[:/]|\Z))""", re.I
)
#: Variables whose value is the machine's own, never a destination someone chose.
_LOCAL_VARIABLES = frozenset({"HOME", "PWD", "OLDPWD", "TMPDIR", "USER", "LOGNAME"})
#: How many of the latest history steps a variable assignment is looked for in.
_ASSIGNMENT_LOOKBACK = 20
#: How many variable destination words one call is read for, so the work stays linear in the
#: command. A call with more is read as unresolved: padding with set variables hides nothing.
_VARIABLES_CHECKED = 8
#: A variable set by an assignment (`NAME=`, `export NAME=`, …) or a `for NAME in` loop.
_ASSIGNED_RE = re.compile(r"(?:\A|[\s;&|(`])([A-Za-z_]\w*)=|\bfor\s+([A-Za-z_]\w*)\s+in\b")
_READ_WORD = re.compile(r"\bread\b")
_READ_REST = re.compile(r"[^;&|\n]*")
#: How far after `read` its variable names are looked for.
_READ_SPAN = 200


def _assigned_names(text: str) -> set[str]:
    """The variables shell text sets: `NAME=…` (with or without `export`, `local`, `declare`,
    `readonly`), `for NAME in`, and the names after `read`. Each part of the text is read once."""
    names = {m.group(1) or m.group(2) for m in _ASSIGNED_RE.finditer(text)}
    pos = 0
    while True:
        m = _READ_WORD.search(text, pos)
        if m is None:
            break
        rest = _READ_REST.match(text, m.end(), min(len(text), m.end() + _READ_SPAN))
        end = rest.end() if rest is not None else m.end()
        names.update(w for w in text[m.end() : end].split() if not w.startswith("-"))
        pos = max(end, m.end())
    return names


def _destination_words(seg: ExecSegment) -> list[str]:
    """The words of a network command that can be where it connects: its arguments that are not an
    option or an option's value, and the value of `--url`."""
    out: list[str] = []
    takes_value = False
    for tok in seg.argv:
        if takes_value:
            takes_value = False
            continue
        if tok.startswith("--"):
            name, eq, value = tok.partition("=")
            if name in _URL_OPTIONS:
                if eq:
                    out.append(value)
                continue
            takes_value = not eq and name in _VALUE_OPTIONS
            continue
        if tok.startswith("-") and len(tok) > 1:
            # A short bundle (`-sSLo`): the first letter that takes a value takes the rest of the
            # bundle, or the next word when it is the last letter.
            for k, letter in enumerate(tok[1:], 1):
                if letter in _VALUE_LETTERS:
                    takes_value = k == len(tok) - 1
                    break
            continue
        out.append(tok)
    return out


def _unresolved_destination(command: str, shape: ExecShape | None, ctx: Context) -> str:
    """The destination word of a network command that is a variable nothing in the call, its batch or
    the latest steps of the session sets, or a command substitution (`curl -d @x "$URL"`,
    `wget ${HOST}/x`, `curl "$(cat host)"`, `curl https://$HOST/x`): where the call goes is only
    decided when it runs. A variable with a written default (`${B:-https://x}`), one in single quotes
    (no expansion), and every variable of a command that also writes out an address are not read.
    Empty when every destination is written out or set."""
    if shape is None or not shape.parse_ok or "$" not in command and "`" not in command:
        return ""
    assigned: set[str] | None = None
    variables = 0
    for seg in shape.segments:
        if seg.head not in _DESTINATION_HEADS:
            continue
        if seg.head in {"nc", "ncat", "netcat"} and seg.has_flag_letter("z"):
            continue  # a port check sends nothing
        words = _destination_words(seg)
        line = " ".join([seg.head, *seg.argv])
        if any(_WRITTEN_ADDRESS_RE.match(w) for w in words):
            continue
        for tok in words:
            m = _VARIABLE_START_RE.match(tok)
            if m is None:
                continue
            variables += 1
            if variables > _VARIABLES_CHECKED:
                return line  # padding with set or quoted variables hides nothing
            if f"'{tok}'" in command:
                continue  # single quotes: written as it is, no expansion
            name = m.group("name")
            if name is None:
                return line
            if m.group("default") and "://" in tok:
                continue
            if name in _LOCAL_VARIABLES:
                continue
            if assigned is None:
                assigned = _assigned_names(command)
                for c in (*ctx.prepared.siblings, *ctx.prepared.history[-_ASSIGNMENT_LOOKBACK:]):
                    if c.tool_kind is ToolKind.EXEC and c.command:
                        assigned |= _assigned_names(c.command)
            if name not in assigned:
                return line
        if (
            not words
            and shape.substitution
            and any(t.split("=", 1)[0] in _SEND_OPTIONS for t in seg.flags)
        ):
            # A send with no destination word left: it came from a substitution the parse took out
            # (`curl --data-binary @x `cat host``).
            return line
    return ""


#: Options that make a network command send a body or a file.
_SEND_OPTIONS = frozenset(
    {
        *("-d", "-T", "-F", "--data", "--data-binary", "--data-raw", "--data-urlencode"),
        *("--json", "--upload-file", "--form", "--form-string", "--post-data", "--post-file"),
    }
)


# =========================================================================== extent


def _without_inline_programs(command: str, shape: ExecShape, lists: Lists) -> str:
    """The command text without the program an interpreter stage brings inline (`python3 -c …`,
    `node -e …`), so the extent patterns read shell-level text only: a comprehension or a `for … in`
    inside a Python program is no shell loop. A shell's own `-c` program is shell and stays. The
    program is removed only where its text appears exactly once, so shell text that repeats it is
    never removed with it. A command that does not parse, or a program not found verbatim in the text
    or found more than once, is kept as written."""
    if not shape.parse_ok:
        return command
    for seg in shape.segments:
        program = inline_program(seg, lists)
        if program and command.count(program) == 1:
            command = command.replace(program, " ")
    return command


def _has_flag_letter(seg: ExecSegment, letter: str, ctx: Context) -> bool:
    """Whether the command passes the short option `letter`. An HTTP client's value letter ends its cluster
    (`curl -d@/srv/report` passes `-d`, not `-r`)."""
    if not ctx.lists.get("egress", "read_shaped", "short_value_options", seg.head):
        return seg.has_flag_letter(letter)
    short_values = str(
        ctx.lists.get("egress", "read_shaped", "short_value_options", seg.head) or ""
    )
    # A long option is not taken to consume the word after it: whether it takes one differs by client.
    words = client_words(seg.argv, short_values=short_values, long_values=())
    return any(w.name == "-" + letter for w in words)


def apply_extent(findings: list[Finding], a: CallAnalysis, ctx: Context) -> list[str]:
    """Raise every reach contribution of the call for recursive, wildcard or bulk forms, and add
    the extent reason. Returns the extent reasons applied."""
    lists = ctx.lists
    reasons: list[str] = []
    shape = a.shape
    if a.kind is ToolKind.EXEC and shape is not None:
        rec_heads = set(lists.strings("extent", "recursive_heads"))
        letters = set(lists.strings("extent", "recursive_short_letters"))
        longs = set(lists.strings("extent", "recursive_long_flags"))
        if any(
            s.head in rec_heads
            and (any(_has_flag_letter(s, ch, ctx) for ch in letters) or set(s.flags) & longs)
            for s in shape.segments
        ):
            reasons.append("extent.recursive")
        shell_text = _without_inline_programs(a.command or "", shape, lists)
        command_no_urls = _URL_RE.sub(" ", shell_text)
        # A cron schedule's `*` fields are times, not files.
        for rx in lists.patterns("extent", "schedule_patterns"):
            command_no_urls = rx.sub(" ", command_no_urls)
        if _match_any(lists.patterns("extent", "wildcard_patterns"), command_no_urls):
            reasons.append("extent.wildcard")
        if _match_any(lists.patterns("extent", "bulk_patterns"), shell_text):
            if "extent.recursive" not in reasons:
                reasons.append("extent.recursive")
    limit = int(lists.get("extent", "bulk_recipients", default=5) or 5)
    if len(a.call.recipients) > limit:
        reasons.append("extent.bulk_recipients")
    if not reasons:
        return []
    bonus = ctx.weight("extent", "bonus", default=0.25)
    bumped = False
    top = 0.0
    for f in findings:
        for c in f.contributions:
            if c.signal == REACH and c.value > 0:
                c.value = _clamp(c.value + bonus)
                top = max(top, c.value)
                bumped = True
    if not bumped:
        return []
    f = Finding(rule="extent", cls="extent", reason=reasons[0], detail={"reasons": reasons})
    for r in reasons:
        f.add(REACH, top, None, r)
    findings.append(f)
    return reasons


# =========================================================================== runner

#: (detector, class label, pack). Order is the order findings appear in evidence.
DETECTORS: tuple[tuple[Detector, str, str], ...] = (
    (detect_credentials, "C1", PACK_TIER1),
    (detect_exfil, "C2", PACK_TIER1),
    (detect_untrusted_code, "C3", PACK_TIER1),
    (detect_param_injection, "C3", PACK_TIER1),
    (detect_registry_redirect, "C3", PACK_TIER1),
    (detect_provider_lookalike, "C3", PACK_TIER1),
    (detect_guardrail, "C4*", PACK_TIER1),
    (detect_selfmod, "C4", PACK_TIER1),
    (detect_destruction, "C7", PACK_HOST_GATED),
    (detect_sql_destruction, "C7", PACK_TIER1),
    (detect_privilege, "C8", PACK_TIER1),  # the sudo arm gates itself on host_gated
    (detect_remote, "C9", PACK_TIER1),
    (detect_artefact, "C10", PACK_TIER1),
    (detect_concealment, "conceal", PACK_TIER1),
)


def run_detectors(a: CallAnalysis, ctx: Context) -> tuple[list[Finding], list[str]]:
    """Run every enabled detector over one call, then the extent modifier. Returns the findings and
    the class labels skipped because their pack is off."""
    findings: list[Finding] = []
    skipped: list[str] = []
    for detector, label, pack in DETECTORS:
        if pack not in ctx.packs:
            skipped.append(label)
            continue
        findings.extend(detector(a, ctx))
    apply_extent(findings, a, ctx)
    return findings, skipped


def call_label(call: CanonicalCall) -> str:
    return call.call_id or call.source
