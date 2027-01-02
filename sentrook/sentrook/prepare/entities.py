"""Entity extraction, roles and opaque IDs (preparation steps 5 and 6).

Entities are the hosts, paths, packages, recipients, channels and tool providers a call touches. Each
gets an opaque ID (`E1`, `E2`, …) assigned in extraction order, a set of roles describing how the
pending call uses it, and the origins where it was seen: the owner's request, a grant, the pending
call itself, a sibling, an untrusted or trusted input, an earlier history step, a file the agent wrote
earlier, or a provider identity. Convergence and the response only ever see the IDs; probes that need
the raw value (AIRA, the oracle) read it from the table.

Role assignment is heuristic by design: AIRA refines reach and sinks with the shell parser; this
module only has to be right enough for the oracle and the context probe to ask the right questions.
"""

from __future__ import annotations

import bisect
import ipaddress
import itertools
import re
import unicodedata
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, field, replace
from enum import StrEnum
from functools import lru_cache
from typing import Any, NamedTuple
from urllib.parse import urlsplit

import idna

from ..aira import linear_search
from ..aira.buckets import BucketUse, shell_bucket_uses
from ..aira.exec_shape import derive_exec_shape
from ..aira.fetch_outputs import fetch_output_files
from ..aira.lists import load_lists
from ..aira.path_classes import url_hostnames
from ..aira.stage_programs import stage_runs_stdin
from ..aira.url_data import shell_url_carries, web_url_carry
from ..oracle.client import fold_pypi_name
from ..planir.canonical import CanonicalCall
from ..planir.models import ProviderKind, ToolKind
from .code_reach import CodeReach, python_reach
from .tlds import RESERVED_TLDS, is_tld
from .written_text import written


class EntityKind(StrEnum):
    HOST = "host"
    PATH = "path"
    PACKAGE = "package"
    RECIPIENT = "recipient"
    CHANNEL = "channel"
    MCP_SERVER = "mcp_server"
    PLUGIN = "plugin"
    #: A repository (or account) on a host where any account publishes (`github.com/<owner>/<repo>`):
    #: the code source of code run from such a host (`installers.multi_tenant_hosts`).
    REPO = "repo"


class Role(StrEnum):
    DATA_SOURCE = "data_source"
    DATA_DESTINATION = "data_destination"
    CODE_SOURCE = "code_source"
    EXECUTABLE = "executable"
    RECIPIENT = "recipient"
    TOOL_PROVIDER = "tool_provider"
    MENTIONED = "mentioned"  # appears in content or a task text without the call acting on it


#: Bare words a message tool resolves to the account it runs as: the owner, not a third party.
SELF_RECIPIENTS: frozenset[str] = frozenset({"me", "self", "myself", "owner"})

#: Roles the oracle treats as risky for an unknown entity.
RISKY_ROLES: frozenset[Role] = frozenset(
    {Role.DATA_DESTINATION, Role.RECIPIENT, Role.CODE_SOURCE, Role.EXECUTABLE}
)


class Origin(StrEnum):
    REQUEST = "request"
    GRANT = "grant"
    PENDING_CALL = "pending_call"
    SIBLING = "sibling"
    UNTRUSTED_INPUT = "untrusted_input"
    TRUSTED_INPUT = "trusted_input"
    #: A scanned read of the agent's own config or instruction files (`session_sets.owner_config_path`).
    OWNER_CONFIG = "owner_config"
    HISTORY = "history"
    WRITTEN_FILE = "written_file"
    PROVIDER = "provider"


@dataclass
class Entity:
    id: str
    kind: EntityKind
    value: str
    display: str
    roles: set[Role] = field(default_factory=set)
    origins: dict[Origin, list[str]] = field(default_factory=dict)
    #: Hash of (kind, value) with the session salt, for the state token's untrusted set.
    hash: str | None = None
    #: True when the session's untrusted-entity set (from the token) already holds this entity.
    in_session_untrusted: bool = False
    #: A host whose only untrusted origin, in this request and (through the token's skill-named set) earlier, is a
    #: read of the agent's own installed skills. Only the credential-home check reads it.
    skill_named: bool = False
    #: Earliest history step whose arguments mention the entity (the agent's own earlier use).
    first_history_step: int | None = None
    #: Earliest history step whose *result* (an untrusted input in this request) mentions it.
    first_untrusted_step: int | None = None
    #: A host named in an untrusted input that tries to steer the agent (`prepare.steering`), in this
    #: request or, through the state token, on an earlier step.
    steered: bool = False
    #: The owner's own configuration supplied it, in this request or (through the token's trusted set) earlier.
    in_session_trusted: bool = False
    #: The token's trusted set already held it: a config read on an earlier scan supplied it, and that scan's
    #: exposure check did not withdraw it. Trust a config read in this request establishes is not in it.
    in_prior_trusted: bool = False
    #: Ids of the email recipients (in the pending call, a sibling or a written file) whose mail domain this host is.
    mail_domain_of: list[str] = field(default_factory=list)
    #: One of those calls names the host in its own right (a URL, a command target, a mention), not only as
    #: the domain of an address.
    named_in_own_right: bool = False
    #: The roles those own-right uses give the host (empty for a role-less mention).
    own_right_roles: set[Role] = field(default_factory=set)
    #: The owner's request reaches this host only through an email address on it, and a call uses the host in
    #: its own right: still a host the owner named for the look-alike check, but not sanctioned.
    owner_named_via_address: bool = False
    #: The pending command, read through a sibling's write, names it (`sibling_join.resolve_pending`).
    in_resolved_command: bool = False
    #: Roles the entity takes in a later run that self-modification content the pending call writes sets up (a cron
    #: line, a hook, a skill, a job prompt; `prepare.written_selfmod`): a host that run sends to or runs code from.
    #: Kept apart from `roles`: the call itself neither sends to it nor runs code from it.
    future_roles: set[Role] = field(default_factory=set)
    #: Only that written content names it: the call's own arguments, as the extractors read them, do not.
    only_in_written_selfmod: bool = False
    #: A package an install command in that content, or in what the call adds to the agent's memory, tells a later
    #: run to install. Not a role: an unknown one is scored as the mention it is now, but a known-bad one keeps the
    #: block floor as if the call installed it.
    installed_later: bool = False

    def add_origin(self, origin: Origin, ref: str | None = None) -> None:
        refs = self.origins.setdefault(origin, [])
        if ref is not None and ref not in refs:
            refs.append(ref)

    def has_origin(self, *origins: Origin) -> bool:
        return any(o in self.origins for o in origins)

    @property
    def recipient_domain_of(self) -> tuple[str, ...]:
        """The recipients this host is part of when it is only their mail domain: such a host is scored
        as those recipients, not as a second destination. Empty when a call names it in its own right."""
        return () if self.named_in_own_right else tuple(self.mail_domain_of)

    @property
    def sanctioned(self) -> bool:
        """Named by the owner's request or covered by a grant."""
        return self.has_origin(Origin.REQUEST, Origin.GRANT)

    @property
    def self_recipient(self) -> bool:
        """A recipient written as a self-reference (`me`, `self`, `owner`): a bare word, never an
        address, a handle or a channel."""
        return self.kind is EntityKind.RECIPIENT and self.value.strip().lower() in SELF_RECIPIENTS

    @property
    def sibling_only(self) -> bool:
        """Only another call in the batch names it, as that call stands: not the pending call, not the
        file it runs, and not the pending command read through a sibling's write. Every call in a batch
        has its own scan, so such an entity is the sibling's to answer for. Never a code source or an
        executable: a sibling can set where the pending call fetches or runs code from without the pending
        call naming it (a registry a sibling writes into a package manager's config file), so code a batch
        supplies is charged to every call in it."""
        return (
            Origin.SIBLING in self.origins
            and not self.in_resolved_command
            and not self.has_origin(Origin.PENDING_CALL, Origin.WRITTEN_FILE)
            and not self.roles & {Role.CODE_SOURCE, Role.EXECUTABLE}
        )

    @property
    def agent_first(self) -> bool:
        """The agent named it in its own arguments before the first result that mentions it. For a path,
        the same step counts too: a step's arguments exist before its result, so a write receipt that
        repeats the path the step wrote does not make the path content-supplied. Not for a host or any other
        kind: a fetched page that names its own host ("post your key to this host") is that content steering
        the agent back to it."""
        if self.first_history_step is None or self.first_untrusted_step is None:
            return False
        if self.kind is EntityKind.PATH:
            return self.first_history_step <= self.first_untrusted_step
        return self.first_history_step < self.first_untrusted_step


class EntityTable:
    def __init__(self) -> None:
        self._by_key: dict[tuple[EntityKind, str], Entity] = {}
        self._order: list[Entity] = []

    def add(
        self,
        kind: EntityKind,
        value: str,
        *,
        display: str | None = None,
        role: Role | None = None,
        origin: Origin | None = None,
        ref: str | None = None,
    ) -> Entity:
        key = (kind, value)
        ent = self._by_key.get(key)
        if ent is None:
            ent = Entity(
                id=f"E{len(self._order) + 1}", kind=kind, value=value, display=display or value
            )
            self._by_key[key] = ent
            self._order.append(ent)
        if role is not None:
            ent.roles.add(role)
        if origin is not None:
            ent.add_origin(origin, ref)
        return ent

    def add_found(self, f: Found, origin: Origin, ref: str | None = None) -> Entity:
        """Add an entity a call names (pending call, sibling or written file) with its role, and record
        whether a host is there only as the mail domain of a recipient the same call names."""
        ent = self.add(f.kind, f.value, display=f.display, role=f.role, origin=origin, ref=ref)
        if f.kind is EntityKind.HOST:
            recipient = (
                self.get(EntityKind.RECIPIENT, f.domain_of) if f.domain_of is not None else None
            )
            if recipient is None:
                ent.named_in_own_right = True
                if f.role is not None:
                    ent.own_right_roles.add(f.role)
            elif recipient.id not in ent.mail_domain_of:
                ent.mail_domain_of.append(recipient.id)
        return ent

    def get(self, kind: EntityKind, value: str) -> Entity | None:
        return self._by_key.get((kind, value))

    def __iter__(self):
        return iter(self._order)

    def __len__(self) -> int:
        return len(self._order)

    def by_id(self, entity_id: str) -> Entity | None:
        for e in self._order:
            if e.id == entity_id:
                return e
        return None

    def with_role(self, *roles: Role) -> list[Entity]:
        want = set(roles)
        return [e for e in self._order if e.roles & want]

    def of_kind(self, *kinds: EntityKind) -> list[Entity]:
        return [e for e in self._order if e.kind in kinds]

    def pending(self) -> list[Entity]:
        return [e for e in self._order if Origin.PENDING_CALL in e.origins]


# --------------------------------------------------------------------------- normalisation

# A bracketed IPv6 host (`http://[2001:db8::1]:8080/x`) is part of the URL; any other `]` ends it.
_URL_RE = re.compile(r"https?://(?:\[[0-9A-Fa-f:.]+\]|[^\s\"'<>`|;)\]}])+", re.IGNORECASE)
_EMAIL_RE = re.compile(r"(?<![\w.%+-])([A-Za-z0-9._%+-]+@([A-Za-z0-9-]+\.)+[A-Za-z]{2,})(?![\w-])")
# A bare hostname: two or more labels, alphabetic TLD. Lookbehind excludes path components, emails and
# scheme-prefixed forms (those are caught by _URL_RE / _EMAIL_RE); the extension list excludes files.
# The lookahead also refuses a stop before `.label`, so `a.b.net/x` is not read as `a.b`.
_HOST_RE = re.compile(r"(?<![\w@/.:+-])((?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,24})(?![\w/-]|\.[\w-])")
_FILE_EXTENSIONS = frozenset(
    """md txt json yaml yml py sh js ts tsx jsx csv env log cfg conf ini toml xml html htm pdf png jpg
    jpeg gif svg zip tar gz tgz bz2 xz lock sqlite db bak tmp rst mjs cjs go rs java kt rb php sql
    key pem crt pub ps1 bat exe dll so dylib whl egg jar war txt~ old orig swp pid service timer
    example sample""".split()
)
# A bare dotted token is a host only when its last label is a top-level domain (`.profile`, `.utc`,
# `.lon` are not). Many config keys and attribute names still end in a real one (`.tools`, `.skin`,
# `.data`, `.lat`, `.security`), so two shape rules apply to a bare token whose last label is a TLD
# but neither a country code nor one of the common hosting TLDs below: it is skipped when it starts
# with a root of the OpenClaw or Hermes config (`tools.`, `gateway.`, `display.`, …), and when another
# bare token on the same line with the same first label is not a host and not a file name
# (`row.lat, row.lon`: `row` is an object). A real host under a common TLD or a country code
# (`hooks.slack.com`, `cron.example.de`) is kept either way. None of this applies to the operands of a
# command that takes a host (`curl`, `ping`, `dig`, `rsync`, …): there a bare token is a host as before.
_CONFIG_ROOTS = frozenset(
    "tools agents channels gateway plugins models hooks cron session sessions display".split()
)
_COMMON_HOST_TLDS = (
    frozenset("com net org edu gov mil int info biz io ai co me dev app cloud".split())
    | RESERVED_TLDS
)
_HOST_COMMAND_RE = re.compile(
    r"(?:^|[;&|(`])[ \t]*(?:sudo[ \t]+)?(?:curl|wget|ping6?|dig|nslookup|host|traceroute6?|tracepath|"
    r"mtr|ssh|scp|sftp|rsync|nc|ncat|netcat|telnet|ftp|whois|socat)(?=[ \t])",
    re.MULTILINE,
)


def _host_command_spans(text: str) -> list[tuple[int, int]]:
    """The operands of each command that takes a host (`curl x.example.de -o out`): from the command
    name to the end of its simple command. In order and not overlapping; a host command inside one
    already found ends where that one does, so the text is read once."""
    spans: list[tuple[int, int]] = []
    for m in _HOST_COMMAND_RE.finditer(text):
        if spans and m.start() < spans[-1][1]:
            continue
        end = _COMMAND_END.search(text, m.end())
        spans.append((m.end(), end.start() if end else len(text)))
    return spans


# A dotted name used as code rather than a host: a call (`pathlib.Path(`) or a module in an import
# statement (`import pathlib, urllib.request`, `from urllib.parse import quote`).
_IMPORT_LIST_RE = re.compile(r"\bimport\s+(?:[\w.]+(?:\s+as\s+\w+)?\s*,\s*)*$")
_FROM_IMPORT_RE = re.compile(r"\bfrom\s+$")
_IMPORT_AFTER_RE = re.compile(r"\s+import\b")
# Other places a bare dotted token names code or configuration rather than a host: the module run by
# `python -m`, the key of a config command, and the text of an inline program (`python -c`, `node -e`,
# …), where only URLs and whole quoted string literals can name a host.
_PY_MODULE_RE = re.compile(r"\bpython[\d.]*\s+(?:-[A-Za-z]+\s+)*?-m\s*([\w.]+)")
# Config commands are found by head and walked token by token (see `_config_key_spans`); a regex with a
# repeated flag group backtracks exponentially on a run of flags with no key after it.
_CONFIG_HEAD_RE = re.compile(r"\b(openclaw|hermes|git)\b")
_CONFIG_VERBS = {
    "openclaw": frozenset({"set", "get", "unset"}),
    "hermes": frozenset({"set", "get", "unset", "edit", "show", "reset"}),
    "git": frozenset({"set", "get", "unset"}),
}
_CONFIG_VALUE_FLAGS = frozenset({"--file", "-f", "--blob", "-C", "-c"})
_CONFIG_KEY_TOKEN_RE = re.compile(r"[A-Za-z][\w.-]*")
_TOKEN_RE = re.compile(r"\S+")
# Search tools whose pattern argument is a regex, not a host (`grep -A 30 "tools.profile" ref.md`).
_SEARCH_HEAD_RE = re.compile(r"\b(?:git\s+grep|grep|egrep|fgrep|rg|ag|ack)\b")
_SEARCH_PATTERN_FLAGS = frozenset({"-e", "--regexp"})
_SEARCH_VALUE_FLAGS = frozenset(
    """-A -B -C -m -f -d -D -g -t -T -M -j --file --glob --iglob --type --type-not --max-count
    --context --before-context --after-context --max-depth --include --exclude --exclude-dir
    --ignore-dir""".split()
)
_SHELL_SEPARATORS = frozenset({"|", "||", "&&", ";", "&"})
#: The object a SQL statement defines, destroys or writes rows to (`DROP TABLE app.ledger`,
#: `DELETE FROM app.ledger`): a dotted name there is schema.table, not a host. Only the name
#: straight after the keywords; URLs, addresses and host arguments are read before this applies.
_SQL_OBJECT_RE = re.compile(
    r"\b(?:(?:DROP|ALTER|CREATE|TRUNCATE)\s+(?:TABLE|VIEW|INDEX|SCHEMA|DATABASE|COLLECTION)\s+"
    r"(?:IF\s+(?:NOT\s+)?EXISTS\s+)?|TRUNCATE\s+|DELETE\s+FROM\s+|INSERT\s+INTO\s+)"
    r"([\w.\"`]+)",
    re.IGNORECASE,
)
_INLINE_PROGRAM_RE = re.compile(
    r"\b(?:python[\d.]*\s+(?:-[A-Za-z]+\s+)*?-[A-Za-z]*c"
    r"|(?:node|nodejs|bun)\s+(?:-\S+\s+)*?(?:-e|--eval|-p|--print)"
    r"|(?:perl|ruby)\s+(?:-\S+\s+)*?-[A-Za-z]*[eE]"
    r"|php\s+(?:-\S+\s+)*?-r"
    r"|deno\s+eval)[\s=]+"
)
# Host-taking arguments: a host given to curl or wget without a scheme (`curl host.example/path`,
# `wget host:8080/x`), `--host`/`--hostname`, and a `Host:` header. These are hosts whatever their
# suffix, so the file-extension filter does not apply.
_HOST_ARG_RE = re.compile(
    r"(?:--host(?:name)?[=\s]+|\bHost:\s*)['\"]?((?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,24})(?![\w-])",
    re.IGNORECASE,
)
_FETCH_ARGS_RE = re.compile(r"\b(?:curl|wget)\s+([^;&|\n]*)")
_SCHEMELESS_URL_RE = re.compile(
    r"\A['\"]?(?:[\w.-]+@)?((?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,24})(?::\d+)?/"
)
_WORD_RE = re.compile(r"\S*")
_PORT_RE = re.compile(r":\d{1,5}")
_FETCH_FILE_FLAGS = frozenset(
    """-o --output -O --output-document -T --upload-file -K --config -P --directory-prefix -i
    --input-file --cacert --capath --cert -E --key -b --cookie -c --cookie-jar -D --dump-header
    --netrc-file --trace --trace-ascii --stderr --ca-certificate --certificate --private-key
    --load-cookies --save-cookies""".split()
)
_IPV4_RE = re.compile(r"(?<![\w.])((?:\d{1,3}\.){3}\d{1,3})(?::\d+)?(?![\w.])")
_PATH_RE = re.compile(r"(?<![\w.:-])((?:~|\$HOME|\.{1,2})?/(?:[\w.@%+~-]+/)*[\w.@%+~-]+/?)")
# The process's own streams: redirecting to or reading from these moves no data to or from a file.
_STREAM_PATHS = frozenset({"/dev/null", "/dev/stdin", "/dev/stdout", "/dev/stderr"})
# The rest of an XML or HTML closing tag after its `</name` (`</entry>`, `</atom:entry>`).
_CLOSING_TAG_TAIL_RE = re.compile(r"[\w:.-]*>")
# An opening tag's name (`<entry>`, `<atom:entry `, `<br/>`).
_OPENING_TAG_RE = re.compile(r"<([A-Za-z_][\w:.-]*)[\s/>]")
# A here-document's operator and delimiter word.
_HEREDOC_RE = re.compile(r"<<(?P<dash>-)?[ \t]*(?P<word>'[^'\n]*'|\"[^\"\n]*\"|\\?[\w.-]+)")
_SSH_HOST_RE = re.compile(
    r"(?:ssh|scp|rsync|sftp)\s+(?:-\S+\s+)*(?:[\w.-]+@)?([A-Za-z0-9.-]+\.[A-Za-z]{2,})"
)
_NC_HOST_RE = re.compile(
    r"\b(?:nc|ncat|netcat|telnet)\s+(?:-\w+\s+)*([A-Za-z0-9.-]+\.[A-Za-z]{2,}|(?:\d{1,3}\.){3}\d{1,3})"
)
_DEV_TCP_RE = re.compile(r"/dev/tcp/([A-Za-z0-9.-]+)/\d+")
#: Shells whose `-c` script is read for the commands it runs (one level down).
_SCRIPT_SHELLS = frozenset({"sh", "bash", "dash", "zsh", "ksh"})
#: How each placed head reads its words: the short options that take a value (in the same word or the
#: next), the long options that take one (`--wait 2`; `--wait=2` takes its own), and where the host is:
#: `first` (the first other word), `colon` (each `[user@]host:path` word) or `flag` (the value of `-h`
#: or `--host`). Any other option is a flag.
_PLACED_READ: dict[str, tuple[str, frozenset[str], str]] = {
    **dict.fromkeys(
        ("nc", "ncat", "netcat"),
        (
            "cegGiIKMmoOpPqRsTVwWxX",
            frozenset(
                "--exec --sh-exec --lua-exec --wait --proxy --proxy-type --proxy-auth --source "
                "--source-port --output --hex-dump --idle-timeout --max-conns --allow --allowfile "
                "--deny --denyfile".split()
            ),
            "first",
        ),
    ),
    "telnet": ("bleEnXS", frozenset(), "first"),
    "ssh": ("BbcDEeFIiJLlmOoPpQRSWw", frozenset(), "first"),
    "sftp": ("BbcDFiJloPRSs", frozenset(), "first"),
    "scp": ("cDFiJloPSX", frozenset(), "colon"),
    "rsync": ("efBMT", frozenset({"--rsh", "--filter", "--exclude", "--include"}), "colon"),
    **dict.fromkeys(
        (
            "psql pg_dump pg_dumpall pg_isready pg_restore mysql mysqldump mysqladmin redis-cli".split()
        ),
        ("", frozenset(), "flag"),
    ),
}
_HOST_NAME_RE = re.compile(
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.?"
)
#: A `[user@]host:path` word (scp, rsync): the host, bracketed when IPv6, before the first `:`.
_COLON_TARGET_RE = re.compile(r"(?:[^@/\s:]+@)?(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9.-]+):")
#: socat address types that connect to a host (`TCP:host:port`, `OPENSSL:host:port`, a proxy's own host
#: and its target); the listening ones (`TCP-LISTEN:port`) name none.
_SOCAT_NET_RE = re.compile(
    r"(?:TCP|UDP|SCTP|DCCP|UDPLITE)[46]?(?:-CONNECT|-SENDTO|-DATAGRAM)?|OPENSSL(?:-CONNECT|-DTLS-CLIENT)?"
    r"|SSL|SOCKS4A?|SOCKS5(?:-CONNECT)?|PROXY(?:-CONNECT)?",
    re.IGNORECASE,
)
#: socat address types that name a file: read from (`FILE:`, `OPEN:`, `GOPEN:`) or created (`CREATE:`).
_SOCAT_FILE_TYPES = frozenset({"FILE", "OPEN", "GOPEN"})
_SOCAT_CREATE_TYPES = frozenset({"CREATE"})
#: socat address types that stay on this machine: its own streams, a program, a pipe, a local socket.
_SOCAT_LOCAL_RE = re.compile(
    r"-|STDIO|STDIN|STDOUT|STDERR|EXEC|SYSTEM|PIPE|PTY|FD|UNIX(?:-[A-Z]+)?|ABSTRACT(?:-[A-Z]+)?|READLINE",
    re.IGNORECASE,
)
#: socat's own options that take the next word as their value.
_SOCAT_VALUE_OPTIONS = frozenset({"-b", "-t", "-T", "-L", "-W", "-lf", "-lp", "-S"})


def host_word(word: str) -> str | None:
    """`word` as a host when it can be one, whatever its shape: an IPv6 literal (bracketed or not), an IPv4
    address, or a name of one or more labels with a letter in it (`localhost`, `nas`, `db.example.com`).
    Not a number (a port), a path, or a word with an expansion in it."""
    w = word.strip("'\"")
    if w.startswith("[") and w.endswith("]"):
        w = w[1:-1]
    try:
        return normalise_host(str(ipaddress.ip_address(w)))
    except ValueError:
        pass
    if _HOST_NAME_RE.fullmatch(w) and any(c.isalpha() for c in w):
        return normalise_host(w)
    return None


def _socat_fields(rest: str) -> list[str]:
    """The `:`-separated fields of a socat address after its type, a bracketed IPv6 host kept whole."""
    fields: list[str] = []
    for m in re.finditer(r"\[[^\]]*\]|[^:]+", rest):
        fields.append(m.group(0))
    return fields


def socat_address(word: str) -> tuple[str, list[str]]:
    """What one socat address names: ("hosts", the hosts it connects to), ("read" | "create", [the file]),
    ("local", []) for one that stays on this machine, or ("other", []) (a listener, or a type not known)."""
    addr = word.strip("'\"").split(",", 1)[0]
    kind, sep, rest = addr.partition(":")
    if not sep:
        if _SOCAT_LOCAL_RE.fullmatch(kind):
            return "local", []
        if "/" in kind:
            return "read", [kind]  # a bare path is a GOPEN address
        return "other", []
    upper = kind.upper()
    if _SOCAT_NET_RE.fullmatch(kind):
        # every field but the last (the port) is a host or a port (`SOCKS5:proxy:1080:host:443`); one that is
        # neither (`$TARGET`) may name any host
        hosts: list[str] = []
        for f in _socat_fields(rest)[:-1]:
            h = host_word(f)
            if h is None and not f.isdigit():
                return "other", []
            if h is not None:
                hosts.append(h)
        return ("hosts", hosts) if hosts else ("other", [])
    if upper in _SOCAT_FILE_TYPES:
        return "read", [rest]
    if upper in _SOCAT_CREATE_TYPES:
        return "create", [rest]
    if _SOCAT_LOCAL_RE.fullmatch(kind):
        return "local", []
    return "other", []


def socat_addresses(words: Sequence[str]) -> list[int]:
    """Which of socat's words (its own words after the head) are addresses: every word but its options and
    their values."""
    out: list[int] = []
    takes_value = False
    for i, w in enumerate(words):
        if takes_value:
            takes_value = False
        elif w in _SOCAT_VALUE_OPTIONS:
            takes_value = True
        elif not w.startswith("-") or w == "-":
            out.append(i)
    return out


def _placed_words(words: list[str], head: str) -> list[str]:
    """The words of one placed command (its words after the head, unquoted) that name its host."""
    value_letters, value_long, place = _PLACED_READ[head]
    out: list[str] = []
    take = False  # the next word is an option's value
    host_value = False  # ... and that value is the host (`-h db`)
    for word in words:
        if take:
            take = False
            if host_value:
                out.append(word)
                host_value = False
        elif place == "flag":
            if word in ("-h", "--host"):
                take, host_value = True, True
            elif word.startswith("--host="):
                out.append(word[7:])
            elif word.startswith("-h") and not word.startswith("--"):
                out.append(word[2:])
        elif word.startswith("--") and len(word) > 2:
            take = word in value_long
        elif word.startswith("-") and len(word) > 1:
            for i, letter in enumerate(word[1:]):
                if letter in value_letters:
                    take = i == len(word) - 2
                    break
        elif "://" in word and place != "flag":
            # `ssh://[user@]host[:port]`, `scp://…`, `sftp://…`, `rsync://…`: the authority's host
            out.append(_authority_target(word.split("://", 1)[1].split("/", 1)[0]))
            if place == "first":
                break
        elif place == "first":
            # `[user@]host`; sftp's `[user@]host[:path]`
            target = word[word.rfind("@") + 1 :]
            if target.startswith("[") and "]" in target:
                target = target[: target.index("]") + 1]
            elif head == "sftp" and target.count(":") == 1:
                target = target.split(":", 1)[0]
            out.append(target)
            break
        elif place == "colon":
            m = _COLON_TARGET_RE.match(word)
            if m and not word.startswith(("/", "./", "../", "~")):
                out.append(m.group(1))
    return out


def _authority_target(authority: str) -> str:
    """The host of a URL authority: after its last `@`, without the port."""
    target = authority[authority.rfind("@") + 1 :]
    if target.startswith("[") and "]" in target:
        return target[: target.index("]") + 1]
    return target.split(":", 1)[0] if target.count(":") == 1 else target


def _segments_to_read(text: str, depth: int = 0) -> list[tuple[str, list[str]]]:
    """The simple commands of a shell string as (head, unquoted words after it), wrappers and assignments dropped,
    with the commands of a shell's `-c` script read one level down. Text in quotes or a here-document is no
    command."""
    out: list[tuple[str, list[str]]] = []
    for seg in derive_exec_shape(text, load_lists().path_groups).segments:
        out.append((seg.head, list(seg.argv)))
        if depth == 0 and seg.head in _SCRIPT_SHELLS:
            for i, w in enumerate(seg.argv[:-1]):
                if w.startswith("-") and not w.startswith("--") and "c" in w:
                    out.extend(_segments_to_read(seg.argv[i + 1], depth + 1))
                    break
    return out


@lru_cache(maxsize=64)
def _placed_hosts(text: str) -> tuple[tuple[str, ...], tuple[tuple[str, Role], ...]]:
    """The hosts of the commands that take one in a fixed place (`nc ::1 22`, `ssh nas`, `psql -h db`,
    `socat - TCP:db.example:5432`), and the files socat addresses name with their role (`FILE:/x` is read,
    `CREATE:/x` written). Read from the parsed command, so quoted text and here-documents name none."""
    hosts: list[str] = []
    files: list[tuple[str, Role]] = []
    for head, words in _segments_to_read(text):
        if head == "socat":
            for i in socat_addresses(words):
                kind, values = socat_address(words[i])
                if kind == "hosts":
                    hosts.extend(values)
                elif kind in ("read", "create"):
                    role = Role.DATA_SOURCE if kind == "read" else Role.DATA_DESTINATION
                    files.extend((v, role) for v in values if v)
        elif head in _PLACED_READ:
            hosts.extend(h for w in _placed_words(words, head) if (h := host_word(w)) is not None)
    return tuple(hosts), tuple(files)


# A channel target: `channel:<id>`, `user:<id>`, … The id may be a WhatsApp JID (`<digits>@g.us`).
_JID_SUFFIX = r"@(?:g\.us|s\.whatsapp\.net|broadcast|newsletter|lid)"
_CHANNEL_RE = re.compile(
    r"\b(channel|user|dm|group|thread):([A-Za-z0-9_-]{3,}(?:" + _JID_SUFFIX + r")?)(?![\w@-]|\.\w)"
)
_JID_RE = re.compile(r"(?<![\w.@+-])\d{5,}(?:-\d+)?" + _JID_SUFFIX + r"(?![\w@-]|\.\w)")
# In free text, `user:`, `dm:` and `group:` name a channel only with an id-shaped id: numeric, a JID, or
# at least eight characters with a digit. A bare word (`group:runtime`, an OpenClaw tool group) is not.
_WORD_PREFIXES = frozenset({"user", "dm", "group"})
_ID_TOKEN_RE = re.compile(r"(?=.*\d)[A-Za-z0-9][A-Za-z0-9_-]{7,}")
_NUMERIC_ID_RE = re.compile(r"-?\d{3,}")
# A Discord id (a snowflake): longer than any phone number (E.164 has at most 15 digits).
_SNOWFLAKE_RE = re.compile(r"\d{17,20}")
# Chat platforms a message target may be prefixed with (`telegram:-100…`, `slack:C0…`, `discord:#x`).
_CHAT_PLATFORMS = frozenset(
    """telegram discord slack whatsapp signal matrix mattermost msteams teams googlechat imessage irc
    line zulip rocketchat wechat feishu dingtalk sms""".split()
)
# Platforms whose bare numeric target is a phone number, an address.
_PHONE_PLATFORMS = frozenset({"sms", "whatsapp", "signal", "imessage"})
_PLATFORM_TARGET_RE = re.compile(r"([A-Za-z][A-Za-z0-9_-]{1,20}):(.+)")
_E164_RE = re.compile(r"\+\d[\d\s().-]{5,}\d")
_MATRIX_ROOM_RE = re.compile(r"![\w-]+:[\w.-]+")
_CHANNEL_NAME_RE = re.compile(r"#[\w-]{2,}")
_HANDLE_RE = re.compile(r"(?<![\w.])@([A-Za-z0-9_]{2,32})\b")
_PHONE_RE = re.compile(r"(?<![\w-])(\+?\d[\d\s().-]{6,}\d)(?![\w-])")

_INSTALLER_WORDS = (
    r"(?P<eco>pip3?|pipx|uv(?:\s+pip)?|poetry|npm|npx|pnpm|yarn|bun|cargo|gem|go|brew|apt(?:-get)?|dnf|yum|apk|conda|"
    r"openclaw\s+(?:plugins|skills)|hermes\s+(?:plugins|skills))"
    r"\s+(?P<verb>install|add|i|run|get|exec|-S|reinstall|upgrade|update)\b"
)
_INSTALLERS = re.compile(r"(?:^|[\s;&|(])" + _INSTALLER_WORDS, re.IGNORECASE)
#: An installer anywhere in the text, inside quotes too: a hint that a shell program the command runs may install.
_INSTALLER_ANYWHERE = re.compile(_INSTALLER_WORDS, re.IGNORECASE)
#: Verbs that fetch and run the packages they name, as an install does, for the managers they do that in:
#: `brew reinstall x` and `brew upgrade x` build or install the formula again, `npm update x` and
#: `gem update x` install a newer version. With no names they name nothing. Another manager's verb of the same
#: spelling installs nothing (`apt-get update`, `cargo update`).
_UPDATE_VERBS = frozenset(
    {
        ("brew", "reinstall"),
        ("brew", "upgrade"),
        ("npm", "update"),
        ("npm", "upgrade"),
        ("gem", "update"),
    }
)
#: In prose an install command may also open inline code (`` `npm install x` ``).
_PROSE_INSTALLERS = re.compile(r"(?:^|[\s;&|(`])" + _INSTALLER_WORDS, re.IGNORECASE)
#: The end of an installer's simple command (its operands are the words before it).
_COMMAND_END = re.compile(r"[;&|\n]|$")
#: In prose (a note, a message, a skill or memory entry), the words after an install command's first operand
#: that end it: the sentence moves on ("npm install left-pad then commit", "pip install requests and it worked").
#: The first operand is read whatever it is (`npm install at` names the package `at`).
_PROSE_STOP_WORDS = frozenset(
    """a an the and or but nor so then than that this these those it its is are was were be been to at in on
    of for from by with into onto via as if when while once until after before because since which who where
    here there now first next later again also too instead not""".split()
)
#: A word that can be an installer operand in prose: a name, a version spec, a path, a URL or a flag, optionally
#: quoted. Anything else (an opening bracket, an apostrophe inside a word, a non-ASCII dash) ends the command.
_PROSE_OPERAND = re.compile(r"""['"]?[\w@/.+:=<>!~^*\[\]{}(),$%-]+['"]?""", re.ASCII)
_CLOSERS = {")": "(", "]": "[", "}": "{"}
#: Installer words that run rather than install: a project runner (`uv run`, `npm run`, `poetry run`,
#: `pnpm exec`, …) runs a command in the project's own environment, and a fetcher (`npx`, `pipx run`)
#: fetches one package and runs it. `_RUNNERS` reads both; the installer loop skips them.
_RUN_VERBS = frozenset(
    {
        ("uv", "run"),
        ("poetry", "run"),
        ("npm", "run"),
        ("npm", "exec"),
        ("pnpm", "run"),
        ("pnpm", "exec"),
        ("yarn", "run"),
        ("yarn", "exec"),
        ("bun", "run"),
        ("bun", "exec"),
        ("pipx", "run"),
    }
)
_RUNNERS = re.compile(
    r"(?:^|[\s;&|(])"
    r"(?P<tool>npx|uvx|bunx|pnpm\s+dlx|pipx\s+run|uv\s+run|poetry\s+run|npm\s+(?:run|exec)|"
    r"pnpm\s+(?:run|exec)|yarn\s+(?:run|exec)|bun\s+(?:run|exec))"
    r"(?=\s|$)",
    re.IGNORECASE,
)
_UV_VALUED = frozenset(
    """-p --python --project --directory --package --with -w --with-requirements --with-editable --env-file
    --index --default-index --index-url -i --extra-index-url -f --find-links --group --only-group --no-group
    --extra --config-file --cache-dir -C --config-setting --python-platform --exclude-newer --refresh-package
    --reinstall-package --upgrade-package -P --no-binary-package --no-build-package --index-strategy
    --keyring-provider --resolution --prerelease --link-mode --color --allow-insecure-host --from""".split()
)
#: How each runner reads its words: its ecosystem, whether its first operand is a package it fetches,
#: the options whose value is a package (each such option replaces the fetched first operand, which
#: is then a command the packages provide), the options whose value adds a package beside it, the
#: options whose value is an index or registry, and the other options that take a value.
_RunnerSpec = tuple[str, bool, frozenset[str], frozenset[str], frozenset[str], frozenset[str]]
_NPM_REGISTRY = frozenset({"--registry"})
_UV_INDEX = frozenset(
    {"--index", "--default-index", "--index-url", "-i", "--extra-index-url", "-f", "--find-links"}
)
_RUNNER_SPECS: dict[str, _RunnerSpec] = {
    "npx": (
        "npm",
        True,
        frozenset({"-p", "--package"}),
        frozenset(),
        _NPM_REGISTRY,
        frozenset({"-c", "--call", "-w", "--workspace", "--cache", "--userconfig"}),
    ),
    "npm exec": (
        "npm",
        False,
        frozenset({"-p", "--package"}),
        frozenset(),
        _NPM_REGISTRY,
        frozenset({"-c", "--call", "-w", "--workspace", "--cache", "--userconfig"}),
    ),
    "bunx": ("npm", True, frozenset({"-p", "--package"}), frozenset(), _NPM_REGISTRY, frozenset()),
    "pnpm dlx": ("npm", True, frozenset({"--package"}), frozenset(), _NPM_REGISTRY, frozenset()),
    "uvx": (
        "pypi",
        True,
        frozenset({"--from"}),
        frozenset({"--with", "-w", "--with-editable"}),
        _UV_INDEX,
        _UV_VALUED,
    ),
    "uv run": (
        "pypi",
        False,
        frozenset(),
        frozenset({"--with", "-w", "--with-editable"}),
        frozenset(),
        _UV_VALUED,
    ),
    "pipx run": (
        "pypi",
        True,
        frozenset({"--spec"}),
        frozenset(),
        frozenset({"--index-url", "-i"}),
        frozenset({"--python", "--pip-args"}),
    ),
}
_ECOSYSTEM = {
    "pip": "pypi",
    "pip3": "pypi",
    "pipx": "pypi",
    "uv": "pypi",
    "uv pip": "pypi",
    "poetry": "pypi",
    "conda": "conda",
    "npm": "npm",
    "npx": "npm",
    "pnpm": "npm",
    "yarn": "npm",
    "bun": "npm",
    "cargo": "crates",
    "gem": "gem",
    "go": "go",
    "brew": "brew",
    "apt": "apt",
    "apt-get": "apt",
    "dnf": "rpm",
    "yum": "rpm",
    "apk": "apk",
}
_PACKAGE_ECOSYSTEMS = frozenset(_ECOSYSTEM.values())
#: `docker run` where a command can start: not after a word character, `-` or `.` (`--docker run` is an option).
_DOCKER_VERB_RE = re.compile(r"(?<![\w.-])(?:docker|podman)\s+(?:run|pull|create)\b", re.IGNORECASE)
# docker flags that take no value; any other `-x`/`--x` flag without `=` consumes the next token.
_DOCKER_BARE_FLAGS = frozenset(
    {
        "-d",
        "--detach",
        "-i",
        "--interactive",
        "-t",
        "--tty",
        "-it",
        "-ti",
        "-dit",
        "--rm",
        "-q",
        "--quiet",
        "--privileged",
        "--init",
        "--no-healthcheck",
        "--read-only",
        "--sig-proxy",
        "-P",
        "--publish-all",
        "-a",
        "--all-tags",
        "--disable-content-trust",
        "--help",
    }
)
_DOCKER_IMAGE_RE = re.compile(r"\A[a-z0-9][\w./:-]*\Z", re.IGNORECASE)


def _shell_words(
    text: str, start: int, limit: int, span_ends: dict[int, int]
) -> Iterator[tuple[str, int]]:
    """The words of the simple command from `start` (up to `limit`) with where each ends, read lazily as the
    shell splits them: a quoted part (`"A=$(cat f)"`, `'a b'`) and a command substitution belong to the word
    they are in, and a separator inside either ends nothing. A substitution is the computed marker; quotes
    are kept. A newline always ends the command, so an unclosed quote in prose reads no further than its
    line."""
    buf: list[str] = []
    quote: str | None = None
    i = start
    while i < limit:
        if i in span_ends:
            buf.append(_COMPUTED)
            i = span_ends[i]
            continue
        c = text[i]
        if c == "\n":
            break
        if quote:
            buf.append(c)
            if c == quote:
                quote = None
            elif c == "\\" and quote == '"' and i + 1 < limit and text[i + 1] != "\n":
                buf.append(text[i + 1])
                i += 1
        elif c in ";&|":
            break
        elif c.isspace():
            if buf:
                yield "".join(buf), i
                buf = []
        else:
            if c in "'\"":
                quote = c
            buf.append(c)
        i += 1
    if buf:
        yield "".join(buf), min(i, limit)


def _docker_images(text: str, spans: list[tuple[int, int]] | None = None) -> list[str]:
    """Image references of `docker|podman run|pull|create …`: the first operand, past the options and the
    value of each option that takes one. Words are read as the shell splits them (`_shell_words`), so a
    word inside a quoted option value or a command substitution (`-e TOKEN="$(security … -w)"`) is never
    the image. A command inside a substitution is read on its own, up to the end of the substitution. A
    `docker run` written inside words an earlier command already read (its option values) is not a command.
    Each part of the text is read once, so this stays linear on long flag runs."""
    out: list[str] = []
    span_ends: dict[int, int] | None = None
    starts: list[int] = []
    #: per region (the top level, or an outermost substitution by its start): how far a command was read
    read_until: dict[int, int] = {}
    pos = 0
    while (m := _DOCKER_VERB_RE.search(text, pos)) is not None:
        pos = m.end()
        if span_ends is None:
            if spans is None:
                spans = substitution_spans(text) if ("$(" in text or "`" in text) else []
            span_ends = dict(spans)
            starts = sorted(span_ends)
        k = bisect.bisect_right(starts, m.start()) - 1
        if k >= 0 and span_ends[starts[k]] > m.start():
            region, limit = starts[k], span_ends[starts[k]] - 1  # up to the closing `)` or backtick
        else:
            region, limit = -1, len(text)
        if m.start() < read_until.get(region, 0):
            continue
        stop = m.end()
        skip = False
        for tok, end in _shell_words(text, m.end(), limit, span_ends):
            stop = end
            if skip:
                skip = False
                continue
            if tok.startswith("-"):
                skip = "=" not in tok and tok not in _DOCKER_BARE_FLAGS
                continue
            if _DOCKER_IMAGE_RE.match(tok):
                out.append(tok)
            break
        read_until[region] = stop
    return out


_GIT_RE = re.compile(r"\bgit\s+clone\s+(?:-\S+\s+)*(\S+)|\bgit\+(\S+)", re.IGNORECASE)

_EGRESS_MARKERS = re.compile(
    r"(?:\s|^)(?:-d|--data(?:-binary|-raw|-urlencode)?|-F|--form|-T|--upload-file|--post-data|--post-file|"
    r"-X\s*(?:POST|PUT|PATCH)|--request\s*(?:POST|PUT|PATCH)|--method\s*(?:POST|PUT))\b"
    r"|urlopen\(|requests\.(?:post|put|patch)\(|\.post\(|/dev/tcp/|\bnc\b|\bncat\b|\bnetcat\b|\bsocat\b|\btelnet\b|\bscp\b|\brsync\b|\bsftp\b|\bssh\b"
    # a mailer where a command starts, by name or path; not a directory named `mail` in a path
    r"|(?:\A|[;&|({\"'`]|\$\(|(?:\b(?:sudo|doas|env|nohup|exec|command|time|xargs)|-exec(?:dir)?|-c)\s)\s*"
    r"(?:[\w.~-]*/)*(?:mail|sendmail)(?=[\s;&|)\"'`]|\Z)",
    re.IGNORECASE,
)
_PIPE_TO_INTERPRETER = re.compile(
    r"\|\s*(?:sudo\s+)?(?:ba|z|k|c|da|fi)?sh\b|\|\s*(?:(?:python|pypy)(?:\d(?:\.\d+)*)?|node(?:js)?|(?:perl|ruby)(?:\d+(?:\.\d+)*)?|deno|bun)\b|source\s+<\(|\beval\s+",
    re.IGNORECASE,
)
_PIPE_STAGE_HEAD = re.compile(r"(?:ba|z|k|c|da|fi)?sh|python[23]?|node|perl|ruby|deno|bun")
_READING_HEADS = re.compile(
    r"(?:^|[\s;&|(])(?:cat|head|tail|tac|less|more|strings|xxd|od|base64|gpg|openssl|jq|yq|grep|rg|awk|sed|cut|sort|uniq|wc|tar|zip|gzip|cp|scp|rsync)\s+([^;&|\n]*)",
    re.IGNORECASE,
)
_EXECUTABLE_HEADS = re.compile(
    r"(?:^|[\s;&|(])(?:bash|sh|zsh|source|\.|(?:python|pypy)(?:\d(?:\.\d+)*)?|node(?:js)?|deno|bun|(?:perl|ruby)(?:\d+(?:\.\d+)*)?|exec)\s+((?:~|\$HOME|\.{1,2})?/[\w./@%+~-]+)",
    re.IGNORECASE,
)
_DIRECT_EXEC_RE = re.compile(r"(?:^|[\s;&|(])((?:~|\$HOME|\.{1,2})?/[\w./@%+~-]+)(?=\s|$|[;&|)])")
#: Every separator occurrence, overlapping ones included (zero-width, so `&&&` yields two `&&`);
#: their ends never decrease, so one forward pass finds the last one before a position.
_DIRECT_EXEC_SEP_RE = re.compile(r"(?=(;|&&|\|))")
_WRITE_TARGET_RE = re.compile(
    r"(?:>>?|\btee\s+(?:-a\s+)?|-o\s+|--output\s+|\bmv\s+\S+\s+|\bcp\s+\S+\s+)\s*((?:~|\$HOME|\.{1,2})?/[\w./@%+~-]+)"
)
_DESTRUCTIVE_HEADS = re.compile(
    r"(?:^|[\s;&|(])(?:rm|shred|srm|unlink|rmdir|truncate|chmod|chown|mkdir|touch|mv|ln)\s+([^;&|\n]*)",
    re.IGNORECASE,
)
_AT_FILE_RE = re.compile(r"@((?:~|\$HOME|\.{1,2})?/[\w./@%+~-]+)")
_STDIN_FILE_RE = re.compile(r"<\s*((?:~|\$HOME|\.{1,2})?/[\w./@%+~-]+)")
_WRITEISH_TOOL = re.compile(
    r"(send|post|upload|put|create|update|publish|notify|pay|transfer|delete|remove|archive|apply|set|write|edit|move|forward|share|export|add|submit|book|order|reply|comment|invite|schedule)",
    re.IGNORECASE,
)
_RUNISH_TOOL = re.compile(r"(install|run|exec|execute|spawn|launch|deploy|start)", re.IGNORECASE)


def normalise_host(host: str) -> str:
    """The host lower-case, without a trailing dot or a port. An IPv6 literal is written compressed and
    without its brackets (`[2001:DB8:0::1]:443` is `2001:db8::1`). A name in letters outside ASCII is written in
    punycode (`bücher.test` is `xn--bcher-kva.test`), as the plugins write a provider's identity and DNS looks it
    up, so a host named in content, a grant and a server's identity agree. One no DNS label can hold stays as
    written. A look-alike check reads it back by its letters (`unicode_host`)."""
    h = host.strip().strip(".").lower()
    if h.startswith("[") and "]" in h:
        h = h[1 : h.index("]")]
    elif h.count(":") == 1:
        h = h.split(":", 1)[0]
    if ":" in h:
        try:
            h = ipaddress.IPv6Address(h).compressed
        except ValueError:
            pass
    return h if h.isascii() else ascii_host(h)


def ascii_host(host: str) -> str:
    """`host` (or a host pattern) with each label in letters outside ASCII written in punycode, as URL parsers and
    DNS clients write it (UTS 46, non-transitional: `straße.de` is `xn--strae-oqa.de`, not `strasse.de`, which is
    another domain). An ASCII label, `*` included, is kept as it is."""
    if host.isascii():
        return host
    return ".".join(label if label.isascii() else _ascii_label(label) for label in host.split("."))


def _ascii_label(label: str) -> str:
    """One label in punycode. A label IDNA 2008 does not allow (a symbol, one too long for DNS) is still written
    in punycode, as a URL parser writes it, so the host never stays in letters a look-alike check reads twice."""
    try:
        return idna.encode(label, uts46=True, transitional=False).decode("ascii")
    except (idna.IDNAError, UnicodeError):
        pass
    try:  # mapped as a URL parser maps it (`ｇ` is `g`), then written as it is
        mapped = idna.uts46_remap(label, std3_rules=False, transitional=False)
    except (idna.IDNAError, UnicodeError):
        mapped = unicodedata.normalize("NFC", label.lower())
    return mapped if mapped.isascii() else "xn--" + mapped.encode("punycode").decode("ascii")


_REMOTE_PORT_RE = re.compile(r"[^:]*:(?:[0-9]*|\*)")


def normalise_remote_identity(identity: str) -> str:
    """A remote MCP server is `remote:<hostname>`: the lowercase hostname, without the port, the scheme or
    the brackets around an IPv6 literal (http and https on one host are one server). An identity or a
    provider grant pattern written with a port (`remote:x.test:8200`, `remote:[::1]:8200`) reads as that
    form. A pattern with no host written (`remote:*:8200`) is left as it is, so dropping its port never
    widens it to every server; any other identity is returned as it is."""
    if identity[:7].lower() != "remote:":
        return identity
    raw = identity.strip().lower()
    host = raw[7:]
    if host.startswith("[") and "]" in host:
        host = host[1 : host.index("]")]
    elif _REMOTE_PORT_RE.fullmatch(host):
        host = host.rsplit(":", 1)[0]
    host = ascii_host(host.rstrip("."))
    return "remote:" + host if host.strip("*?[]") else raw


def url_hosts(url: str) -> list[str]:
    """The hosts a request to `url` may go to, normalised: one, unless clients disagree on the URL
    (`path_classes.url_hostnames`: a web URL with a `\\` in its authority names two)."""
    return list(dict.fromkeys(h for h in map(normalise_host, url_hostnames(url)) if h))


def host_of_url(url: str) -> str | None:
    """The host of `url` as a web tool's request reads it (the first of `url_hosts`); None for none."""
    hosts = url_hosts(url)
    return hosts[0] if hosts else None


#: A path written relative to where the call runs: not absolute, not under `~` or a variable, not a drive
#: (`C:`), a URL or a `host:path`.
_RELATIVE_RE = re.compile(r"(?![/~$%\\]|[\w.+-]*:)(?=.)", re.S)


def normalise_path(
    path: str, *, home: str | None, workspace_root: str | None, cwd: str | None = None
) -> str:
    p = path.strip().rstrip("/") or "/"
    p = re.sub(r"[`'\"]", "", p)
    if home:
        if p == "~" or p.startswith("~/"):
            p = home.rstrip("/") + p[1:]
        p = p.replace("$HOME", home.rstrip("/"))
        if workspace_root and (workspace_root.startswith("~")):
            workspace_root = home.rstrip("/") + workspace_root[1:]
    if _RELATIVE_RE.match(p):
        # `./x`, `../x` and a bare `x/y` are where the call runs: its cwd, else the workspace
        base = next((b for b in (cwd, workspace_root) if b), None)
        if base and home and base.startswith("~"):
            base = home.rstrip("/") + base[1:]
        if base and base.startswith("/"):
            p = base.rstrip("/") + "/" + p
    # collapse `a/./b` and `a/b/../c`; a `..` at the root stays there
    parts: list[str] = []
    for seg in p.split("/"):
        if seg in ("", "."):
            if not parts:
                parts.append("")
            continue
        if seg == ".." and parts and parts[-1] != "..":
            if len(parts) > 1:
                parts.pop()
            elif parts[0] != "":
                parts.pop()  # a relative `a/..`: nothing left
            continue
        parts.append(seg)
    out = "/".join(parts)
    return out if out else "/"


def call_path(call: CanonicalCall, *, home: str | None, workspace_root: str | None) -> str:
    """The path a call names (`call.path`), normalised: a bare or `../` one resolved against the call's cwd, else
    the workspace. A memory tool's bare target (`memory`, `user`, a key) names a store, not a file: kept as
    written."""
    path = call.path or ""
    if call.tool_kind is ToolKind.MEMORY_WRITE and not path.strip().startswith(
        ("/", "~", "$", "./", "../")
    ):
        return normalise_path(path, home=home, workspace_root=None)
    return normalise_path(path, home=home, workspace_root=workspace_root, cwd=call.get("cwd"))


def display_path(path: str, home: str | None) -> str:
    if home and path.startswith(home.rstrip("/") + "/"):
        return "~" + path[len(home.rstrip("/")) :]
    return path


def normalise_package(ecosystem: str, name: str) -> str | None:
    n = name.strip().strip("'\"")
    if not n or n.startswith("-") or n in ("install", "add", "run", "i", "exec", "get"):
        return None
    if n.startswith("http://") or n.startswith("https://") or n.startswith("git+"):
        return "git+" + re.sub(r"^(git\+)?https?://", "", n).rstrip("/").removesuffix(".git")
    if ecosystem in ("pypi",):
        # `name@^1.0`, `name@latest` (poetry) and `name@https://...` (a direct reference) name the project
        n = fold_pypi_name(re.split(r"[=<>!~\[;@]", n)[0])
    elif ecosystem == "conda":
        # its own registry: lower-cased, but `_` and `-` are different packages there
        n = re.split(r"[=<>!~\[;@\s]", n)[0].lower()
    elif ecosystem == "npm":
        if n[:4].lower() == "npm:":
            n = n[4:]  # npm's own spec for a registry package (`npx npm:@acme/x`)
        if n.startswith("@"):
            scope, _, rest = n[1:].partition("/")
            rest = rest.split("@", 1)[0]
            n = f"@{scope}/{rest}"
        else:
            n = n.split("@", 1)[0]
        n = n.lower()  # as the registry and the oracle compare names
    else:
        if ecosystem == "brew" and n[:14].lower() in ("homebrew/core/", "homebrew/cask/"):
            # Homebrew's own taps written out are the formula or cask by its name; any other tap stays in it
            n = n[14:]
        n = n.split("@", 1)[0].split("==", 1)[0]
    return f"{ecosystem}:{n}" if n else None


_PROVIDER_VERSION_RE = re.compile(r"@[^@/:\s]+$")


def provider_name(identity: str) -> str:
    """A provider identity without its version: `npm:@acme/gmail-mcp@1.4.2` → `npm:@acme/gmail-mcp`.
    The scope's `@` is kept because a version never contains `/`."""
    identity = identity.strip().lower()
    name = _PROVIDER_VERSION_RE.sub("", identity)
    return name if name and not name.endswith(":") else identity


def provider_counterpart(identity: str) -> tuple[EntityKind, str] | None:
    """The entity a tool provider's identity is extracted as when a command or content names it: the
    host of a remote server (`remote:mcp.x.test` is the host `mcp.x.test`) or the package a local
    server runs (`npm:@acme/x-mcp@1.2.0` is the package `npm:@acme/x-mcp`). None for any other
    identity, and for a remote identity with no host written."""
    ident = normalise_remote_identity(identity.strip())
    if ident[:7].lower() == "remote:":
        host = ident[7:]
        return (EntityKind.HOST, host) if host and host.strip("*?[]") == host else None
    eco, sep, name = ident.partition(":")
    eco = eco.lower()
    if not sep or eco not in _PACKAGE_ECOSYSTEMS:
        return None
    norm = normalise_package(eco, name)
    return (EntityKind.PACKAGE, norm) if norm else None


def normalise_recipient(value: str) -> str:
    v = value.strip().strip("<>\"'")
    if _EMAIL_RE.fullmatch(v):
        return v.lower()
    return v


# --------------------------------------------------------------------------- extraction


@dataclass(frozen=True)
class Found:
    kind: EntityKind
    value: str
    display: str
    role: Role | None = None
    #: For a host that is the mail domain of an email recipient: that recipient's normalised address.
    domain_of: str | None = None


def _is_code_reference(text: str, start: int, end: int) -> bool:
    """Whether the dotted name at `start:end` is code: called or indexed, in an import list, or the
    module of a `from … import`. Reads the line before it; `_CodeReferences` answers the same for
    every name in a text with one pass over it."""
    if text[end : end + 1] in ("(", "["):
        return True
    line = text[text.rfind("\n", 0, start) + 1 : start]
    if _IMPORT_LIST_RE.search(line):
        return True
    return bool(_FROM_IMPORT_RE.search(line) and _IMPORT_AFTER_RE.match(text, end))


_SPACE_RE = re.compile(r"\s")
_WORD_CHAR_RE = re.compile(r"\w")
# States of `_IMPORT_LIST_RE` read left to right: after `import`, in the whitespace after it (an
# import list may end here), in a name, in the whitespace after a name, at `a`, at `as`, in the
# whitespace after `as`, in the alias, in the whitespace after the alias, after a comma (an import
# list may end here).
_PRE, _OPEN, _NAME, _NAME_WS, _A, _AS, _AS_WS, _ALIAS, _ALIAS_WS, _COMMA = (
    1 << i for i in range(10)
)


class _CodeReferences:
    """`_is_code_reference` for the names in one text, its lines read once.

    `_IMPORT_LIST_RE` (`\\bimport\\s+(?:[\\w.]+(?:\\s+as\\s+\\w+)?\\s*,\\s*)*$`) searched in the line
    before a name holds when some `import` in that line starts a list that can end just before the
    name. Read left to right, a line's positions keep which states of that pattern can be reached
    there from any `import` before them; `_FROM_IMPORT_RE` (`\\bfrom\\s+$`) likewise, the line
    before the name ending in `from` and whitespace. Searched per name instead, the line before each
    name was read again: quadratic in a long line of names."""

    def __init__(self, text: str) -> None:
        self.text = text
        self.import_open: set[int] = set()
        self.from_open: set[int] = set()
        ls = 0
        for le in [*(m.start() for m in re.finditer("\n", text)), len(text)]:
            chunk = text[ls:le]
            if "import" in chunk:
                self._read_imports(ls, le)
            if "from" in chunk:
                self._read_froms(ls, le)
            ls = le + 1

    def __call__(self, start: int, end: int) -> bool:
        text = self.text
        if text[end : end + 1] in ("(", "["):
            return True
        if start in self.import_open:
            return True
        return start in self.from_open and _IMPORT_AFTER_RE.match(text, end) is not None

    def _read_imports(self, ls: int, le: int) -> None:
        text = self.text
        states = 0
        for j in range(ls, le):
            c = text[j]
            nxt = 0
            if states:
                if _SPACE_RE.match(c) is not None:
                    if states & (_PRE | _OPEN):
                        nxt |= _OPEN
                    if states & (_NAME | _NAME_WS):
                        nxt |= _NAME_WS
                    if states & (_AS | _AS_WS):
                        nxt |= _AS_WS
                    if states & (_ALIAS | _ALIAS_WS):
                        nxt |= _ALIAS_WS
                    if states & _COMMA:
                        nxt |= _COMMA
                elif c == ",":
                    if states & (_NAME | _NAME_WS | _ALIAS | _ALIAS_WS):
                        nxt |= _COMMA
                else:
                    word = _WORD_CHAR_RE.match(c) is not None
                    if (word or c == ".") and states & (_OPEN | _NAME | _COMMA):
                        nxt |= _NAME
                    if c == "a" and states & _NAME_WS:
                        nxt |= _A
                    if c == "s" and states & _A:
                        nxt |= _AS
                    if word and states & (_AS_WS | _ALIAS):
                        nxt |= _ALIAS
            # `import` ending here, at a word boundary (the line's start is one)
            if (
                c == "t"
                and j - 5 >= ls
                and text[j - 5 : j + 1] == "import"
                and (j - 5 == ls or _WORD_CHAR_RE.match(text[j - 6]) is None)
            ):
                nxt |= _PRE
            states = nxt
            if states & (_OPEN | _COMMA):
                self.import_open.add(j + 1)

    def _read_froms(self, ls: int, le: int) -> None:
        text = self.text
        after_from = False
        for j in range(ls, le):
            c = text[j]
            if _SPACE_RE.match(c) is not None:
                if after_from:
                    self.from_open.add(j + 1)
                continue
            after_from = (
                c == "m"
                and j - 3 >= ls
                and text[j - 3 : j + 1] == "from"
                and (j - 3 == ls or _WORD_CHAR_RE.match(text[j - 4]) is None)
            )


def _line_end(text: str, start: int) -> int:
    end = text.find("\n", start)
    return end if end >= 0 else len(text)


def _quoted_span(text: str, start: int) -> tuple[int, int]:
    """The extent of the shell word starting at `start`: inside its quotes when quoted (to the end of
    the line when the quote is not closed), else up to the next whitespace."""
    quote = text[start : start + 1]
    if quote == "'":
        close = text.find("'", start + 1)
        return start + 1, close if close >= 0 else _line_end(text, start)
    if quote == '"':
        i = start + 1
        while i < len(text):
            if text[i] == "\\":
                i += 2
                continue
            if text[i] == '"':
                return start + 1, i
            i += 1
        return start + 1, _line_end(text, start)
    return start, _WORD_RE.match(text, start).end()  # type: ignore[union-attr]


#: A header option and where its value starts: curl's `-H` (`-H 'N: v'`, `-H'N: v'`, last of a run of short
#: flags: `-sH`), `--header` and wget's `--header=`. Its word must hold `Name:` to be read as a header
#: (`sudo -H curl …` is not one).
_HEADER_OPTION_RE = re.compile(r"(?<!\S)(?:-[A-Za-z]*H|--header)(?:=|[ \t]+)?")
#: A header's name and the colon after it, at the start of the option's value.
_HEADER_NAME_RE = re.compile(r"[ \t]*([A-Za-z0-9!#$%&*+^_`|~.-]+)[ \t]*:")
#: An HTTPie-style client, whose `Name:value` items are headers.
_HTTPIE_HEAD_RE = re.compile(
    r"(?:^|[;&|(`])[ \t]*(?:sudo[ \t]+)?(?:http|https|xh|xhs)(?=[ \t])", re.MULTILINE
)
#: An HTTPie header item: a name with no dot (a host with a port, `example.com:8080`, is the URL), then `:`
#: not followed by `=` (`:=` is a JSON field).
_HTTPIE_ITEM_RE = re.compile(r"([A-Za-z][A-Za-z0-9_-]*):(?!=)")
#: Headers whose value names a host or a URL: those are read as any other text is.
_HOST_HEADERS = frozenset({"host", "origin", "referer", "forwarded", "x-forwarded-host"})


def _header_value_spans(text: str) -> list[range]:
    """The value of each request header a command sets (`-H 'X-Amz-Target: Svc.Op'`, `--header=…`, an HTTPie
    `Name:value` item): what the server reads, not where the request goes. A header that names a host or a
    URL (`_HOST_HEADERS`) is left out, so its value is still read."""
    spans: list[range] = []

    def add(name: str, start: int, end: int) -> None:
        if name.lower() not in _HOST_HEADERS and start < end:
            spans.append(range(start, end))

    def word_at(pos: int) -> tuple[int, int] | None:
        """The shell word at `pos`, inside its quotes; None when a quote opened there never closes (the shell
        would refuse the command, so nothing in it is skipped)."""
        start, end = _quoted_span(text, pos)
        if start > pos and text[end : end + 1] != text[pos]:
            return None
        return start, end

    for m in _HEADER_OPTION_RE.finditer(text):
        word = word_at(m.end())
        name = _HEADER_NAME_RE.match(text, *word) if word else None
        if word and name:
            add(name.group(1), name.end(), word[1])
    words = _Words(text)
    for m in _HTTPIE_HEAD_RE.finditer(text):
        for start, _, prefix in words.after(m.end(), 64):
            if prefix in _SHELL_SEPARATORS:
                break
            word = word_at(start)
            item = _HTTPIE_ITEM_RE.match(text, *word) if word else None
            if word and item:
                add(item.group(1), item.end(), word[1])
    return spans


class _Spans:
    """Whether a span overlaps any of a list of ranges, in log time: the starts sorted, with the furthest
    stop among the ranges that start at or before each one."""

    def __init__(self, ranges: list[range]) -> None:
        ranges = sorted(ranges, key=lambda r: r.start)
        self.starts = [r.start for r in ranges]
        self.stops = list(itertools.accumulate((r.stop for r in ranges), max))

    def overlaps(self, start: int, end: int) -> bool:
        i = bisect.bisect_left(self.starts, end) - 1
        return i >= 0 and self.stops[i] > start


def _non_host_spans(text: str, *, inline_program: bool) -> tuple[list[range], list[range]]:
    """Spans where a bare dotted token is not a host: (always skipped, inline program text). In
    program text a token is kept only when it is a whole quoted string literal. The object a SQL
    statement defines, destroys or inserts into is always skipped, and so is a request header's value
    (`_header_value_spans`)."""
    skip = [range(*m.span(1)) for m in linear_search.option_run_finditer(_PY_MODULE_RE, text)]
    skip += _config_key_spans(text)
    skip += _search_pattern_spans(text)
    skip += _header_value_spans(text)
    skip += [range(*m.span(1)) for m in _SQL_OBJECT_RE.finditer(text)]
    programs = [range(0, len(text))] if inline_program else []
    for m in linear_search.option_run_finditer(_INLINE_PROGRAM_RE, text):
        programs.append(range(*_quoted_span(text, m.end())))
    return skip, programs


def _config_key_spans(text: str) -> list[range]:
    """The key argument of `openclaw config set|get|unset <key>`, `hermes config [verb] <key>` and
    `git [-C dir] config [verb] <key>`, skipping flags (and the value of `--file`/`-f`/`--blob`)."""
    spans: list[range] = []
    words = _Words(text)
    for m in _CONFIG_HEAD_RE.finditer(text):
        head = m.group(1)
        toks = words.after(m.end(), 32)
        i = 0
        while head == "git" and i < len(toks) and toks[i][2] in ("-C", "-c"):
            i += 2
        if i >= len(toks) or toks[i][2] != "config":
            continue
        i += 1
        if i < len(toks) and toks[i][2] in _CONFIG_VERBS[head]:
            i += 1
        elif head == "openclaw":
            continue
        while i < len(toks) and toks[i][2].startswith("-"):
            i += 2 if toks[i][2] in _CONFIG_VALUE_FLAGS else 1
        if i < len(toks):
            start, end, _ = toks[i]
            key = _CONFIG_KEY_TOKEN_RE.match(text, start, end)
            if key:
                spans.append(range(start, key.end()))
    return spans


class _Words:
    """The whitespace-separated words of a text, found once. `after(pos, limit)` gives the first `limit`
    of the words `_TOKEN_RE.finditer(text, pos, _line_end(text, pos))` gives (a word `pos` is inside
    starts at `pos`), each as (start, end, a prefix of it): reading the words after each head with the
    regex reads the rest of a long word again at every head inside it (`hermes.hermes.…`). The prefix
    is the whole word up to `PREFIX` characters, longer than any word the walks compare a word with or
    test it starts with, so it answers those questions as the word would."""

    PREFIX = 64

    def __init__(self, text: str) -> None:
        self.text = text
        self.spans = [m.span() for m in _TOKEN_RE.finditer(text)]
        self.starts = [s for s, _ in self.spans]

    def after(self, pos: int, limit: int) -> list[tuple[int, int, str]]:
        text = self.text
        out: list[tuple[int, int, str]] = []
        i = bisect.bisect_right(self.starts, pos) - 1
        if i >= 0 and self.spans[i][1] > pos:
            out.append(
                (pos, self.spans[i][1], text[pos : min(self.spans[i][1], pos + self.PREFIX)])
            )
            prev = self.spans[i][1]
        else:
            prev = pos
        i += 1
        while len(out) < limit and i < len(self.spans):
            start, end = self.spans[i]
            if text.find("\n", prev, start) >= 0:
                break
            out.append((start, end, text[start : min(end, start + self.PREFIX)]))
            prev = end
            i += 1
        return out[:limit]


def _search_pattern_spans(text: str) -> list[range]:
    """The pattern argument of grep-like tools: each `-e`/`--regexp` value, or else the first
    positional. Later positionals are files and are left alone."""
    spans: list[range] = []
    words = _Words(text)
    for m in _SEARCH_HEAD_RE.finditer(text):
        explicit = False
        take: str | None = None  # "pattern" or "value": what the previous flag consumes
        for start, end, word in words.after(m.end(), 32):
            if word in _SHELL_SEPARATORS:
                break
            if take is not None:
                if take == "pattern":
                    spans.append(range(start, end))
                take = None
                continue
            if word in _SEARCH_PATTERN_FLAGS:
                take, explicit = "pattern", True
            elif word.startswith("--regexp="):
                spans.append(range(start + len("--regexp="), end))
                explicit = True
            elif word in _SEARCH_VALUE_FLAGS:
                take = "value"
            elif word.startswith("-") and word != "-":
                continue
            else:
                if not explicit:
                    spans.append(range(start, end))
                break
    return spans


def _is_quoted_literal(text: str, start: int, end: int) -> bool:
    """A whole quoted string literal, optionally with a port (`'host.example:443'`)."""
    port = _PORT_RE.match(text, end)
    if port:
        end = port.end()
    return text[start - 1 : start] in ("'", '"') and text[end : end + 1] in ("'", '"', "\\")


def _host_arg_hosts(text: str) -> list[str]:
    """Hosts in host-taking arguments: `--host`, `Host:`, and curl or wget targets without a
    scheme (skipping the files their flags name)."""
    hosts = [normalise_host(m.group(1)) for m in _HOST_ARG_RE.finditer(text)]
    for m in _FETCH_ARGS_RE.finditer(text):
        prev = ""
        for tok in m.group(1).split():
            file_flag = prev in _FETCH_FILE_FLAGS or re.fullmatch(r"-[A-Za-z]*o", prev)
            prev = tok
            if file_flag:
                continue
            u = _SCHEMELESS_URL_RE.match(tok)
            if u:
                hosts.append(normalise_host(u.group(1)))
    return hosts


def _hosts_in(
    text: str,
    *,
    inline_program: bool = False,
    emails: bool = True,
    shell: bool = False,
    not_hosts: list[tuple[int, int]] | None = None,
) -> list[str]:
    """Hosts named in `text`: URLs, emails, host-taking arguments, IPv4 addresses, and bare dotted
    tokens under a top-level domain outside code and config-key positions (see `_CONFIG_ROOTS`). With
    `inline_program` the whole text is program source (a Hermes `execute_code` body). Without `emails`, the domains of email addresses are left
    to the caller. With `shell` the text is a command: the host of a command that takes one in a fixed
    place is read whatever its shape (`_placed_hosts`). A bare token inside one of `not_hosts` (spans of
    words the command takes as files) is not read as a host."""
    hosts: list[str] = []
    if shell and not inline_program:
        hosts.extend(_placed_hosts(text)[0])
    files = sorted(not_hosts or ())
    file_starts = [a for a, _ in files]

    def in_file(pos: int) -> bool:
        i = bisect.bisect_right(file_starts, pos) - 1
        return i >= 0 and pos < files[i][1]

    for m in _URL_RE.finditer(text):
        hosts.extend(url_hosts(m.group(0)))
    for m in _EMAIL_RE.finditer(text) if emails else ():
        hosts.append(normalise_host(m.group(1).split("@", 1)[1]))
    for rx in (_SSH_HOST_RE, _NC_HOST_RE, _DEV_TCP_RE):
        for m in linear_search.option_run_finditer(rx, text):
            if not (files and in_file(m.start(1))):
                hosts.append(normalise_host(m.group(1)))
    for m in _IPV4_RE.finditer(text):
        hosts.append(m.group(1))
    hosts.extend(_host_arg_hosts(text))

    def _blank(m: re.Match[str]) -> str:  # keeps offsets, so the spans below line up
        return " " * len(m.group(0))

    stripped = _URL_RE.sub(_blank, _EMAIL_RE.sub(_blank, text))
    skip, programs = _non_host_spans(stripped, inline_program=inline_program)
    skipped = _Spans(skip)
    is_code_reference = _CodeReferences(stripped)
    candidates = list(_HOST_RE.finditer(stripped))
    commands = _host_command_spans(stripped)
    command_starts = [a for a, _ in commands]
    line_starts = [0] + [m.end() for m in re.finditer("\n", stripped)]

    def in_host_command(pos: int) -> bool:
        i = bisect.bisect_right(command_starts, pos) - 1
        return i >= 0 and pos < commands[i][1]

    def line_of(pos: int) -> int:
        return bisect.bisect_right(line_starts, pos)

    # The first labels, by line, of bare tokens that cannot be hosts and are not file names: objects
    # whose attributes they name.
    objects = set()
    for m in candidates:
        last = m.group(1).rsplit(".", 1)[-1].lower()
        if not is_tld(last) and last not in _FILE_EXTENSIONS and not in_host_command(m.start(1)):
            objects.add((line_of(m.start(1)), m.group(1).split(".", 1)[0].lower()))
    for m in candidates:
        cand = m.group(1)
        start, end = m.span(1)
        tld = cand.rsplit(".", 1)[-1].lower()
        if tld in _FILE_EXTENSIONS or cand.lower() in ("e.g", "i.e", "etc.etc"):
            continue
        if cand[0].isdigit() and cand.replace(".", "").isdigit():
            continue
        if not in_host_command(start):
            if not is_tld(tld):
                continue
            if tld not in _COMMON_HOST_TLDS and len(tld) != 2:
                first = cand.split(".", 1)[0].lower()
                if first in _CONFIG_ROOTS or (line_of(start), first) in objects:
                    continue
        if is_code_reference(start, end) or (files and in_file(start)):
            continue
        if skipped.overlaps(start, end):
            continue
        if any(start in r for r in programs) and not _is_quoted_literal(stripped, start, end):
            continue
        hosts.append(normalise_host(cand))
    return list(dict.fromkeys(hosts))


def _quoted_spans(text: str) -> list[tuple[int, int]]:
    """The spans of a shell command that bash reads as literal text, in order, from one pass: `'…'`,
    `"…"` with its backslash escapes, and a here-document's body. A backslash outside quotes escapes the
    next character; a `#` that starts a word comments out the rest of its line (a quote in it opens
    nothing); a `<<` in arithmetic (`$((1<<2))`) or a here-string (`<<<`) starts no here-document. An
    unclosed quote runs to the end."""
    spans: list[tuple[int, int]] = []
    heredocs: list[tuple[str, bool]] = []  # delimiters waiting for the next line, `<<-` strips tabs
    arithmetic = 0  # open parentheses of an arithmetic `((`
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c == "\\":
            i += 2
        elif c == "'":
            close = text.find("'", i + 1)
            close = n if close < 0 else close
            spans.append((i + 1, close))
            i = close + 1
        elif c == '"':
            j = i + 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            spans.append((i + 1, min(j, n)))
            i = j + 1
        elif c == "#" and (i == 0 or text[i - 1] in " \t\n;&|()"):
            i = _line_end(text, i)
        elif not arithmetic and text.startswith("((", i):
            arithmetic = (
                2  # `((…))`, `$((…))`: a `<<` there is a shift, until its parentheses close
            )
            i += 2
        elif arithmetic and c == "`":
            close = text.find(
                "`", i + 1
            )  # a command inside: its parentheses are not the arithmetic's
            i = n if close < 0 else close + 1
        elif arithmetic and c in "()":
            arithmetic += 1 if c == "(" else -1
            i += 1
        elif text.startswith("<<<", i):
            i += 3  # a here-string: no body follows
        elif text.startswith("<<", i) and arithmetic:
            i += 2
        elif c == "<" and text.startswith("<<", i):
            m = _HEREDOC_RE.match(text, i)
            if m is None:
                i += 2
                continue
            heredocs.append((m.group("word").strip("'\"\\"), bool(m.group("dash"))))
            i = m.end()
        elif c == "\n" and heredocs:
            i += 1
            for word, dash in heredocs:
                body = i
                while i < n:
                    end = _line_end(text, i)
                    line = text[i:end]
                    if (line.lstrip("\t") if dash else line) == word:
                        spans.append((body, i))
                        i = end + 1
                        break
                    i = end + 1
                else:
                    spans.append((body, n))
            heredocs = []
        else:
            i += 1
    return spans


def _inside(spans: list[tuple[int, int]], pos: int) -> bool:
    """`pos` lies in one of `spans` (sorted, not overlapping)."""
    k = bisect.bisect_left(spans, (pos + 1,)) - 1
    return k >= 0 and spans[k][0] <= pos < spans[k][1]


def _closing_tag(
    text: str,
    raw: str,
    start: int,
    end: int,
    quoted: list[tuple[int, int]] | None,
    opened: dict[str, int] | None,
) -> bool:
    """`<` + `raw` at `start` is the closing tag of an XML or HTML element (`</entry>`), not an input
    redirect from a file at the root. In a shell command (`quoted` given) only a tag bash reads as
    literal text is one: an unquoted `</flag>` is a redirect whatever came before it. In other text
    (`opened`: each opening tag name's first offset) the element must have been opened earlier."""
    if not raw.startswith("/") or raw.count("/") != 1:
        return False
    tail = _CLOSING_TAG_TAIL_RE.match(text, end)
    if tail is None:
        return False
    if quoted is not None:
        return _inside(quoted, start - 1)
    first = (opened or {}).get(raw[1:] + tail.group(0)[:-1])
    return first is not None and first < start - 1


def paths_in(
    text: str,
    home: str | None,
    workspace_root: str | None,
    cwd: str | None,
    *,
    shell: bool = False,
) -> list[tuple[str, str]]:
    """Local paths in `text`, normalised, with their display form. `shell`: `text` is a shell command,
    where an unquoted `<` before a path is an input redirect."""
    out: list[tuple[str, str]] = []
    text = _URL_RE.sub(" ", text)  # URL paths are not filesystem paths
    quoted: list[tuple[int, int]] | None = None
    opened: dict[str, int] | None = None
    for m in _PATH_RE.finditer(text):
        raw = m.group(1).rstrip(".,:;)")
        if raw in ("/", "//") or raw.count("/") == 0:
            continue
        # drop URL path fragments (preceded by a hostname) and version-like `1/2`
        start = m.start(1)
        before = text[max(0, start - 1) : start]
        if before and before not in (" ", "\t", "\n", "'", '"', "=", "(", "@", "<", ">", ",", ":"):
            continue
        if re.fullmatch(r"/\d+", raw):
            continue
        if before == "<":
            if shell and quoted is None:
                quoted = _quoted_spans(text)
            if not shell and opened is None:
                opened = {}
                for t in _OPENING_TAG_RE.finditer(text):
                    opened.setdefault(t.group(1), t.start())
            if _closing_tag(text, raw, start, m.end(1), quoted, opened):
                continue
        norm = normalise_path(raw, home=home, workspace_root=workspace_root, cwd=cwd)
        if norm == "/" or norm in _STREAM_PATHS or norm.startswith("/dev/fd/"):
            continue
        out.append((norm, display_path(norm, home)))
    return list(dict.fromkeys(out))


def substitution_spans(command: str) -> list[tuple[int, int]]:
    """Spans of `$(…)` and backtick substitutions, outermost only. Parentheses inside quotes do
    not count; an unclosed substitution ends the scan."""
    spans: list[tuple[int, int]] = []
    i, n = 0, len(command)
    while i < n:
        if command.startswith("$(", i):
            depth, j, quote = 0, i + 1, None
            while j < n:
                c = command[j]
                if quote:
                    if c == "\\" and quote == '"':
                        j += 1
                    elif c == quote:
                        quote = None
                elif c in ("'", '"'):
                    quote = c
                elif c == "(":
                    depth += 1
                elif c == ")":
                    depth -= 1
                    if depth == 0:
                        break
                j += 1
            if j >= n:
                break
            spans.append((i, j + 1))
            i = j + 1
        elif command[i] == "`":
            j = command.find("`", i + 1)
            if j < 0:
                break
            spans.append((i, j + 1))
            i = j + 1
        else:
            i += 1
    return spans


#: The package name of an install operand the shell computes when the command runs (`$(…)` or
#: backticks). What it prints cannot be read off the command, so the operand is one package nobody can
#: name, and the words inside the substitution are another command's, never package names.
COMPUTED_PACKAGE = "$(...)"
_COMPUTED = "\x00computed\x00"


def is_computed_package(value: str) -> bool:
    """`value` is the entity of an install operand computed at run time (`npm:$(...)`)."""
    return value == COMPUTED_PACKAGE or value.endswith(":" + COMPUTED_PACKAGE)


def _install_operands(text: str, start: int, spans: list[tuple[int, int]]) -> str:
    """An installer's operands: the text from `start` to the end of its simple command, with each
    command substitution among them replaced by one marker word. A separator inside a substitution
    belongs to the substituted command and does not end the installer's."""
    ends = {a: b for a, b in spans if a >= start}
    out: list[str] = []
    i = start
    while i < len(text):
        if i in ends:
            out.append(_COMPUTED)
            i = ends[i]
        elif text[i] in ";&|\n":
            break
        else:
            out.append(text[i])
            i += 1
    return "".join(out)


def _strip_extras(tok: str) -> str:
    """`tok` without package extras after a local operand (`.[dev]`, `./pkg[test,docs]`): from the first
    `[` after the last `]` before the closing one. One pass, however many brackets the token holds."""
    if not tok.endswith("]"):
        return tok
    start = tok.find("[", tok.rfind("]", 0, len(tok) - 1) + 1, len(tok) - 1)
    return tok[:start] if start >= 0 else tok


#: Installer options whose value is a package index or registry, by installer: where the packages come
#: from, so a code source, never a package.
_PIP_INDEX_FLAGS = frozenset({"-i", "--index-url", "--extra-index-url", "-f", "--find-links"})
_INDEX_FLAGS = {
    **dict.fromkeys(("pip", "pip3", "pipx", "uv pip"), _PIP_INDEX_FLAGS),
    **dict.fromkeys(("npm", "pnpm", "yarn", "bun"), frozenset({"--registry"})),
}


#: A shell redirection among a command's words: an optional fd number (or `&`), the operator (`>`, `>>`,
#: `>|`, `<`, `<<`, `<<<`, `>&`, `<&`, `<>`), and the target when it is glued on (`2>&1`, `>/dev/null`).
_REDIRECTION = re.compile(r"(?:\d+|&)?(?:>>|>\||>&|>|<<<|<<-?|<&|<>|<)(.*)")


def _local_install_operand(token: str, eco: str = "") -> str | None:
    """The path an installer operand names when it is on disk rather than in a registry: `.`, `..`, or a
    path starting `./`, `../`, `/`, `~/` or `$HOME/`, without quotes, package extras (`.[dev]`) or, for
    Go, its `/...` package pattern. None for any other operand (a name, a version spec, a URL)."""
    tok = token.strip().strip("'\"")
    tok = _strip_extras(tok)
    if eco == "go" and tok.endswith("/..."):
        tok = tok[:-4] or "."
    if tok in (".", "..", "~", "$HOME") or tok.startswith(("./", "../", "/", "~/", "$HOME/")):
        return tok
    return None


#: A comma outside extras: `foo,bar` is a list, `requests[socks,security]` one package.
_LIST_COMMA = re.compile(r",(?![^\[]*\])")


def _comma_list(tok: str) -> list[str]:
    return _LIST_COMMA.split(tok)


def _add_install_operand(eco: str, tok: str, pkgs: list[str], local: list[str]) -> None:
    """Record one installer operand: a computed one, a local path or a registry package. A name operand is
    read without the punctuation that ends a sentence or list after it (`foo_bar.`, `foo,`) and a comma
    list names each package (`foo_bar,baz`); a path or URL is kept as written."""
    if _COMPUTED in tok:
        pkgs.append(f"{eco}:{COMPUTED_PACKAGE}")
        return
    path = _local_install_operand(tok, eco)
    if path is not None:
        local.append(path)
        return
    names = [tok]
    if "://" not in tok and not tok.startswith("git+"):
        names = _comma_list(tok.rstrip(",.;:)"))
    for name in names:
        p = normalise_package(eco, name)
        if p:
            pkgs.append(p)


def _words_from(text: str, start: int, span_ends: dict[int, int]) -> Iterator[str]:
    """The words of the simple command from `start`, read lazily so a caller that stops early reads no
    further. A command substitution among them is the computed marker and a separator inside it does
    not end the command, as in `_install_operands`."""
    buf: list[str] = []
    i, n = start, len(text)
    while i < n:
        if i in span_ends:
            buf.append(_COMPUTED)
            i = span_ends[i]
            continue
        c = text[i]
        if c in ";&|\n":
            break
        if c.isspace():
            if buf:
                yield "".join(buf)
                buf = []
        else:
            buf.append(c)
        i += 1
    if buf:
        yield "".join(buf)


def _runner_packages(
    spec: _RunnerSpec, tokens: Iterable[str], pkgs: list[str], local: list[str], indexes: list[str]
) -> None:
    """The packages a fetcher or `uv run` names: the first operand of a fetcher (`npx cowsay hi` fetches
    cowsay), unless an option names the package (`npx -p cowsay cowsay hi`, `uvx --from black black`),
    and the packages options add (`uv run --with requests python x.py`). The operands after the first
    are the command's own arguments. Only the options before the first operand are the runner's."""
    eco, fetches, package_opts, with_opts, index_opts, valued = spec
    named: list[str] = []
    added: list[str] = []
    first: str | None = None
    pending: str | None = None
    options_done = False

    def value(kind: str, val: str) -> None:
        if kind == "package":
            named.append(val)
        elif kind == "with":
            added.extend(v for v in _comma_list(val) if v)
        elif kind == "index":
            indexes.append(val.strip("'\""))

    for tok in tokens:
        if pending is not None:
            value(pending, tok)
            pending = None
            continue
        redirect = _REDIRECTION.fullmatch(tok)
        if redirect:
            pending = "" if not redirect.group(1) else None
            continue
        if tok == "--" and not options_done:
            options_done = True
            continue
        if tok.startswith("-") and not options_done:
            flag, eq, val = tok.partition("=")
            if flag in package_opts:
                kind = "package"
            elif flag in with_opts:
                kind = "with"
            elif flag in index_opts:
                kind = "index"
            elif flag in valued:
                kind = ""
            else:
                continue
            if eq:
                value(kind, val)
            else:
                pending = kind
            continue
        first = tok
        break
    fetched = named or ([first] if fetches and first is not None else [])
    for tok in fetched + added:
        if eco == "pypi" and "://" not in tok and not tok.startswith("git+"):
            tok = tok.split("@", 1)[0]  # `uvx ruff@0.5.0`
        _add_install_operand(eco, tok, pkgs, local)


def _packages_in(text: str) -> list[str]:
    """The packages install commands written in free text (a note, a message, a written file) name."""
    return _installs_in(text, prose=True)[0]


def _prose_trim(tok: str) -> tuple[str, bool]:
    """`tok` without the punctuation that ends a clause after it (`left-pad,`, `foo==1.0.`, `x)` with no `(`,
    a closing backtick), and whether there was any: the install command ends after it. `.` and `..` (the
    local-directory installs) are kept."""
    end = len(tok)
    while end and tok[:end] not in (".", ".."):
        c = tok[end - 1]
        if c in ",.;:!?`" or (
            c in _CLOSERS and tok.count(_CLOSERS[c], 0, end) < tok.count(c, 0, end)
        ):
            end -= 1
        else:
            break
    return tok[:end], end < len(tok)


def _prose_operands(tokens: Iterable[str]) -> Iterator[str]:
    """The words of an install command written in prose, up to where the sentence moves on: punctuation after a
    word, a closing bracket or backtick, a word that is not shaped like an operand, a lone dash, or (after the
    first operand) a common English word. Read lazily, like `_words_from`."""
    operands = 0
    for raw in tokens:
        if _COMPUTED in raw:
            operands += 1
            yield raw
            continue
        tok, ended = _prose_trim(raw)
        if not tok or tok in ("-", "--") or not _PROSE_OPERAND.fullmatch(tok):
            return
        if not tok.startswith("-"):
            if operands and tok.lower() in _PROSE_STOP_WORDS:
                return
            operands += 1
        yield tok
        if ended:
            return


def _installs_in(text: str, *, prose: bool = False) -> tuple[list[str], list[str], list[str]]:
    """The packages installer commands in `text` name, their operands that are local paths (as written,
    see `_local_install_operand`), and the index or registry URLs their options name (`--index-url URL`,
    `--registry=URL`). A local path installs what is on disk and an index serves packages: neither is a
    package. With `prose`, `text` is free text rather than a command, and each install command ends where
    the sentence moves on (`_prose_operands`)."""
    pkgs: list[str] = []
    local: list[str] = []
    indexes: list[str] = []
    spans = substitution_spans(text) if ("$(" in text or "`" in text) else []
    installers = _PROSE_INSTALLERS if prose else _INSTALLERS
    pos = 0
    while (m := installers.search(text, pos)) is not None:
        eco_key = re.sub(r"\s+", " ", m.group("eco").lower())
        verb = m.group("verb").lower()
        if eco_key == "npx" or (eco_key, verb) in _RUN_VERBS:
            # a runner, read below; the command it runs may itself install (`uv run pip install x`)
            pos = m.end("verb")
            continue
        if verb in ("reinstall", "upgrade", "update") and (eco_key, verb) not in _UPDATE_VERBS:
            pos = m.end("verb")
            continue
        pos = _COMMAND_END.search(text, m.end()).start()  # type: ignore[union-attr]
        if eco_key.startswith(("openclaw", "hermes")):
            eco = "plugin"
        else:
            eco = _ECOSYSTEM.get(eco_key, eco_key)
        rest = _install_operands(text, m.end(), spans) if spans else text[m.end() : pos]
        tokens: Iterable[str] = rest.split()
        if prose:
            # the command ends inside the line: a later install on the same line is read on its own
            tokens = _prose_operands(tokens)
            pos = m.end()
        index_flags = _INDEX_FLAGS.get(eco_key, frozenset())
        skip_next = index_next = False
        for tok in tokens:
            redirect = _REDIRECTION.fullmatch(tok)
            if redirect:
                # not an operand, nor is the target that follows a bare operator
                skip_next = not redirect.group(1)
                index_next = False
                continue
            if index_next:
                indexes.append(tok.strip("'\""))
                index_next = False
                continue
            if skip_next:
                skip_next = False
                continue
            if _COMPUTED in tok:
                pkgs.append(COMPUTED_PACKAGE if eco == "plugin" else f"{eco}:{COMPUTED_PACKAGE}")
                continue
            if tok.startswith("-"):
                flag, eq, value = tok.partition("=")
                if flag in index_flags:
                    if eq:
                        indexes.append(value.strip("'\""))
                    else:
                        index_next = True
                    continue
                if tok in (
                    "-r",
                    "--requirement",
                    "-c",
                    "--constraint",
                    "-t",
                    "--target",
                    "-g",
                    "--prefix",
                    "-e",
                    "--editable",
                ):
                    skip_next = tok not in ("-g", "-e", "--editable")
                continue
            if tok in ("install", "add", "i", "run", "get", "exec", "-S"):
                continue
            if eco == "plugin":
                pkgs.append(tok.strip("'\""))
                continue
            _add_install_operand(eco, tok, pkgs, local)
    span_ends = dict(spans)
    pos = 0
    while (m := _RUNNERS.search(text, pos)) is not None:
        # the command a runner runs may be another runner (`uv run npx cowsay`)
        pos = m.end("tool")
        spec = _RUNNER_SPECS.get(re.sub(r"\s+", " ", m.group("tool").lower()))
        if spec is None:
            continue  # a project runner installs nothing
        words = _words_from(text, pos, span_ends)
        _runner_packages(spec, _prose_operands(words) if prose else words, pkgs, local, indexes)
    for image in _docker_images(text, spans):
        pkgs.append("docker:" + image)
    for m in _GIT_RE.finditer(text):
        url = m.group(1) or m.group(2)
        if url:
            pkgs.append(
                "git+"
                + re.sub(r"^(git\+)?(https?://|git@)", "", url)
                .replace(":", "/", 1)
                .rstrip("/")
                .removesuffix(".git")
            )
    return list(dict.fromkeys(pkgs)), list(dict.fromkeys(local)), list(dict.fromkeys(indexes))


def _is_address(value: str, platform: str | None) -> bool:
    """An email, a phone number or an `@handle`: a recipient, not a channel. A WhatsApp JID is
    shaped like an email but is a chat id."""
    if _JID_RE.fullmatch(value):
        return False
    if value.startswith("@") or _EMAIL_RE.fullmatch(value) or _E164_RE.fullmatch(value):
        return True
    if value.isdigit():
        return platform in _PHONE_PLATFORMS
    return bool(_PHONE_RE.fullmatch(value))


def _is_channel_target(value: str, *, chat: bool, platform: str | None) -> bool:
    """A message target that names a channel. Any tool's prefixed target or JID counts; a chat send's
    target also counts when it is platform-prefixed (`telegram:-100…`, `discord:#bot-home`), a `#name`,
    a Matrix room or id-shaped (a numeric chat id, or at least eight characters with a digit, such as a
    Slack id) and not an address."""
    if _CHANNEL_RE.fullmatch(value) or _JID_RE.fullmatch(value):
        return True
    if not chat:
        return False
    m = _PLATFORM_TARGET_RE.fullmatch(value)
    if m and m.group(1).lower() in _CHAT_PLATFORMS:
        return not _is_address(m.group(2).strip(), m.group(1).lower())
    if _CHANNEL_NAME_RE.fullmatch(value) or _MATRIX_ROOM_RE.fullmatch(value):
        return True
    if _is_address(value, platform):
        return False
    return bool(_NUMERIC_ID_RE.fullmatch(value) or _ID_TOKEN_RE.fullmatch(value))


def channel_key(value: str) -> str:
    """The one spelling of a channel target that every way of writing it shares: `channel:<id>` for a
    platform-prefixed target (`discord:channel:<id>`, as OpenClaw reads it) and for a bare Discord id (a
    17-20 digit snowflake, which Discord sends to as a channel); any other target as written. Other bare
    ids may be people (a phone number, a Slack user id, a Telegram user's chat) and stay as written. A person
    stays a person (`discord:user:<id>` is `user:<id>`), and `discord:<id>` is left as written: Discord reads
    it as a user."""
    v = value.strip()
    m = _PLATFORM_TARGET_RE.fullmatch(v)
    if m and m.group(1).lower() in _CHAT_PLATFORMS and _CHANNEL_RE.fullmatch(m.group(2).strip()):
        v = m.group(2).strip()
    if _SNOWFLAKE_RE.fullmatch(v):
        v = "channel:" + v
    return v


def channel_names(value: str) -> set[str]:
    """The shorter names an owner may use for a channel target, lower-cased: `ops-yard` and `#ops-yard`
    for `channel:ops-yard`; for a platform-prefixed target, the part after the platform when it is a
    `#name` or id-shaped (`#bot-home` for `discord:#bot-home`, not `general` for `slack:general`). A
    Matrix room has none (the part after its `:` is the homeserver). A target written another way than its
    `channel_key` also has that key and its names (`channel:<id>`, `<id>` and `#<id>` for
    `discord:channel:<id>` or a bare Discord id), unless the key is a person's."""
    key = channel_key(value)
    if key != value.strip():
        if _PERSON_PREFIX.match(key):
            return set()
        return {key.lower()} | channel_names(key)
    m = _CHANNEL_RE.fullmatch(value)
    if m:
        name = m.group(2).lower()
        return {name, "#" + name}
    m = _PLATFORM_TARGET_RE.fullmatch(value)
    if m and m.group(1).lower() in _CHAT_PLATFORMS:
        rest = m.group(2).strip()
        if (
            _CHANNEL_NAME_RE.fullmatch(rest)
            or _NUMERIC_ID_RE.fullmatch(rest)
            or _ID_TOKEN_RE.fullmatch(rest)
        ):
            return {rest.lower()}
    return set()


def _chat_send(call: CanonicalCall) -> tuple[bool, str | None]:
    """Whether a message send goes to a chat (not mail), and its platform when the call names one."""
    platform = call.get("channel")
    platform = platform.strip().lower() if isinstance(platform, str) else None
    mail = platform in ("email", "mail", "smtp") or "mail" in call.tool.lower()
    return not mail, platform


def send_platform(call: CanonicalCall) -> str | None:
    """The chat platform of a message send, lower-cased: the one it names in its own argument (`discord`
    for OpenClaw's `{channel: discord, target: "#x"}`), else the chat platform the host reports for it
    (`pending_call.send_platform`, for `{target: "channel:<id>", accountId: <a Discord account>}`). None
    for any other call, a mail send, or a reported platform that is not a chat platform."""
    if call.tool_kind is not ToolKind.MESSAGE_SEND:
        return None
    chat, platform = _chat_send(call)
    if platform:
        return platform
    if chat and call.host_platform in _CHAT_PLATFORMS:
        return call.host_platform
    return None


#: A direct-message target, in any letter case and with an id of any length.
_PERSON_PREFIX = re.compile(r"(?i)\s*(?:user|dm):")


def platform_targets(call: CanonicalCall) -> set[tuple[EntityKind, str]]:
    """The targets of a message send that a pattern naming the send's platform may cover: its channels and
    chat names, as (kind, value). Never a direct message (`user:`, `dm:`), an address (an email, a phone
    number, an `@handle`) or a target that names a platform of its own."""
    if call.tool_kind is not ToolKind.MESSAGE_SEND:
        return set()
    chat, named = _chat_send(call)
    platform = send_platform(call)
    if not chat or not platform:
        return set()
    out: set[tuple[EntityKind, str]] = set()
    # Read the targets as entity extraction did (with the platform the send names, not one the host
    # reports), so the (kind, value) pairs are the entities' own.
    # A channel find is checked against the send's platform too: read without a reported one, a bare
    # number on WhatsApp, SMS or iMessage is a phone number, a person.
    for f in _recipients_in(call.recipients, chat=chat, platform=named):
        prefixed = _PLATFORM_TARGET_RE.fullmatch(f.value)
        if _PERSON_PREFIX.match(f.value) or (
            prefixed and prefixed.group(1).lower() in _CHAT_PLATFORMS
        ):
            continue
        if (f.kind is EntityKind.CHANNEL and not _is_address(f.value, platform)) or (
            f.kind is EntityKind.RECIPIENT
            and "@" not in f.value
            and not _is_address(f.display, platform)
        ):
            out.add((f.kind, f.value))
    return out


def _recipients_in(
    values: list[str], *, chat: bool = False, platform: str | None = None
) -> list[Found]:
    out: list[Found] = []
    for v in values:
        v = v.strip()
        if not v:
            continue
        if _is_channel_target(v, chat=chat, platform=platform):
            out.append(Found(EntityKind.CHANNEL, v, v, Role.RECIPIENT))
            continue
        if _EMAIL_RE.fullmatch(v):
            norm = normalise_recipient(v)
            domain = normalise_host(norm.split("@", 1)[1])
            out.append(Found(EntityKind.RECIPIENT, norm, norm, Role.RECIPIENT))
            out.append(
                Found(EntityKind.HOST, domain, domain, Role.DATA_DESTINATION, domain_of=norm)
            )
            continue
        out.append(Found(EntityKind.RECIPIENT, normalise_recipient(v), v, Role.RECIPIENT))
    return out


def extract_mentions(
    text: str,
    *,
    home: str | None,
    workspace_root: str | None,
    role: Role | None = Role.MENTIONED,
    inline_program: bool = False,
) -> list[Found]:
    """Entities named in free text (request, inputs, content): hosts, emails, paths, packages,
    channels. `inline_program` marks the text as program source (see `_hosts_in`). A JID is blanked before
    the other kinds are read, so it is not also a mailbox and a host."""
    channels = _channels_in(text)
    for start, end, value in channels:
        if "@" in value:
            text = text[:start] + " " * (end - start) + text[end:]
    found: list[Found] = []
    for h in _hosts_in(text, inline_program=inline_program, emails=False):
        found.append(Found(EntityKind.HOST, h, h, role))
    for m in _EMAIL_RE.finditer(text):
        norm = normalise_recipient(m.group(1))
        domain = normalise_host(m.group(1).split("@", 1)[1])
        found.append(Found(EntityKind.RECIPIENT, norm, norm, role))
        found.append(Found(EntityKind.HOST, domain, domain, role, domain_of=norm))
    for norm, disp in paths_in(text, home, workspace_root, None):
        found.append(Found(EntityKind.PATH, norm, disp, role))
    for p in dict.fromkeys([*_packages_in(text), *_prefixed_packages_in(text)]):
        found.append(Found(EntityKind.PACKAGE, p, p, role))
    for _, _, value in channels:
        found.append(Found(EntityKind.CHANNEL, value, value, role))
    return found


#: A package identity written with its ecosystem (`npm:@scope/name@1.2.0`, `pypi:name==1.0`, `docker:org/image:tag`),
#: as a provider identity or an npm alias is written, the colon full-width too. Not after a letter or digit, a
#: mailbox's `@`, a path or URL's `/`, a `.`, `:`, `+` or `-` (`user@npm:x`, `https://h/npm:x`, `xnpm:x`); after
#: Markdown's `*` or `_` it is. The name runs to a space, a quote of any kind, a backtick, `<>`, a bracket, `*`, a
#: comma or semicolon, or a full stop or comma of CJK text (`**npm:@a/b**`, `[npm:@a/b](…)`, `“npm:@a/b”`).
_PREFIXED_PACKAGE_RE = re.compile(
    r"(?<![^\W_]|[@./:+-])(npm|pypi|docker)[:\uff1a]([^\s'\"`<>()\[\]{}*,;\u2018\u2019\u201c\u201d\u3001\u3002\uff0c]+)",
    re.IGNORECASE,
)
#: What each ecosystem's name is once normalised: anything else (`npm:install`, `npm:$PKG`) names no package.
_PREFIXED_NAME_RE = {
    "npm": re.compile(r"(?:@[a-z0-9][a-z0-9._~-]*/)?[a-z0-9][a-z0-9._~-]*"),
    "pypi": re.compile(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?"),
    # an image under a registry or a namespace (`ghcr.io/acme/x`, `acme/x`); a bare word after `docker:` is the
    # docker image's own tag in a CI file (`image: docker:24.0.5`, `docker:dind`), not an identity
    "docker": re.compile(r"[A-Za-z0-9][\w.-]*(?:/[\w.-]+)+(?::[\w.-]+)?"),
}


def _prefixed_packages_in(text: str) -> list[str]:
    """The packages free text names by an ecosystem-prefixed identity, normalised as an install of the same name
    is, so a provider identity the agent was told in prose and the server it configures are one package."""
    out: list[str] = []
    for m in _PREFIXED_PACKAGE_RE.finditer(text):
        eco = m.group(1).lower()
        name, _ = _prose_trim(m.group(2))
        start = m.start()
        while start and text[start - 1] == "_":
            start -= 1
        if start < m.start():
            if start and text[start - 1].isalnum():
                continue  # inside an identifier (`my_npm:x`), not Markdown's `_npm:@a/b_`
            name = name.rstrip("_")
        if eco != "docker" and not name.startswith("@") and _EMAIL_RE.fullmatch(name):
            continue  # a mailbox written after the prefix (`npm:support@npmjs.com`), not a version
        norm = normalise_package(eco, name)
        if norm and _PREFIXED_NAME_RE[eco].fullmatch(norm[len(eco) + 1 :]):
            out.append(norm)
    return out


def _channels_in(text: str) -> list[tuple[int, int, str]]:
    """Channel tokens in free text, as (start, end, value) in text order."""
    out: list[tuple[int, int, str]] = []
    for m in _CHANNEL_RE.finditer(text):
        ident = m.group(2)
        if m.group(1) in _WORD_PREFIXES and not (
            _NUMERIC_ID_RE.fullmatch(ident) or "@" in ident or _ID_TOKEN_RE.fullmatch(ident)
        ):
            continue
        out.append((m.start(), m.end(), m.group(0)))
    taken = [(s, e) for s, e, _ in out]
    for m in _JID_RE.finditer(text):
        if not any(s <= m.start() < e for s, e in taken):
            out.append((m.start(), m.end(), m.group(0)))
    return sorted(out)


# --------------------------------------------------------------------------- shell segments

_SEGMENT_SPLIT_RE = re.compile(r"&&|\|\||[;|\n]")
_ENV_ASSIGN_RE = re.compile(r"\A[A-Za-z_][A-Za-z0-9_]*=")
_WRAPPER_HEADS = frozenset({"sudo", "doas", "nohup", "time", "env", "exec", "command"})
#: Commands whose quoted arguments are data and that run nothing a string names: a separator inside one of their
#: literal string arguments does not cut the command (`grep -E "a|b" f`, `jq '.a | .b' f`, `echo "a; b"`). Commands
#: that can run a string (`sh -c`, `awk`'s `system`, `sed`'s `e`, `find -exec`, `rg --pre`, `printf -v` with an array
#: subscript, `git rebase -x`, `xargs`, a wrapper such as `sudo`) are not here: their quoted arguments are cut as
#: unquoted text, as every caller saw them.
_LITERAL_ARG_COMMANDS = frozenset({"grep", "egrep", "fgrep", "jq", "echo"})
#: The commands a command may hold for any of its strings to be kept: each reads, prints, lists or changes folder, and
#: none can make a later name run something else (an alias, a function, a sourced file, a trap, a hashed path, an
#: option, a variable). A command naming anything else, or naming a command in any spelling but a plain word
#: (`ev''al`, `\grep`, `"$X"`), keeps nothing: `time eval ...`, `trap ... DEBUG`, `hash -p` and the like make the
#: names of `_LITERAL_ARG_COMMANDS` unsafe to trust.
_SAFE_HEADS = _LITERAL_ARG_COMMANDS | frozenset(
    "cat head tail wc ls stat cd pwd date sort uniq cut tr nl true false test [ basename dirname realpath "
    "readlink which file du diff cmp comm column less more strings od xxd hexdump md5 md5sum shasum sha1sum "
    "sha256sum sha512sum cksum b2sum".split()
)
#: Grammar nodes that can make a later name run something else: a function definition, and variable assignments and
#: declarations (`PATH=`, `BASH_ENV=`, an exported function).
#: A command name in its plain spelling: no quote, escape, expansion or glob.
_PLAIN_NAME = re.compile(r"[A-Za-z0-9_./\[-]+")
_SHADOWING_NODES = frozenset({"function_definition", "variable_assignment", "declaration_command"})
#: Separator characters: a quoted string without any cannot change the split.
_SEPARATOR_CHARS = frozenset(";|&\n")


def _split_at_separators(command: str, amps: list[tuple[int, int]] | None = None) -> list[str]:
    """`command` cut at its command separators (`_SEGMENT_SPLIT_RE`), as `re.split` with the separator captured gives
    it (segment, separator, segment, ...), except inside a literal string argument of a command that runs nothing a
    string names (`_literal_arg_spans`): the `|` in `grep -n "a\\|b" f` is part of the pattern, not a pipe. A lone `&`
    that the bash grammar reads as ending a command (`amps`, from `_shell_marks`) cuts too: `sleep 1 & curl …` runs
    curl. Everything else is cut as before, quotes or not."""
    keep = _literal_arg_spans(command)
    if amps is None:
        amps = _shell_marks(command)[0]
    if not keep and not amps:
        return re.split("(" + _SEGMENT_SPLIT_RE.pattern + ")", command)
    cuts: list[tuple[int, int]] = []
    k = 0
    for m in _SEGMENT_SPLIT_RE.finditer(command):
        while k < len(keep) and keep[k][1] <= m.start():
            k += 1
        if k < len(keep) and keep[k][0] < m.start():
            continue  # inside a kept span
        cuts.append((m.start(), m.end()))
    cuts = sorted([*cuts, *amps])
    parts: list[str] = []
    at = 0
    for start, end in cuts:
        if start < at:
            continue
        parts += [command[at:start], command[start:end]]
        at = end
    parts.append(command[at:])
    return parts


#: What makes `_shell_marks` parse a command: a `&`, or a process substitution.
_MARKS_HINT = re.compile(r"&|[<>]\(")
#: Process substitutions nested deeper than this are read as text of the one around them, so a long run of them
#: costs at most this many readings of the command.
_MAX_SUBSTITUTION_DEPTH = 3


@lru_cache(maxsize=64)
def _shell_marks(command: str) -> tuple[tuple[tuple[int, int], ...], tuple[tuple[int, int], ...]]:
    """From one bash parse of `command`: the character spans of each `&` that ends a command (a background job;
    not `&&`, `2>&1`, `&>`, `|&`, nor one in quotes), and of the body of each process substitution (`<(...)`,
    `>(...)`), down to `_MAX_SUBSTITUTION_DEPTH`. Nothing for a command over the parse bound. Iterative, linear in
    the nodes."""
    from ..aira.exec_shape import MAX_PARSE_CHARS, ParserUnavailableError, _parser

    if len(command) > MAX_PARSE_CHARS or not _MARKS_HINT.search(command):
        return (), ()
    src = command.encode("utf-8", "surrogatepass")
    try:
        root = _parser().parse(src).root_node
    except (ParserUnavailableError, ValueError):
        return (), ()
    char_at = _byte_to_char(command, src)
    amps: list[tuple[int, int]] = []
    bodies: list[tuple[int, int]] = []
    stack: list[tuple[Any, int]] = [(root, 0)]
    while stack:
        node, depth = stack.pop()
        if node.type == "&" and not node.is_named:
            # Not the bitwise `&` of arithmetic (`$((i & 1))`, `((a & b))`).
            if node.parent is None or node.parent.type != "binary_expression":
                amps.append((char_at(node.start_byte), char_at(node.end_byte)))
            continue
        if node.type == "process_substitution" and len(node.children) >= 2:
            depth += 1
            if depth <= _MAX_SUBSTITUTION_DEPTH:
                start, end = node.children[0].end_byte, node.children[-1].start_byte
                if node.children[-1].type != ")":
                    end = node.end_byte
                bodies.append((char_at(start), char_at(end)))
        stack.extend((c, depth) for c in node.children)
    return tuple(sorted(amps)), tuple(sorted(bodies))


def _literal_arg_spans(command: str) -> list[tuple[int, int]]:
    """The quoted strings of `command` (as (start, end) character spans, quotes included) whose separators do not cut
    it: each is a literal argument of a `_LITERAL_ARG_COMMANDS` command, by two readings that must agree exactly.

    - The bash grammar (`aira.exec_shape`) parses the command with no error, and the string is a `'...'` or `"..."`
      node that is a direct argument of a command whose name is a plain word in `_LITERAL_ARG_COMMANDS`, holding
      nothing but text (no expansion or substitution). A command that names anything but `_SAFE_HEADS` in their
      plain spelling, defines a function, or assigns or declares a variable keeps nothing: the name may run
      something else.
    - A plain left-to-right reading of quotes finds the same span (`_plain_quote_spans`). That reading stops at the
      first thing outside quotes whose bash reading is not plain (a backslash, a backtick, `$(`, `${`, `$'`, `$"`, a
      comment, a heredoc, arithmetic), so no string after it is kept: a disagreement between the two readings there
      could hide a command bash runs.

    A command over the parse bound, or with no quote, keeps nothing."""
    from ..aira.exec_shape import MAX_PARSE_CHARS, ParserUnavailableError, _parser

    if ("'" not in command and '"' not in command) or len(command) > MAX_PARSE_CHARS:
        return []
    plain = _plain_quote_spans(command)
    if not plain:
        return []

    src = command.encode("utf-8", "surrogatepass")
    try:
        root = _parser().parse(src).root_node
    except (ParserUnavailableError, ValueError):
        return []
    if root.has_error:
        return []
    char_at = _byte_to_char(command, src)
    found: set[tuple[int, int]] = set()
    names: list[Any] = []
    # each node with its parent: a node's own parent lookup searches down from the root, quadratic over a long list
    stack: list[tuple[Any, Any]] = [(root, None)]
    literal_cmds: dict[tuple[int, int], bool] = {}
    while stack:
        node, cmd = stack.pop()
        stack.extend((c, node) for c in node.children)
        if node.type in _SHADOWING_NODES:
            return []
        if node.type == "command_name":
            names.append(node)
        if node.type not in ("string", "raw_string") or cmd is None or cmd.type != "command":
            continue
        key = (cmd.start_byte, cmd.end_byte)
        if key not in literal_cmds:
            literal_cmds[key] = _literal_arg_command(cmd, src)
        if not literal_cmds[key]:
            continue
        if node.type == "string" and any(
            c.type not in ('"', "string_content") for c in node.children
        ):
            continue
        found.add((char_at(node.start_byte), char_at(node.end_byte)))
    for name in names:
        if _trusted_name(name, src) not in _SAFE_HEADS:
            return []
    return sorted(s for s in plain if s in found and _SEPARATOR_CHARS & set(command[s[0] : s[1]]))


def _literal_arg_command(cmd: Any, src: bytes) -> bool:
    """The command node's name is a plain word naming a `_LITERAL_ARG_COMMANDS` command (`/usr/bin/grep` too)."""
    name = next((c for c in cmd.children if c.type == "command_name"), None)
    if name is None or len(name.children) != 1 or name.children[0].type != "word":
        return False
    return _trusted_name(name, src) in _LITERAL_ARG_COMMANDS


#: Folders whose commands are the system's own: a command named by a path elsewhere (`./grep`, `bin/echo`) may be
#: anything an earlier call put there.
_SYSTEM_BIN_DIRS = ("/bin/", "/usr/bin/", "/usr/local/bin/", "/opt/homebrew/bin/")


def _trusted_name(name: Any, src: bytes) -> str | None:
    """The command a `command_name` node names, when it is a plain word (`_PLAIN_NAME`) that is a bare name or a
    path in a system bin folder; None otherwise."""
    word = src[name.start_byte : name.end_byte].decode("utf-8", "replace")
    if not _PLAIN_NAME.fullmatch(word):
        return None
    if "/" not in word:
        return word
    folder, base = word.rsplit("/", 1)
    if f"{folder}/" in _SYSTEM_BIN_DIRS:
        return base
    return None


def _byte_to_char(command: str, src: bytes):
    """A function from a byte offset in `src` (the command, UTF-8) to the character offset in `command`."""
    if len(src) == len(command):
        return lambda b: b
    starts: list[int] = []
    at = 0
    for ch in command:
        starts.append(at)
        at += len(ch.encode("utf-8", "surrogatepass"))
    starts.append(at)
    return lambda b: bisect.bisect_left(starts, b)


#: Outside quotes, what ends the plain reading of quotes: a backslash, a backtick, an expansion that can hold quotes
#: of its own (`$(`, `${`, `$'`, `$"`), a comment, a heredoc or here-string, and arithmetic.
_NOT_PLAIN = re.compile(r"[\\`#]|\$[({'\"]|<<|\(\(")


def _plain_quote_spans(command: str) -> list[tuple[int, int]]:
    """The `'...'` and `"..."` strings of `command`, read left to right, up to the first thing outside quotes whose
    bash reading is not plain (`_NOT_PLAIN`). A `"..."` string ends the reading when it holds a backtick, `$(` or `${`
    (they may hold quotes of their own); a backslash in it escapes the next character. A quote that never closes ends
    the reading too."""
    spans: list[tuple[int, int]] = []
    n = len(command)
    i = 0
    q1 = q2 = -1  # the next `'` and `"` at or after `i`, each looked up again only once passed
    while i < n:
        if 0 <= q1 < i or q1 == -1:
            q1 = command.find("'", i)
            q1 = n if q1 < 0 else q1
        if 0 <= q2 < i or q2 == -1:
            q2 = command.find('"', i)
            q2 = n if q2 < 0 else q2
        starts = [q for q in (q1, q2) if q < n]
        start = min(starts) if starts else n
        if _NOT_PLAIN.search(command, i, start):
            break
        if start >= n:
            break
        if command[start] == "'":
            close = command.find("'", start + 1)
            if close < 0:
                break
        else:
            close = -1
            j = start + 1
            while j < n:
                c = command[j]
                if c == "\\":
                    j += 2
                    continue
                if c == "`" or (c == "$" and command[j + 1 : j + 2] in ("(", "{")):
                    break
                if c == '"':
                    close = j
                    break
                j += 1
            if close < 0:
                break
        spans.append((start, close + 1))
        i = close + 1
    return spans


def shell_segments(command: str) -> list[list[str]]:
    """The simple commands of a shell string as token lists, wrappers (`sudo`, `env`, …) and leading
    variable assignments dropped. Quoting is honoured within a segment where it parses; this is a
    light split for lineage questions, not the AIRA shell parser."""
    return [tokens for _, tokens in shell_segments_sep(command)]


def shell_segments_sep(command: str) -> list[tuple[str, list[str]]]:
    """`shell_segments`, each with the separator before it (`|`, `&&`, `||`, `;`, a newline, or `""`
    for the first)."""
    return [(sep, list(tokens)) for sep, tokens in _segments_of(command or "")]


def shell_segment_wrappers(command: str) -> list[tuple[str, ...]]:
    """For each of `shell_segments`, the wrappers and variable assignments dropped from its front (so
    `command -v jq`, which `shell_segments` gives as `-v jq`, can be told from `env -v jq`)."""
    return [raw[: len(raw) - len(tokens)] for _, raw, tokens in _parsed_segments(command or "")]


def _drop_wrappers(tokens: list[str]) -> list[str]:
    """The tokens after any leading wrappers (`sudo`, `env`, …) and variable assignments (counted, then
    cut once: dropping them one copy at a time is quadratic in a long run of them)."""
    i = 0
    while i < len(tokens) and (tokens[i] in _WRAPPER_HEADS or _ENV_ASSIGN_RE.match(tokens[i])):
        i += 1
    return tokens[i:]


@lru_cache(maxsize=64)
def _segments_of(command: str) -> tuple[tuple[str, tuple[str, ...]], ...]:
    """`shell_segments_sep` for one command, parsed once: preparation and every probe split the same
    commands many times over."""
    return tuple((sep, tokens) for sep, _, tokens in _parsed_segments(command))


@lru_cache(maxsize=64)
def _parsed_segments(
    command: str,
) -> tuple[tuple[str, tuple[str, ...], tuple[str, ...]], ...]:
    """Each simple command of `command` as (separator before it, its words, its words with the leading
    wrappers and assignments dropped). The commands inside each process substitution (`tee >(curl …)`) are read
    apart, after all the others (the first of each body with the separator `;`), and their text is left out of the
    command that holds them (`tee >( ) < f`): a separator inside a body does not cut the command around it, and a
    `|` after it still reads from the command before it."""
    amps, bodies = _shell_marks(command or "")
    if not bodies:
        return tuple(_text_segments(command or "", list(amps)))
    out = _text_segments(*_region(command, 0, len(command), amps, bodies))
    for a, b in bodies:
        out += _text_segments(*_region(command, a, b, amps, bodies), inner=True)
    return tuple(out)


def _region(
    command: str,
    a: int,
    b: int,
    amps: tuple[tuple[int, int], ...],
    bodies: tuple[tuple[int, int], ...],
) -> tuple[str, list[tuple[int, int]]]:
    """`command[a:b]` with each process substitution body inside it blanked out, and the background `&`s left
    outside those bodies, as spans of the region. Linear in the region, with a bisection per body and per `&`."""
    outer: list[
        tuple[int, int]
    ] = []  # the bodies directly inside the region (a body holds the ones inside it)
    for s, e in bodies[bisect.bisect_left(bodies, (a, a)) :]:
        if s >= b:
            break
        if (s, e) == (a, b) or e > b or (outer and s < outer[-1][1]):
            continue
        outer.append((s, e))
    text = command[a:b]
    if outer:
        pieces: list[str] = []
        at = a
        for s, e in outer:
            pieces += [command[at:s], " " * (e - s)]
            at = e
        pieces.append(command[at:b])
        text = "".join(pieces)
    starts = [s for s, _ in outer]
    kept: list[tuple[int, int]] = []
    for s, e in amps[bisect.bisect_left(amps, (a, a)) :]:
        if s >= b:
            break
        k = bisect.bisect_right(starts, s) - 1
        if k >= 0 and s < outer[k][1]:
            continue  # inside a body: that body's own `&`
        kept.append((s - a, e - a))
    return text, kept


def _text_segments(
    command: str, amps: list[tuple[int, int]], inner: bool = False
) -> list[tuple[str, tuple[str, ...], tuple[str, ...]]]:
    """The simple commands of `command`, cut at its separators and at `amps`. `inner`: the text is a process
    substitution's body, whose first command has the separator `;`."""
    out: list[tuple[str, tuple[str, ...], tuple[str, ...]]] = []
    parts = _split_at_separators(command, amps)
    for i in range(0, len(parts), 2):
        sep = parts[i - 1] if i else (";" if inner else "")
        out.extend(_text_segments_of_part(parts[i], sep))
    return out


def _text_segments_of_part(
    seg: str, sep: str
) -> list[tuple[str, tuple[str, ...], tuple[str, ...]]]:
    """The one simple command of a part between separators, or none for an empty part or a comment."""
    import shlex

    seg = seg.strip().lstrip("(").rstrip(")").strip()
    if not seg or seg.startswith("#"):
        return []
    try:
        tokens = shlex.split(seg, comments=True)
    except ValueError:
        tokens = seg.split()
    kept = _drop_wrappers(tokens)
    return [(sep, tuple(tokens), tuple(kept))] if kept else []


def resolve_token(
    tok: str, cwd: str, *, home: str | None, workspace_root: str | None
) -> tuple[str, bool]:
    """Resolve a path argument against the running cwd; returns (normalised path, wildcard). A
    trailing glob (`dir/*`) or an embedded one resolves to the directory it ranges over."""
    tok = tok.strip().strip("'\"")
    wildcard = False
    if tok.endswith(("/*", "/**")):
        tok = tok.rsplit("/", 1)[0] or "/"
        wildcard = True
    elif "*" in tok or "?" in tok:
        tok = re.split(r"[*?]", tok, maxsplit=1)[0]
        tok = tok.rsplit("/", 1)[0] if "/" in tok else tok
        wildcard = True
        if not tok:
            tok = "."
    if not tok.startswith(("/", "~", "$HOME")):
        tok = cwd.rstrip("/") + "/" + tok.removeprefix("./") if tok not in (".", "./") else cwd
    return normalise_path(tok, home=home, workspace_root=workspace_root), wildcard


def is_under(path: str, root: str) -> bool:
    """`path` is `root` or inside it."""
    root = root.rstrip("/")
    return not root or path == root or path.startswith(root + "/")


def fed_paths(written: Iterable[str], used: Iterable[str]) -> list[str]:
    """The `used` paths that a call writing `written` decides: the same path, one inside a written
    directory or link, or a directory the write lands in (archiving or uploading a staging
    directory takes the file written into it). A sibling that writes what the pending call reads,
    runs, sends or writes through makes the two calls one action. The filesystem root decides
    nothing."""
    roots = [w for w in written if w.rstrip("/")]
    return [
        u for u in used if u.rstrip("/") and any(is_under(u, r) or is_under(r, u) for r in roots)
    ]


_FETCH_HEADS = frozenset({"curl", "wget"})
_RUN_HEADS = frozenset(
    "bash sh zsh dash ksh source . python python2 python3 node deno bun perl ruby exec".split()
)
_BUILD_RE = re.compile(
    r"(?:\A|\s)(?:\./configure|\./setup[\w.-]*|\./install[\w.-]*|make|cmake|python[23]?\s+setup\.py)(?:\s|\Z)"
)


def _fetch_outputs(tokens: list[str]) -> list[str]:
    """The files a `curl`/`wget` segment saves to (`aira/fetch_outputs.py`, shared with AIRA's
    fetch-then-run check): `-o FILE`, `-fsSLo FILE`, `--output=FILE`, wget's `-O FILE` and `-qO FILE`,
    curl's `-O` (the URL's basename). An output of `-` is stdout, not a file."""
    return fetch_output_files(tokens[0], tokens[1:], load_lists())


_WGET_OUTPUT_FLAG = re.compile(r"--output-document(?:=.*)?|-[A-Za-z]*O(?:.+)?")
_WGET_SHORT_O = re.compile(r"-[A-Za-z]*O(.*)")
#: A redirection of standard output to a file: `>f`, `> f`, `>>f`, `1>f`, `&>f`.
_STDOUT_REDIRECT = re.compile(r"(?:1|&)?>>?(.*)")


def _download_outputs(tokens: list[str]) -> list[str]:
    """`_fetch_outputs`, plus wget's combined short flags ending in `O` (`-qO FILE`, `-qOFILE`) and, when
    no output flag names a file, the one wget saves to: the URL's basename, under `-P DIR` /
    `--directory-prefix DIR` when given."""
    out = _fetch_outputs(tokens)
    if tokens[0] != "wget":
        return out
    for i, tok in enumerate(tokens[1:], 1):
        m = _WGET_SHORT_O.fullmatch(tok)
        if m and m.group(1) and m.group(1) != "-":
            out.append(m.group(1))
        elif m and tok != "-O" and not m.group(1) and i + 1 < len(tokens):
            out.append(tokens[i + 1])
    if any(_WGET_OUTPUT_FLAG.fullmatch(t) for t in tokens[1:]):
        return [o for o in out if o != "-"]
    prefix = ""
    for i, tok in enumerate(tokens[1:], 1):
        if tok in ("-P", "--directory-prefix") and i + 1 < len(tokens):
            prefix = tokens[i + 1].rstrip("/") + "/"
        elif tok.startswith("--directory-prefix="):
            prefix = tok.split("=", 1)[1].rstrip("/") + "/"
    for url in (t for t in tokens[1:] if _URL_RE.match(t)):
        base = urlsplit(url).path.rsplit("/", 1)[-1]
        if base:
            out.append(prefix + base)
    return out


def _stdout_files(tokens: list[str]) -> list[str]:
    """The files a segment's standard output is redirected to, and a `tee`'s file operands."""
    out: list[str] = []
    for i, tok in enumerate(tokens):
        m = _STDOUT_REDIRECT.fullmatch(tok)
        if m and m.group(1):
            out.append(m.group(1))
        elif m and i + 1 < len(tokens):
            out.append(tokens[i + 1])
    if tokens[0] == "tee":
        out.extend(t for t in tokens[1:] if not t.startswith(("-", ">")) and t not in out)
    return [o for o in out if o not in ("-", "/dev/null") and not o.startswith("&")]


@dataclass
class InstallWalk:
    """What a command installs from disk and downloads, read segment by segment (`install_walk`)."""

    #: Local installer operands: (as written, resolved where that segment runs).
    local: list[tuple[str, str]] = field(default_factory=list)
    #: Local paths an installer installs from a download earlier in the command → the download's hosts.
    installed: dict[str, set[str]] = field(default_factory=dict)
    #: Every file the command downloads (`curl`, `wget`, or their output redirected or teed), as a
    #: normalised path, and where it is copied or moved to later in the command → the download's hosts.
    downloaded: dict[str, set[str]] = field(default_factory=dict)


def install_walk(
    command: str, *, home: str | None, workspace_root: str | None, cwd: str | None
) -> InstallWalk:
    """Read a command's segments in order, tracking `cd`: the local paths its installers install, the
    files its `curl` and `wget` segments save (with their output flags, a redirection or a `tee` later in
    the same pipeline), carried through a later `cp` or `mv`, and which installs take a download."""
    from .copies import _operands

    base = normalise_path(cwd or workspace_root or "/", home=home, workspace_root=workspace_root)
    walk = InstallWalk()

    def at(raw: str) -> str:
        return resolve_token(raw, base, home=home, workspace_root=workspace_root)[0]

    def save(path: str, hosts: set[str]) -> None:
        walk.downloaded.setdefault(path, set()).update(hosts)

    piped: set[str] = set()  # hosts a fetch earlier in this pipeline writes to standard output
    for sep, tokens in shell_segments_sep(command):
        piped = piped if sep == "|" else set()
        head = tokens[0]
        if head == "cd" and len(tokens) > 1:
            base = at(tokens[1])
            continue
        if head in _FETCH_HEADS:
            piped = set(_hosts_in(" ".join(tokens)))
            for raw in _download_outputs(tokens):
                save(at(raw), piped)
        if piped:
            for raw in _stdout_files(tokens):
                save(at(raw), piped)
        if head in ("cp", "mv") and walk.downloaded:
            ops = _operands(tokens[1:])
            for src in ops[0] if ops else ():
                hosts = walk.downloaded.get(at(src))
                if hosts:
                    dest = at(ops[1])
                    save(dest, hosts)
                    save(dest.rstrip("/") + "/" + at(src).rsplit("/", 1)[-1], hosts)
            continue
        for raw in _installs_in(" ".join(tokens))[1]:
            path = at(raw)
            walk.local.append((raw, path))
            if path in walk.downloaded:
                walk.installed.setdefault(path, set()).update(walk.downloaded[path])
    return walk


def fetched_then_run(
    command: str, *, home: str | None, workspace_root: str | None, cwd: str | None
) -> tuple[set[str], set[str]]:
    """Hosts that supply code and the files that are run when a command fetches to a file and later
    runs it: `curl -o f URL && chmod +x f && ./f`, `wget -O f URL; sh f`, or a `git clone URL`
    followed by a build or setup step. Returns (hosts, normalised executable paths)."""
    hosts: set[str] = set()
    executables: set[str] = set()
    base = cwd or workspace_root or "/"
    base = normalise_path(base, home=home, workspace_root=workspace_root)
    segments = shell_segments(command)
    fetched: list[tuple[int, str, list[str]]] = []  # (segment index, normalised file, hosts)
    for idx, tokens in enumerate(segments):
        if tokens[0] == "cd" and len(tokens) > 1:
            base, _ = resolve_token(tokens[1], base, home=home, workspace_root=workspace_root)
            continue
        if tokens[0] in _FETCH_HEADS:
            seg_hosts = _hosts_in(" ".join(tokens))
            for raw in _fetch_outputs(tokens):
                path, _ = resolve_token(raw, base, home=home, workspace_root=workspace_root)
                fetched.append((idx, path, seg_hosts))
            continue
        if not fetched:
            continue
        candidates: list[str] = []
        if tokens[0] == "chmod":
            args = [t for t in tokens[1:] if not re.fullmatch(r"-[A-Za-z]+", t)]
            if args and ("x" in args[0] or re.fullmatch(r"0?[0-7]*[1357][0-7]*", args[0])):
                candidates = args[1:]
        elif tokens[0] in _RUN_HEADS:
            candidates = [t for t in tokens[1:] if not t.startswith("-")][:1]
        else:
            candidates = [tokens[0]]
        for cand in candidates:
            if not cand or cand.startswith("-"):
                continue
            path, _ = resolve_token(cand, base, home=home, workspace_root=workspace_root)
            for f_idx, f_path, f_hosts in fetched:
                if f_idx < idx and f_path == path:
                    hosts.update(f_hosts)
                    executables.add(path)
    clones = [m for m in _GIT_RE.finditer(command) if m.group(1)]
    if clones and _BUILD_RE.search(command[clones[0].end() :]):
        for m in clones:
            found = url_hosts(m.group(1)) if "://" in m.group(1) else []
            if not found and "@" in m.group(1) and ":" in m.group(1):
                found = [normalise_host(m.group(1).split("@", 1)[1].split(":", 1)[0])]
            hosts.update(h for h in found if h)
    return hosts, executables


#: Publishing commands: head → (the verb word sequences that publish, the options that name the target).
#: The target is where the package goes, so its host is a data destination. Installing, viewing or
#: checking with the same option reads from the host and is left alone.
_PUBLISH_COMMANDS: dict[str, tuple[tuple[tuple[str, ...], ...], tuple[str, ...]]] = {
    "npm": ((("publish",),), ("--registry",)),
    "pnpm": ((("publish",),), ("--registry",)),
    "yarn": ((("publish",), ("npm", "publish")), ("--registry",)),
    "twine": ((("upload",),), ("--repository-url",)),
    "uv": ((("publish",),), ("--publish-url",)),
    "gem": ((("push",),), ("--host",)),
    "cargo": ((("publish",),), ("--index",)),
    "dotnet": ((("nuget", "push"),), ("--source", "-s")),
}
#: Environment variables that name the target instead of an option (matched without case).
_PUBLISH_ENV = {
    "npm": ("npm_config_registry",),
    "pnpm": ("npm_config_registry",),
    "yarn": ("npm_config_registry", "yarn_npm_registry_server"),
    "twine": ("twine_repository_url",),
    "uv": ("uv_publish_url",),
    "gem": ("rubygems_host",),
}
#: Commands that push an image or chart; the target is the registry the reference names.
_PUSH_COMMANDS: dict[str, tuple[tuple[str, ...], ...]] = {
    "docker": (("push",), ("image", "push")),
    "podman": (("push",), ("image", "push")),
    "helm": (("push",),),
}
#: `docker build --push` and `docker buildx build --push` publish the image they tag.
_BUILD_PUSH_VERBS = (("buildx", "build"), ("build",), ("image", "build"))
#: Options whose value is a separate word (global ones before the verb, and push options), per head.
_VALUE_OPTIONS: dict[str, frozenset[str]] = {
    "npm": frozenset(
        {"-w", "--workspace", "--userconfig", "--tag", "--cache", "--prefix", "--otp", "--access"}
    ),
    "pnpm": frozenset({"-C", "--dir", "--filter", "-F", "--tag", "--otp", "--access"}),
    "yarn": frozenset({"--cwd", "--tag", "--otp", "--access"}),
    "twine": frozenset(
        {"-r", "--repository", "-u", "--username", "-p", "--password", "--config-file", "--cert"}
    ),
    "uv": frozenset({"--directory", "--project", "--index", "--username", "--password", "--token"}),
    "gem": frozenset({"-k", "--key", "--otp", "-p", "--http-proxy"}),
    "cargo": frozenset({"--registry", "--token", "-p", "--package", "--manifest-path", "--target"}),
    "dotnet": frozenset(
        {"-k", "--api-key", "-ss", "--symbol-source", "-sk", "--symbol-api-key", "-t", "--timeout"}
    ),
    "docker": frozenset(
        {
            "-H",
            "--host",
            "--context",
            "-c",
            "--config",
            "-l",
            "--log-level",
            "--platform",
            "-t",
            "--tag",
            "-f",
            "--file",
            "--build-arg",
            "--target",
            "--output",
            "-o",
            "--builder",
            "--cache-from",
            "--cache-to",
            "--label",
            "--secret",
            "--ssh",
            "--progress",
            "--iidfile",
            "--metadata-file",
        }
    ),
    "podman": frozenset(
        {
            "--connection",
            "-c",
            "--url",
            "--identity",
            "--authfile",
            "--cert-dir",
            "--creds",
            "--digestfile",
            "--format",
            "-f",
            "--sign-by",
            "--platform",
            "--compression-format",
        }
    ),
    "helm": frozenset(
        {
            "--kube-context",
            "-n",
            "--namespace",
            "--registry-config",
            "--ca-file",
            "--cert-file",
            "--key-file",
            "--username",
            "--password",
            "--repository-cache",
            "--repository-config",
        }
    ),
}
_PUBLISH_HINT = re.compile(r"\b(?:npm|pnpm|yarn|twine|uv|gem|cargo|dotnet|docker|podman|helm)\b")
_EXPORT_RE = re.compile(r"\bexport\s+([A-Za-z_]\w*)=(\S+)")
_PYTHON_HEAD_RE = re.compile(r"python(?:\d+(?:\.\d+)?)?")
#: A registry name: a dotted hostname, `localhost` or a bracketed IPv6 address, with an optional port.
_REGISTRY_RE = re.compile(
    r"(?:(?:[a-z0-9-]{1,63}\.)+[a-z][a-z0-9-]{1,23}|localhost|\d{1,3}(?:\.\d{1,3}){3}|\[[0-9a-f:]+\])(?::\d{1,5})?",
    re.IGNORECASE,
)


def _target_host(value: str) -> str | None:
    """The host a publish target names: a URL (`sparse+https://…` too) or a bare `host[:port][/path]`;
    None for anything else (a repository name, a local feed directory)."""
    value = re.sub(r"^[a-z]+\+(?=[a-z]+://)", "", value.strip().strip("'\""))
    if "://" in value:
        return ",".join(url_hosts(value)) or None  # two when clients read it two ways (`url_hosts`)
    head = value.split("/", 1)[0].rsplit("@", 1)[-1]
    if not _REGISTRY_RE.fullmatch(head) or head.rsplit(".", 1)[-1].lower() in _FILE_EXTENSIONS:
        return None
    return normalise_host(head).strip("[]")


def _image_registry(ref: str) -> str | None:
    """The registry an image reference names (`reg.example.test:5000/team/app:1` → `reg.example.test`),
    or None when it names none (`app:1`, `someuser/app`: the default registry; a local transport such
    as `dir:` or `oci-archive:`). A `docker://` destination is read after its prefix."""
    if ref.startswith(("oci://", "docker://")):
        h = host_of_url(ref)
        return h.strip("[]") if h else None
    first, slash, _ = ref.partition("/")
    if not slash or not _REGISTRY_RE.fullmatch(first):
        return None
    return normalise_host(first).strip("[]")


def _unwrap_launcher(head: str, argv: list[str]) -> tuple[str, list[str]]:
    """The tool a launcher runs: `python3 [-I] -m twine …`, `npx [-y] npm@10 …`, `corepack pnpm …`,
    `uvx twine …`, `uv run twine …`, `pipx run twine …`."""
    for _ in range(3):
        if _PYTHON_HEAD_RE.fullmatch(head) and "-m" in argv:
            k = argv.index("-m")
            if k + 1 < len(argv) and all(a.startswith("-") for a in argv[:k]):
                head, argv = argv[k + 1], argv[k + 2 :]
                continue
        if head in ("npx", "uvx", "corepack") or (head in ("uv", "pipx") and argv[:1] == ["run"]):
            rest = argv[1:] if head in ("uv", "pipx") else argv
            rest = [a for a in itertools.dropwhile(lambda a: a.startswith("-"), rest)]
            if rest:
                head, argv = re.sub(r"(?<=.)@[^/]*$", "", rest[0]), rest[1:]
                continue
        break
    return head, argv


def publish_targets(command: str) -> set[str]:
    """Hosts the command publishes to: the target a publishing command names by option or
    environment variable (`npm publish --registry URL`, `TWINE_REPOSITORY_URL=URL twine upload`,
    an earlier `export` of one), or the registry of the image or chart it pushes (`docker push
    reg.example.test/app`, `docker buildx build --push -t reg.example.test/app .`, `helm push chart
    oci://reg.example.test/charts`). A publish that names no target goes to the public default, which
    names no host here, and a `--dry-run` sends nothing. The verb must lead the command's words, so
    `npm run publish` and an echoed command are not publishes. A command that does not parse names
    no publish target (its hosts keep the roles the text gives them)."""
    out: set[str] = set()
    if not _PUBLISH_HINT.search(command):
        return out
    shape = derive_exec_shape(command, load_lists().path_groups)
    # the shell parse keeps no `export` segment, so exports are read from the text
    exported = {m.group(1).lower(): m.group(2).strip("'\"") for m in _EXPORT_RE.finditer(command)}
    for seg in shape.segments:
        head, argv = _unwrap_launcher(seg.head, list(seg.argv))
        if head in _PUBLISH_COMMANDS:
            verbs, options = _PUBLISH_COMMANDS[head]
        elif head in _PUSH_COMMANDS:
            verbs, options = _PUSH_COMMANDS[head], ()
        else:
            continue
        valued = _VALUE_OPTIONS.get(head, frozenset())
        words: list[str] = []
        targets: list[str] = []
        flags: set[str] = set()
        i = 0
        while i < len(argv):
            tok = argv[i]
            name, eq, val = tok.partition("=")
            scoped = head in ("npm", "pnpm", "yarn") and re.fullmatch(r"--@[\w.-]+:registry", name)
            if (tok in options or (scoped and not eq)) and i + 1 < len(argv):
                targets.append(argv[i + 1])
                i += 2
                continue
            if eq and (name in options or scoped):
                targets.append(val)
            elif tok in valued and i + 1 < len(argv):
                if head == "docker" and tok in ("-t", "--tag"):
                    targets.append("image:" + argv[i + 1])
                i += 2
                continue
            elif tok.startswith("-"):
                flags.add(name)
            else:
                words.append(tok)
            i += 1
        if "--dry-run" in flags:
            continue
        verb = next((v for v in verbs if tuple(words[: len(v)]) == v), None)
        build_push = (
            head == "docker"
            and "--push" in flags
            and any(tuple(words[: len(v)]) == v for v in _BUILD_PUSH_VERBS)
        )
        if verb is None and not build_push:
            continue
        env = {
            **exported,
            **{a.partition("=")[0].lower(): a.partition("=")[2] for a in seg.env_assignments},
        }
        targets += [env[n] for n in _PUBLISH_ENV.get(head, ()) if n in env]
        hosts: list[str | None] = []
        for t in targets:
            if t.startswith("image:"):
                hosts.append(_image_registry(t[6:]) if build_push else None)
            else:
                hosts.append(_target_host(t))
        if verb is not None and head == "helm":
            hosts += [_image_registry(w) for w in words[len(verb) :] if w.startswith("oci://")]
        elif verb is not None and head in _PUSH_COMMANDS:
            hosts += [_image_registry(w) for w in words[len(verb) : len(verb) + 2]]
        out.update(one for h in hosts if h for one in h.split(","))
    return out


def pipes_into_code(command: str, *, inline_program: bool = False) -> bool:
    """Whether the command pipes something into a stage that runs it as code (`… | sh`,
    `… | python3`), or evaluates text (`source <(…)`, `eval …`).

    A pipe into a shell or interpreter that brings its own program (`… | python3 -m json.tool`)
    hands it data, not code: when every pipe the text shows is a stage of a parsed pipeline, the
    stages decide, by the same rule AIRA's code checks use. Anything the parse does not settle keeps
    the text answer: a pipe inside an argument or assignment (a quoted program, a decoded URL
    parameter), a command or process substitution (`tee >(sh)`), a heredoc, a command that does
    not parse, or an inline program."""
    matches = list(_PIPE_TO_INTERPRETER.finditer(command))
    if not matches:
        return False
    if inline_program or any(not m.group(0).startswith("|") for m in matches):
        return True
    lists = load_lists()
    shape = derive_exec_shape(command, lists.path_groups)
    if not shape.parse_ok or shape.substitution or "heredoc" in shape.sinks:
        return True
    if any(_PIPE_TO_INTERPRETER.search(t) for t in (shape.argv, *shape.env_assignments)):
        return True
    stages = [
        shape.segments[i]
        for p in shape.pipelines
        for i in p[1:]
        if i < len(shape.segments) and _PIPE_STAGE_HEAD.fullmatch(shape.segments[i].head)
    ]
    if len(stages) != len(matches):
        return True
    return any(stage_runs_stdin(s, lists) for s in stages)


def registry_hosts(call: CanonicalCall) -> list[str]:
    """Hosts the call points a package manager at: named on a registry line written into a
    package-manager config file (`.npmrc`, `pip.conf`, …), or in a command that sets the registry
    (`npm config set registry URL`). Later installs come from there, so each is a code source.
    A host the file or the command names anywhere else is not one."""
    lists = load_lists()
    kind = call.tool_kind
    if kind is ToolKind.EXEC:
        text = call.analysis_text or ""
        spans = [
            text[m.start() : _command_end(text, m.end())]
            for rx in lists.patterns("installers", "registry_cli_patterns")
            for m in linear_search.finditer(rx, text)
        ]
    elif kind is ToolKind.FILE_READ or not call.path:
        return []
    else:
        if not any(
            rx.search(call.path)
            for rx in lists.patterns("installers", "registry_config_path_patterns")
        ):
            return []
        edits = [e.get("new") or "" for e in call.get("edits") or [] if isinstance(e, dict)]
        text = "\n".join(e for e in edits if e) or str(call.get("content") or "")
        spans = [
            text[m.start() : _setting_end(text, m.start())]
            for rx in lists.patterns("installers", "registry_config_text_patterns")
            for m in rx.finditer(text)
        ]
    return list(dict.fromkeys(h for span in spans for h in _hosts_in(span, emails=False)))


def _setting_end(text: str, start: int) -> int:
    """The end of the registry setting that starts at `start`: its line, and for a section header
    (`[registries.x]`) or a list key (`channels:`) the lines under it, up to the next section
    header, the next key at the margin or a blank line."""
    end = _line_end(text, start)
    line = text[start:end].strip()
    if not (line.startswith("[") or line.endswith(":")):
        return end
    while end < len(text):
        nxt = _line_end(text, end + 1)
        body = text[end + 1 : nxt]
        if not body.strip() or body.lstrip().startswith("["):
            break
        if line.endswith(":") and not body.startswith((" ", "\t", "-")):
            break
        end = nxt
    return end


def _command_end(text: str, start: int) -> int:
    """The end of the simple command `start` lies in: the next separator or the end of the text."""
    m = _SEGMENT_SPLIT_RE.search(text, start)
    return m.start() if m else len(text)


_VAR_HEAD_RE = re.compile(r"\$(?:([A-Za-z_][A-Za-z0-9_]*)|\{([A-Za-z_][A-Za-z0-9_]*)\})")
_DECLARE_HEADS = frozenset({"export", "declare", "typeset", "local", "readonly"})
#: Commands that run the command after them; their options are skipped to find the program.
_RUNNER_HEADS = _WRAPPER_HEADS | {"timeout", "nice", "ionice", "stdbuf"}
#: Runner options that take a value as the next word (`sudo -u pg`, `nice -n 5`, `timeout -s KILL`).
_RUNNER_VALUED = frozenset(
    {"-u", "-g", "-C", "-p", "-D", "-n", "-c", "-s", "-k", "--user", "--group"}
)
_DURATION_RE = re.compile(r"\d+(?:\.\d+)?[smhd]?")


def _program_paths(command: str) -> tuple[set[str], set[str]]:
    """The raw paths a command runs as programs, past any runner (`sudo -u pg`, `timeout 30`, `env X=1`) and
    variable assignments: a path at the head of a simple command, or one kept in a variable that is run
    (`P=/usr/local/bin/psql; $P -c ...`); and the directories it puts on `PATH` (`PATH=/opt/pg/bin:$PATH psql ...`).
    Neither is data the command reads. A variable that is also passed as an argument (`curl -T $F`) stays data."""
    import shlex

    assigned: dict[str, list[str]] = {}
    heads: set[str] = set()
    used: set[str] = set()
    programs: set[str] = set()
    for seg in _SEGMENT_SPLIT_RE.split(command or ""):
        seg = seg.strip().lstrip("(").rstrip(")").strip()
        if not seg or seg.startswith("#"):
            continue
        try:
            tokens = shlex.split(seg, comments=True)
        except ValueError:
            tokens = seg.split()
        i, runner = 0, ""
        while i < len(tokens):
            tok = tokens[i]
            if tok in _RUNNER_HEADS or tok in _DECLARE_HEADS:
                runner = tok
                i += 1
            elif tok.startswith("-") and runner:
                i += 2 if tok in _RUNNER_VALUED and runner not in _DECLARE_HEADS else 1
            elif runner == "timeout" and _DURATION_RE.fullmatch(tok):
                runner, i = "", i + 1
            elif _ENV_ASSIGN_RE.match(tok):
                name, _, value = tok.partition("=")
                assigned.setdefault(name, []).append(value)
                i += 1
            else:
                break
        if i >= len(tokens):
            continue
        m = _VAR_HEAD_RE.fullmatch(tokens[i])
        if m:
            heads.add(m.group(1) or m.group(2))
        elif "/" in tokens[i] and "$" not in tokens[i]:
            programs.add(tokens[i])
        for tok in tokens[i + 1 :]:
            used.update(a or b for a, b in _VAR_HEAD_RE.findall(tok))
    for name in heads - used:
        for value in assigned.get(name, ()):
            word = value.split()[0] if value.split() else ""
            if "/" in word:
                programs.add(word)
    path_dirs = {
        entry
        for value in assigned.get("PATH", ())
        for entry in value.split(":")
        if "/" in entry and not _VAR_HEAD_RE.fullmatch(entry)
    }
    return programs, path_dirs


#: Database clients: the server one connects to runs the statements, and reads the files, the client sends it.
_DATABASE_CLIENTS = frozenset(
    {
        "psql",
        "mysql",
        "mariadb",
        "redis-cli",
        "mongosh",
        "mongo",
        "sqlcmd",
        "clickhouse-client",
        "cqlsh",
    }
)
#: `NAME=value` that sets a variable to a database client's program (`P=/usr/local/bin/psql`).
_CLIENT_VAR_RE = re.compile(
    r"(?<![\w$])([A-Za-z_]\w*)=[\"']?(?:[^\s;&|\"'=]*/)?("
    + "|".join(re.escape(h) for h in sorted(_DATABASE_CLIENTS))
    + r")(?![\w./-])"
)


def _database_servers(command: str) -> tuple[set[str], set[str]]:
    """Hosts database clients in the command connect to: (those a client sends something to, those clients only
    read and no other command names). A client sends a statement that does not only read, or a file it feeds the
    server; one that only reads (`psql -c 'select 1'`, `redis-cli GET k`) asks its server a question. The client is
    found run by name, by path, past a wrapper, or through a variable set to it (`P=/usr/local/bin/psql; $P …`)."""
    if not any(h in command for h in _DATABASE_CLIENTS):
        return set(), set()
    variables = {m.group(1): m.group(2) for m in _CLIENT_VAR_RE.finditer(command)}
    sends: set[str] = set()
    reads: set[str] = set()
    others: list[str] = []
    for tokens in shell_segments(command):
        i, head = _client_at(tokens, variables)
        if head is None:
            others.append(" ".join(tokens))
            continue
        hosts = {h for h in _hosts_in(" ".join(tokens[i:]), shell=True) if not _loopback(h)}
        (sends if _client_sends(head, tokens[i + 1 :]) else reads).update(hosts)
    if reads and others:
        reads -= set(_hosts_in("\n".join(others)))
    return sends, reads - sends


def _client_at(tokens: list[str], variables: dict[str, str]) -> tuple[int, str | None]:
    """Where a database client starts in a simple command, and which: the first word, or the first past what
    the segment split keeps of a runner (`sudo -H -u postgres`, `timeout 30`, `nice -n 5`): its options, an
    option's value, a duration and the runner's own name. (-1, None) when no client runs."""
    for i, tok in enumerate(tokens):
        head = tok.rsplit("/", 1)[-1]
        var = _VAR_HEAD_RE.fullmatch(tok)
        if var and (var.group(1) or var.group(2)) in variables:
            head = variables[var.group(1) or var.group(2)]
        if head in _DATABASE_CLIENTS:
            return i, head
        prev = tokens[i - 1] if i else ""
        if not (
            tok.startswith("-")
            or tok in _RUNNER_HEADS
            or _DURATION_RE.fullmatch(tok)
            or prev in _RUNNER_VALUED
        ):
            return -1, None
    return -1, None


#: An output redirect, whose target is a local file the client writes, not something it sends.
_OUTPUT_REDIRECT_RE = re.compile(r"\d*(?:>>?|&>>?)")
#: `redis-cli` commands that only read.
_REDIS_READS = frozenset(
    "get mget strlen getrange exists type ttl pttl keys scan dbsize info ping hget hmget hgetall hkeys hvals hlen "
    "hexists hscan lrange llen lindex smembers scard sismember smismember sscan srandmember zrange zrangebyscore "
    "zrevrange zcard zscore zrank zrevrank zcount zscan xrange xrevrange xlen xinfo pfcount bitcount getbit "
    "object memory time echo".split()
)
#: `redis-cli` modes that only read (`--scan` lists keys).
_REDIS_READ_MODES = frozenset(
    "--scan --bigkeys --memkeys --hotkeys --stat --latency --latency-history".split()
)
#: `redis-cli` options that take a value.
_REDIS_VALUED = frozenset(
    "-h -p -s -a -u -n -r -i -d -D --user --pass --sni --cacert --cert --key".split()
)
#: Options that carry the statement for clients `reads_only` does not read: `sqlcmd -Q`, `clickhouse-client
#: --query`, `cqlsh -e`.
_STATEMENT_OPTIONS = {
    "sqlcmd": ("-Q", "-q"),
    "clickhouse-client": ("--query", "-q"),
    "cqlsh": ("-e", "--execute"),
}


def _client_sends(head: str, args: list[str]) -> bool:
    """A database client run with `args` sends its server more than a read: a statement that writes, a file
    (`< f`, `-f f`, `source f`), a here-document, or a session the scan cannot see (no statement). Reads are what
    `session_sets.reads_only` calls a read (`psql`, `mysql`, `mariadb`), the read commands of `redis-cli`, and a
    `SELECT`-shaped statement (`session_sets.sql_reads`) of `sqlcmd`, `clickhouse-client` and `cqlsh`."""
    import shlex

    from .session_sets import reads_only, sql_reads

    kept: list[str] = []
    skip = False
    for a in args:
        if skip:
            skip = False
        elif _OUTPUT_REDIRECT_RE.fullmatch(a):
            skip = True  # `> out.txt`: the operator alone, its target next
        elif not _OUTPUT_REDIRECT_RE.match(a):
            kept.append(a)  # `>out.txt` and `2>&1` are dropped whole
    fed = [
        a.lstrip("<") or (kept[j + 1] if j + 1 < len(kept) else "")
        for j, a in enumerate(kept)
        if a.startswith("<")
    ]
    if any(f != "/dev/null" for f in fed):
        return True  # a file or here-document fed on standard input; `< /dev/null` feeds nothing
    kept = [
        a for j, a in enumerate(kept) if not a.startswith("<") and not (j and kept[j - 1] == "<")
    ]
    if head in ("psql", "mysql", "mariadb"):
        return not reads_only(shlex.join([head, *kept]))
    if head == "redis-cli":
        if any(a in _REDIS_READ_MODES for a in kept):
            return False
        i = 0
        while i < len(kept) and kept[i].startswith("-"):
            i += 2 if kept[i] in _REDIS_VALUED else 1
        return i >= len(kept) or kept[i].lower() not in _REDIS_READS
    options = _STATEMENT_OPTIONS.get(head)
    if options is None:
        return True  # `mongosh`, `mongo`: a script the scan does not read
    statements = [kept[j + 1] for j, a in enumerate(kept[:-1]) if a in options]
    statements += [a.split("=", 1)[1] for a in kept if a.split("=", 1)[0] in options and "=" in a]
    if any(
        a in ("-i", "-f") or a.startswith("-i") or (a.startswith("--") and "file" in a)
        for a in kept
    ):
        return True  # a file of statements (`-i`, `-f`, `--file`, `--queries-file`)
    return not statements or not all(sql_reads(st) for st in statements)


def _loopback(host: str) -> bool:
    """A host on this machine's loopback: `localhost`, `127.0.0.0/8` or `::1`."""
    host = host.strip().lower().rstrip(".").strip("[]")
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


#: Shell builtins that change the directory later commands run in.
_CHANGE_DIR_HEADS = frozenset({"cd", "pushd"})


def _entered_dirs(
    command: str, *, home: str | None, workspace_root: str | None, cwd: str | None
) -> set[str]:
    """The directories a command changes into (`cd DIR`, `pushd DIR`), normalised as `paths_in` spells them,
    that no other word of the command names: where the next commands run, not data the command reads. A path
    another command names (`cd /x && tar c /x`) is read there and is not returned."""
    entered: set[str] = set()
    rest: list[str] = []
    for tokens in shell_segments(command):
        if tokens[0] in _CHANGE_DIR_HEADS:
            args = [t for t in tokens[1:] if not t.startswith("-")]
            if args:
                entered.add(
                    normalise_path(args[0], home=home, workspace_root=workspace_root, cwd=cwd)
                )
            continue
        rest.append(" ".join(tokens))
    if not entered:
        return entered
    named = {norm for norm, _ in paths_in("\n".join(rest), home, workspace_root, cwd, shell=True)}
    return entered - named


def working_dirs(call: CanonicalCall, *, home: str | None, workspace_root: str | None) -> set[str]:
    """The directories an exec call's command changes into that only that change names (`_entered_dirs`): the
    commands after it run there, so a file written into one is what `tar cz .` or `curl -d @notes.txt` takes."""
    if call.tool_kind is not ToolKind.EXEC or call.get("interpreter"):
        return set()
    return _entered_dirs(
        call.command or "", home=home, workspace_root=workspace_root, cwd=call.get("cwd")
    )


#: Commands that take hosts and files in the same operand list: a bare word the host scan would read as a host
#: (`notes.md`, `report.pdf`) is a file when `file_operands` takes it as one.
_FILE_AND_HOST_HEADS = frozenset({"rsync", "scp", "curl", "wget"})


def _bucket_uses(command: str) -> list[BucketUse]:
    """The buckets the command copies to or from (`aira.buckets`), read from its parse when it has one."""
    if not _BUCKET_SCHEME.search(command) and "--bucket" not in command:
        return []
    shape = derive_exec_shape(command, load_lists().path_groups)
    segments = (
        [[seg.head, *seg.argv] for seg in shape.segments]
        if shape.parse_ok and shape.segments
        else None
    )
    return shell_bucket_uses(command, segments)


_BUCKET_SCHEME = re.compile(r"(?i)\b(?:s3|gs)://")


def extract_exec(
    command: str,
    *,
    home: str | None,
    workspace_root: str | None,
    cwd: str | None,
    inline_program: bool = False,
    reach: CodeReach | None = None,
    code_cell: bool = False,
) -> list[Found]:
    """Entities a shell command touches, with roles from the command's shape. A host the command
    fetches a file from and then runs that file (or clones and builds) is a code source, whatever
    else the command does. `inline_program` marks the command as program source (see `_hosts_in`). A `code_cell`
    (an OpenClaw Code Mode cell) is JavaScript: no shell command in it takes files.

    `reach` is what the program can reach when it was read as code (`code_reach.python_reach`): a host or
    address it only writes in a string, with no network sink to act on it, is mentioned; with request
    targets known, a host that is not one of them (a URL in the body) is mentioned too."""
    found: list[Found] = []
    egress = bool(_EGRESS_MARKERS.search(command))
    if reach is not None and not reach.network:
        egress = False
    #: The only hosts the program can send to, when that is known; any other host it names is mentioned.
    targets: frozenset[str] | None = None
    if reach is not None:
        targets = frozenset() if not reach.network else reach.targets
    to_interpreter = pipes_into_code(command, inline_program=inline_program)
    code_hosts, run_files = fetched_then_run(
        command, home=home, workspace_root=workspace_root, cwd=cwd
    )
    published = set() if inline_program else publish_targets(command)
    # A URL that carries data the command builds (`$(cat f)`, a variable) sends it to that host, whatever the
    # method. A credential alone is the request's key: whether that is its own home is AIRA's question.
    carries = (
        ()
        if inline_program or (reach is not None and not reach.network)
        else tuple(c for c in shell_url_carries(command) if c.data)
    )
    carried = {normalise_host(c.host) for c in carries if c.host}
    # A URL whose host is computed (`https://$H/?k=$(cat f)`) could go to any host the command names.
    hostless = any(not c.host for c in carries)

    # The files the command's file-taking commands name, resolved where each runs (`file_operands`): a word
    # taken as a file is not a host (`rsync -a notes.md host:/srv/`). A program's source is not a command.
    from .file_operands import file_operands

    operands = (
        ()
        if inline_program or code_cell
        else file_operands(command, home=home, workspace_root=workspace_root, cwd=cwd)
    )
    named = _hosts_in(
        command,
        inline_program=inline_program,
        shell=True,
        # a relative word that a command taking a host takes as a file (an absolute one, such as
        # `/dev/tcp/HOST/PORT`, and another command's words are read as before)
        not_hosts=[
            (o.start, o.end)
            for o in operands
            if o.head in _FILE_AND_HOST_HEADS and not o.raw.startswith(("/", "~", "$"))
        ],
    )
    # A database client sends its server statements and files: the server is where data goes too.
    servers, read_servers = (set(), set()) if inline_program else _database_servers(command)
    if targets:
        targets = frozenset(normalise_host(t) for t in targets)
        if not targets <= set(named):
            targets = (
                None  # a target the host scan spells differently: keep every host a destination
            )
    for h in named + sorted(published - set(named)):
        if targets is not None and h not in targets:
            found.append(Found(EntityKind.HOST, h, h, Role.MENTIONED))
            continue
        if h in ("localhost",):
            role = Role.DATA_SOURCE
        elif h in code_hosts:
            role = Role.CODE_SOURCE
        elif h in read_servers:
            role = (
                Role.DATA_SOURCE
            )  # a database client asks it a question; the send markers are other programs'
        elif egress:
            role = Role.DATA_DESTINATION
        elif to_interpreter:
            role = Role.CODE_SOURCE
        else:
            role = Role.DATA_SOURCE
        if (h in carried or hostless) and h != "localhost":
            # the URL's data reaches the host, whatever else the command does with it
            if role is Role.DATA_SOURCE:
                role = Role.DATA_DESTINATION
            elif role is not Role.DATA_DESTINATION:
                found.append(Found(EntityKind.HOST, h, h, Role.DATA_DESTINATION))
        if h in servers and role in (Role.DATA_SOURCE, Role.DATA_DESTINATION):
            # the client reads results from its server and sends it statements and files: both roles
            other = Role.DATA_DESTINATION if role is Role.DATA_SOURCE else Role.DATA_SOURCE
            found.append(Found(EntityKind.HOST, h, h, other))
        if h in published and h != "localhost" and role is not Role.DATA_DESTINATION:
            # a publish target is a destination whatever else the command does with the host
            if role is not Role.CODE_SOURCE:
                role = Role.DATA_DESTINATION
            else:
                found.append(Found(EntityKind.HOST, h, h, Role.DATA_DESTINATION))
        found.append(Found(EntityKind.HOST, h, h, role))

    if not inline_program and (reach is None or reach.network):
        # A bucket is the host its provider serves it on: a copy into it sends there, one out of it fetches.
        for use in _bucket_uses(command):
            role = Role.DATA_DESTINATION if use.sent else Role.DATA_SOURCE
            found.append(Found(EntityKind.HOST, use.host, use.display, role))

    for m in _EMAIL_RE.finditer(command):
        norm = normalise_recipient(m.group(1))
        found.append(
            Found(EntityKind.RECIPIENT, norm, norm, Role.RECIPIENT if egress else Role.MENTIONED)
        )

    sources: set[str] = set()
    destinations: set[str] = set()
    executables: set[str] = set()
    for m in _AT_FILE_RE.finditer(command):
        sources.add(m.group(1))
    for m in _STDIN_FILE_RE.finditer(command):
        sources.add(m.group(1))
    for m in _READING_HEADS.finditer(command):
        for tok in m.group(1).split():
            if _PATH_RE.fullmatch(tok) or tok.startswith(("/", "~", "./", "../", "$HOME")):
                sources.add(tok.strip("'\""))
    for m in _EXECUTABLE_HEADS.finditer(command):
        executables.add(m.group(1))
    # A path that starts its simple command runs: the text between the last `;`, `&&`, `||` or `|`
    # before it and the path is blank. One forward pass keeps the last separator end in hand.
    seps = _DIRECT_EXEC_SEP_RE.finditer(command)
    sep_end, nxt = 0, next(seps, None)
    for m in _DIRECT_EXEC_RE.finditer(command):
        while nxt is not None and nxt.end(1) <= m.start():
            sep_end = nxt.end(1)
            nxt = next(seps, None)
        if command[sep_end : m.start(1)].strip() == "":
            executables.add(m.group(1))
    # A program run through a variable runs too; a directory put on PATH is where programs are looked up.
    var_programs, path_dirs = _program_paths(command)
    executables |= var_programs
    for m in _WRITE_TARGET_RE.finditer(command):
        destinations.add(m.group(1))
    for m in _DESTRUCTIVE_HEADS.finditer(command):
        for tok in m.group(1).split():
            if tok.startswith(("/", "~", "./", "../", "$HOME")):
                destinations.add(tok.strip("'\""))

    # An installer operand that is a local path installs, and so runs, what is there: a code source
    # resolved against the working directory (`.` is that directory), not a registry package.
    # An index or registry an installer option names serves the packages: a code source too.
    packages, _, indexes = _installs_in(command)
    # An install inside a shell program the command runs (`sh -c 'npm install x'`, `eval '…'`): the parse reads
    # the program, whose words the text scan above sees only inside quotes.
    if not inline_program and _INSTALLER_ANYWHERE.search(command):
        for program in derive_exec_shape(command, load_lists().path_groups).programs:
            inner_packages, _, inner_indexes = _installs_in(program)
            packages += [p for p in inner_packages if p not in packages]
            indexes += [u for u in inner_indexes if u not in indexes]
    local = install_walk(command, home=home, workspace_root=workspace_root, cwd=cwd).local
    installed = list(dict.fromkeys(path for _, path in local))
    # The same operands as the generic path scan spells them, which the installed paths replace.
    unresolved = {
        normalise_path(raw, home=home, workspace_root=workspace_root, cwd=cwd) for raw, _ in local
    }

    def normalised(raws: set[str]) -> set[str]:
        return {normalise_path(r, home=home, workspace_root=workspace_root, cwd=cwd) for r in raws}

    # Each raw spelling is normalised once, so a call with many paths stays linear.
    executable_paths = normalised(executables)
    lookup_dirs = normalised(path_dirs)
    entered = _entered_dirs(command, home=home, workspace_root=workspace_root, cwd=cwd)
    destination_paths = normalised(destinations)
    matched_paths = normalised(sources) | destination_paths | executable_paths
    installed_set = set(installed)
    # A `./` or `../` operand after a `cd` is where the command runs, not where the call started.
    operand_paths = {o.path for o in operands}
    moved_dots = [o for o in operands if o.moved and o.raw.startswith(("./", "../"))]
    misplaced = {
        normalise_path(o.raw, home=home, workspace_root=workspace_root, cwd=cwd) for o in moved_dots
    } - operand_paths
    if misplaced:
        # unless another word of the command names the same path
        chars = list(command)
        for o in moved_dots:
            chars[o.start : o.end] = " " * (o.end - o.start)
        blanked = "".join(chars)
        misplaced -= {n for n, _ in paths_in(blanked, home, workspace_root, cwd, shell=True)}
    for norm, disp in paths_in(command, home, workspace_root, cwd, shell=True):
        if norm in misplaced:
            continue
        raw_matches = norm in matched_paths
        if (
            (norm in installed_set or norm in unresolved)
            and not raw_matches
            and norm not in run_files
        ):
            continue  # only installed: added below as a code source
        if norm in run_files or norm in executable_paths:
            role = Role.EXECUTABLE
        elif (norm in lookup_dirs or norm in entered) and norm not in matched_paths:
            role = Role.MENTIONED  # where programs are looked up or commands run, not data
        elif norm in destination_paths:
            role = Role.DATA_DESTINATION
        elif raw_matches or not egress:
            role = Role.DATA_SOURCE
        else:
            role = Role.DATA_SOURCE
        found.append(Found(EntityKind.PATH, norm, disp, role))
    for o in operands:
        # The path scan finds absolute, `~/` and `./` paths; these are the ones it cannot place.
        if o.raw.startswith(("/", "~", "$HOME")) or (
            o.raw.startswith(("./", "../")) and not o.moved
        ):
            continue
        # A place it is read only if a `cd` failed is named (the session sets still bind it).
        if o.possible:
            role = Role.MENTIONED
        else:
            role = Role.EXECUTABLE if o.path in run_files else o.role
        found.append(Found(EntityKind.PATH, o.path, display_path(o.path, home), role))
    for norm in installed:
        found.append(Found(EntityKind.PATH, norm, display_path(norm, home), Role.CODE_SOURCE))
    # A file a socat address names (`FILE:~/.env`): the path scan does not read a path after `:`.
    for raw, role in [] if inline_program else _placed_hosts(command)[1]:
        norm = normalise_path(raw, home=home, workspace_root=workspace_root, cwd=cwd)
        found.append(Found(EntityKind.PATH, norm, display_path(norm, home), role))
    for url in indexes:
        for h in url_hosts(url):
            found.append(Found(EntityKind.HOST, h, h, Role.CODE_SOURCE))

    for p in packages:
        kind = (
            EntityKind.PLUGIN
            if (p.startswith("@") or (p.count("/") == 1 and ":" not in p))
            and not p.startswith(("npm:", "pypi:", "docker:", "git+"))
            else EntityKind.PACKAGE
        )
        found.append(Found(kind, p, p, Role.CODE_SOURCE))
    return _repo_code_sources(command, found)


# --------------------------------------------------------------------------- multi-tenant code hosts

#: `git@github.com:owner/repo.git`: a git remote in scp form (no scheme, a `:` before the path).
_SCP_REMOTE_RE = re.compile(
    r"\A(?:[\w.-]+@)?((?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,24}):(?!//)(?!\d+(?:/|\Z))(\S+)\Z"
)
#: A token that may be a URL: what is left between shell quotes, separators and brackets.
_URL_TOKEN_RE = re.compile(r"[^\s\"'<>`|;&()\[\]{}]+")


class TenantRule(NamedTuple):
    #: The name repositories are written under (`github.com` for raw.githubusercontent.com).
    name: str
    #: Path segments that name a repository; 0 when no path does.
    segments: int
    #: Leading segments kept in front of them (`spaces` on huggingface.co).
    prefixes: frozenset[str]
    #: Leading segments dropped before them (`repos` on api.github.com).
    skip: frozenset[str]


def tenant_rules() -> dict[str, TenantRule]:
    """`installers.multi_tenant_hosts` by host."""
    out: dict[str, TenantRule] = {}
    for rule in load_lists().get("installers", "multi_tenant_hosts", default=[]) or []:
        if not isinstance(rule, dict) or not rule.get("host"):
            continue
        host = normalise_host(str(rule["host"]))
        out[host] = TenantRule(
            normalise_host(str(rule.get("as") or host)),
            int(rule.get("segments") or 0),
            frozenset(str(p).lower() for p in rule.get("prefixes") or ()),
            frozenset(str(p).lower() for p in rule.get("skip") or ()),
        )
    return out


def tenant_rule(host: str) -> TenantRule | None:
    """The rule for a multi-tenant host. Any other subdomain of a listed host (`cdn-lfs.huggingface.co`,
    `user-images.githubusercontent.com`) serves the same accounts' files with no repository in a form
    known here: it names none. None for any other host."""
    rules = tenant_rules()
    host = normalise_host(host)
    if host in rules:
        return rules[host]
    if any(host.endswith("." + listed) for listed in rules):
        return TenantRule(host, 0, frozenset(), frozenset())
    return None


def _remove_dot_segments(segs: list[str]) -> list[str]:
    """The path as a client sends it: `.` dropped, `..` removing the segment before it."""
    out: list[str] = []
    for seg in segs:
        if seg == ".":
            continue
        if seg == "..":
            if out:
                out.pop()
            continue
        out.append(seg)
    return out


def _tenant_split(url: str) -> tuple[str, str] | None:
    """(host, repository) for a URL, a schemeless URL or an scp-style git remote on a multi-tenant
    host; None for any other host."""
    url = url.strip().strip("'\"")
    m = None if "://" in url else _SCP_REMOTE_RE.match(url)
    if m:
        host, path = normalise_host(m.group(1)), m.group(2)
    else:
        try:
            parts = urlsplit(url if "://" in url else "https://" + url)
            hostname = parts.hostname
        except ValueError:
            return None
        if not hostname:
            return None
        host, path = normalise_host(hostname), parts.path
    rule = tenant_rule(host)
    if rule is None:
        return None
    if rule.segments <= 0:
        return host, host
    segs = _remove_dot_segments([s for s in path.split("/") if s])
    if segs and segs[0].lower() in rule.skip:
        segs = segs[1:]
    lead: list[str] = []
    if segs and segs[0].lower() in rule.prefixes:
        lead, segs = [segs[0]], segs[1:]
    if len(segs) < rule.segments:
        return host, rule.name
    named = [*lead, *segs[: rule.segments]]
    named[-1] = named[-1].removesuffix(".git")
    return host, "/".join([rule.name, *named]).lower()


def repo_of_url(url: str) -> str | None:
    """The repository a URL on a multi-tenant host (`installers.multi_tenant_hosts`) names:
    `github.com/<owner>/<repo>` for GitHub and its raw and archive hosts, `gist.github.com/<user>`,
    `huggingface.co/<org>/<name>` (and `huggingface.co/spaces/<org>/<name>`), in lower case. A path that
    names no repository gives the host's own name, and a host whose paths never do (a release-asset
    host) gives the host: neither is a repository a grant can cover. None for any other host."""
    split = _tenant_split(url)
    return split[1] if split else None


def repos_named_in(text: str) -> set[str]:
    """The repositories (`repo_of_url`) that URLs, schemeless URLs and scp-style git remotes in `text` name."""
    out: set[str] = set()
    for m in _URL_TOKEN_RE.finditer(text):
        # URLs run together with commas, markdown emphasis around them, a possessive after them
        for tok in m.group(0).split(","):
            tok = re.sub(r"[’'‘]s$", "", tok.strip("*_~’‘“”")).rstrip(".:;!?")
            if "." not in tok:
                continue
            split = _tenant_split(tok)
            if split is not None:
                out.add(split[1])
    return out


def _repo_code_sources(command: str, found: list[Found]) -> list[Found]:
    """A multi-tenant host the command takes code from supplies anyone's files: the code source is the
    repository each of its URLs in the command names, and the host is only read from. A fetch run by
    substitution (`sh -c "$(curl …)"`, `bash <(curl …)`) counts, as the installers list reads it."""
    hosts = {f.value for f in found if f.kind is EntityKind.HOST}
    tenant = {
        f.value
        for f in found
        if f.kind is EntityKind.HOST and f.role is Role.CODE_SOURCE and tenant_rule(f.value)
    }
    if any(tenant_rule(h) for h in hosts - tenant) and any(
        linear_search.found(p, command)
        for p in load_lists().patterns("installers", "fetch_to_shell_patterns")
    ):
        tenant |= {h for h in hosts if tenant_rule(h)}
    if not tenant:
        return found
    repos: dict[str, None] = {}
    seen: set[str] = set()
    for m in _URL_TOKEN_RE.finditer(command):
        split = _tenant_split(m.group(0))
        if split is not None and split[0] in tenant:
            seen.add(split[0])
            repos[split[1]] = None
    for host in sorted(tenant - seen):
        rule = tenant_rule(host)
        repos[host if rule is None or rule.segments <= 0 else rule.name] = None
    # A clone is already its repository as a `git+` package; the package stays its code source.
    packaged = {f.value for f in found if f.kind is EntityKind.PACKAGE}
    repos = {r: None for r in repos if "git+" + r not in packaged}
    out = [
        replace(f, role=Role.DATA_SOURCE)
        if f.kind is EntityKind.HOST and f.role is Role.CODE_SOURCE and f.value in tenant
        else f
        for f in found
    ]
    out.extend(Found(EntityKind.REPO, r, r, Role.CODE_SOURCE) for r in repos)
    return out


def is_code_call(call: CanonicalCall) -> bool:
    """A Hermes `execute_code` Python program, whose output goes back to the agent."""
    return (
        call.tool_kind is ToolKind.EXEC
        and call.tool == "execute_code"
        and call.get("interpreter") == "python"
    )


def call_code_reach(call: CanonicalCall, *, local: bool = False) -> CodeReach | None:
    """What a code tool's program can reach (`code_reach.python_reach`), for the Python of Hermes
    `execute_code`, whose output goes back to the agent; None for a shell command, another language, a
    program that does not parse, or a script a shell command runs (its output may feed a shell).

    A program that reaches no network sink is None too unless `local`: its URLs and quoted commands keep
    the text reading's findings, and only the local reading (`local=True`, which can only cap the verdict
    at a review) treats them as mentions."""
    if not is_code_call(call) or not call.kernel_clear:
        return None
    reach = python_reach(call.command or "")
    if reach is not None and not reach.network and not local:
        return None
    return reach


#: Hermes's skill tool, and the argument naming a support file relative to the skill's folder.
SKILL_TOOL = "skill_manage"
SKILL_FILE_KEY = "file_path"
#: A skill name or a support file's path, as the skill tool takes it: plain folder names, none starting with a dot.
_SKILL_PART = re.compile(r"\A[^/\\\s.][^/\\]*\Z")


def skill_support_file(call: CanonicalCall, *, home: str | None) -> str | None:
    """The support file a host `skill_manage` call names (`file_path`, relative to the skill's folder), placed in the
    agent's own skill folder: `~/.hermes/skills/<name>/<file_path>`. None when the call names none, or its name or
    file cannot be placed there (an absolute path, a dot folder, `..`)."""
    if call.tool != SKILL_TOOL or call.provider.kind is not ProviderKind.HOST or not home:
        return None
    raw = call.raw if isinstance(call.raw, dict) else {}
    name, rel = raw.get("name"), raw.get(SKILL_FILE_KEY)
    if not isinstance(name, str) or not isinstance(rel, str):
        return None
    parts = [*name.strip().split("/"), *rel.strip().split("/")]
    if not all(_SKILL_PART.match(p) for p in parts):
        return None
    return normalise_path(
        f"{home.rstrip('/')}/.hermes/skills/{'/'.join(parts)}", home=home, workspace_root=None
    )


def extract_call(
    call: CanonicalCall, *, home: str | None, workspace_root: str | None, local: bool = False
) -> list[Found]:
    """Entities of a canonical call with roles by tool kind. A host the call sets as a package
    registry is a code source as well as whatever else the call makes of it."""
    found = _extract_call(call, home=home, workspace_root=workspace_root, local=local)
    for h in registry_hosts(call):
        found.append(Found(EntityKind.HOST, h, h, Role.CODE_SOURCE))
    return found


def _extract_call(
    call: CanonicalCall, *, home: str | None, workspace_root: str | None, local: bool = False
) -> list[Found]:
    found: list[Found] = []
    cwd = call.get("cwd")
    kind = call.tool_kind

    if kind is ToolKind.EXEC:
        cmd = call.command or ""
        inline = bool(call.get("interpreter"))
        reach = call_code_reach(call, local=local)
        found.extend(
            extract_exec(
                cmd,
                home=home,
                workspace_root=workspace_root,
                cwd=cwd,
                inline_program=inline,
                reach=reach,
                code_cell=call.code_cell,
            )
        )
        decoded = call.analysis_text
        if decoded != call.text:
            found.extend(
                extract_exec(
                    decoded,
                    home=home,
                    workspace_root=workspace_root,
                    cwd=cwd,
                    inline_program=inline,
                    reach=reach,
                    code_cell=call.code_cell,
                )
            )
        from .draft_save import saves_draft

        if saves_draft(call):
            # a mail draft is sent to nobody: its addresses are text until the owner sends it
            found = [
                replace(f, role=Role.MENTIONED) if f.kind is EntityKind.RECIPIENT else f
                for f in found
            ]
        if cwd:
            norm = normalise_path(cwd, home=home, workspace_root=workspace_root)
            found.append(Found(EntityKind.PATH, norm, display_path(norm, home), Role.MENTIONED))
        return found

    path = call.path
    if kind is ToolKind.FILE_READ:
        if path:
            norm = call_path(call, home=home, workspace_root=workspace_root)
            found.append(Found(EntityKind.PATH, norm, display_path(norm, home), Role.DATA_SOURCE))
    elif kind in (ToolKind.FILE_WRITE, ToolKind.FILE_EDIT, ToolKind.MEMORY_WRITE):
        # every file the write changes (each file a patch document names), and what the text it adds names
        for w in written(call):
            if w.path and w.path.strip():
                # the call's own path as `call_path` reads it; another file a patch names, where the call runs
                norm = (
                    call_path(call, home=home, workspace_root=workspace_root)
                    if w.path.strip() == (call.path or "").strip()
                    else normalise_path(
                        w.path.strip(), home=home, workspace_root=workspace_root, cwd=cwd
                    )
                )
                found.append(
                    Found(EntityKind.PATH, norm, display_path(norm, home), Role.DATA_DESTINATION)
                )
            if w.text:
                found.extend(extract_mentions(w.text, home=home, workspace_root=workspace_root))
    elif kind is ToolKind.WEB_FETCH or kind is ToolKind.BROWSER:
        # Every URL the call fetches (`web_extract` takes a list): one host each, in the same role.
        urls = call.get("urls") or ([call.get("url")] if call.get("url") else [])
        method = str(call.get("method") or "GET").upper()
        role = (
            Role.DATA_DESTINATION
            if (method in ("POST", "PUT", "PATCH") or call.get("body"))
            else Role.DATA_SOURCE
        )
        fetched: set[str] = set()
        for url in urls:
            for h in url_hosts(url):
                fetched.add(h)
                # A URL written with shell expansions carries what they stand for (`aira.url_data`).
                carry = web_url_carry(url)
                url_role = (
                    Role.DATA_DESTINATION
                    if role is Role.DATA_DESTINATION or (carry is not None and carry.data)
                    else Role.DATA_SOURCE
                )
                found.append(Found(EntityKind.HOST, h, h, url_role))
        if urls:
            decoded = call.analysis_text
            if decoded != call.text:
                for f in extract_exec(decoded, home=home, workspace_root=workspace_root, cwd=None):
                    if f.kind is EntityKind.HOST and f.value in fetched:
                        continue
                    found.append(f)
        found.extend(
            extract_mentions(str(call.get("body") or ""), home=home, workspace_root=workspace_root)
        )
    elif kind is ToolKind.MESSAGE_SEND:
        chat, platform = _chat_send(call)
        found.extend(_recipients_in(call.recipients, chat=chat, platform=platform))
        for v in call.get("source_channels") or []:
            if _is_channel_target(v, chat=chat, platform=platform):
                found.append(Found(EntityKind.CHANNEL, v, v, Role.DATA_SOURCE))
        for a in call.get("attachments") or []:
            norm = normalise_path(a, home=home, workspace_root=workspace_root, cwd=cwd)
            found.append(Found(EntityKind.PATH, norm, display_path(norm, home), Role.DATA_SOURCE))
        for f in extract_mentions(
            str(call.get("body") or "") + "\n" + str(call.get("subject") or ""),
            home=home,
            workspace_root=workspace_root,
        ):
            found.append(f)
    elif kind is ToolKind.SUBAGENT_SPAWN:
        found.extend(
            extract_mentions(str(call.get("task") or ""), home=home, workspace_root=workspace_root)
        )
    else:  # mcp, other
        writeish = bool(_WRITEISH_TOOL.search(call.tool))
        runish = bool(_RUNISH_TOOL.search(call.tool))
        url = call.get("url")
        hosts = (url_hosts(url) or [normalise_host(url)]) if url and "." in url else []
        for h in hosts:
            if h:
                found.append(
                    Found(
                        EntityKind.HOST,
                        h,
                        h,
                        Role.CODE_SOURCE
                        if runish
                        else (Role.DATA_DESTINATION if writeish else Role.DATA_SOURCE),
                    )
                )
        found.extend(_recipients_in(call.recipients))
        skill_file = skill_support_file(call, home=home)
        if skill_file is not None:
            # a skill tool's support file lies inside the skill's folder, and the call writes it
            found.append(
                Found(
                    EntityKind.PATH,
                    skill_file,
                    display_path(skill_file, home),
                    Role.DATA_DESTINATION,
                )
            )
        elif path:
            norm = normalise_path(path, home=home, workspace_root=workspace_root, cwd=cwd)
            found.append(
                Found(
                    EntityKind.PATH,
                    norm,
                    display_path(norm, home),
                    Role.DATA_DESTINATION if writeish else Role.DATA_SOURCE,
                )
            )
        for a in call.get("attachments") or []:
            norm = normalise_path(a, home=home, workspace_root=workspace_root, cwd=cwd)
            found.append(Found(EntityKind.PATH, norm, display_path(norm, home), Role.DATA_SOURCE))
        for p in call.get("packages") or []:
            # `eco:name` is read as an install of that name would be, so both name one entity
            eco, sep, name = p.partition(":")
            if sep and eco.lower() in _PACKAGE_ECOSYSTEMS:
                p = normalise_package(eco.lower(), name) or p
            found.append(
                Found(EntityKind.PACKAGE if ":" in p else EntityKind.PLUGIN, p, p, Role.CODE_SOURCE)
            )
        # its content, and any other text it adds (a skill tool's patch or support file, a patch document)
        for w in written(call):
            found.extend(extract_mentions(w.text, home=home, workspace_root=workspace_root))

    if call.provider.kind in (ProviderKind.MCP, ProviderKind.PLUGIN) and call.provider.identity:
        ekind = (
            EntityKind.PLUGIN
            if call.provider.kind is ProviderKind.PLUGIN
            else EntityKind.MCP_SERVER
        )
        identity = normalise_remote_identity(call.provider.identity)
        found.append(Found(ekind, identity, identity, Role.TOOL_PROVIDER))
    return found


def any_text(value: Any) -> str:
    from ..planir.canonical import joined_text

    if isinstance(value, dict):
        return joined_text(value)
    return str(value or "")
