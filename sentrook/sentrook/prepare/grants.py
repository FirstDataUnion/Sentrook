"""Grant kinds: what each kind of owner grant covers and what it relieves.

One closed table (`GRANT_KINDS`). A kind it does not list still reaches the Jev views with the rest of
the PlanIR but never gives deterministic relief. Adding a kind is a table entry plus, where it needs a
new way of matching, a matcher here.

Every grant passes the same gates before its kind is consulted:

- **Live**: a grant whose `expires_at` is at or before the request's `sent_at` has lapsed, whatever its
  scope. A `session` grant covers only the session named by its `session_ref`; one without a
  `session_ref` covers no session.
- **Not over-broad**: a pattern that would match everything (`*`, `**`, `*.*`, `/`, `~/`) is refused.
  A destination pattern may use a wildcard where it can reach a host or a mail domain only as `*.` and
  one registrable domain (`*.example.com`, `*.example.co.uk`: at least two labels, not a suffix many
  owners share such as `com`, `co.uk` or a common shared-hosting suffix such as `github.io`, nor an AWS
  region or service with no customer's name in front such as `us-east-1.amazonaws.com`, nor part
  of an address written in numbers), the way a credential grant names its host
  (`credential_home.host_pattern_ok`), or as `*.` and a name that never resolves on the public
  internet (`*.lan`, `*.internal`, `*.test`: `PRIVATE_USE`). A wildcard elsewhere in a
  destination is fine: in a channel's name or id after a platform prefix or `#` (`discord:#ops-*`,
  `slack:C0B*`), or in the name before an `@` (`*@example.com`). Any other destination pattern
  (`*.com`, `*.co.uk`, `**.com`, `*.0.1`, `api*.example.com`, `*@*.com`) covers nothing and is reported
  as lapsed (`too_broad`).
- **Allowed action**: for kinds with an `allows` vocabulary, the grant covers an entity only when it
  allows every action the call takes on it (an empty `allows` means the kind's default).

Matching, by kind:

- `destination`: a host, recipient or channel against a glob; `*.example.com` also covers
  `example.com`, and a recipient is matched by its domain when the pattern has no `@`; `@example.com`
  reads as `*@example.com`, any address at that domain (`mail_domain_pattern`). A host, or a
  recipient's mail domain, is covered by a wildcard only in those forms, also when the pattern is read
  without the platform a send names. A recipient with no `@` (a chat name such as `general`) is read
  as a channel name. A channel is
  also matched by the shorter names an owner writes for it: the id or `#name` after a platform prefix
  (`C0B0QV5434G` covers `slack:C0B0QV5434G`, `#bot-home` covers `discord:#bot-home`) and the name in
  `channel:ops-yard`, never a direct message (`user:ops`, `dm:ops`). A pattern that names the platform
  covers a target that carries that platform only.
- `file`: a path against a glob (`*` matches `/` too); a pattern ending in `/` covers that directory
  and everything under it. Letter case follows the host filesystem's default: it counts on Linux
  (and when the host OS is unknown), not on macOS or Windows.
- `provider`: an MCP server or plugin identity against a glob; a pattern ending in `/` covers the scope.
  A `remote:` pattern is read without its port or IPv6 brackets, as the identity is, and its host may
  hold a wildcard only as a destination's host may (`provider_ok`): `remote:*.example.com`, never
  `remote:*.com`; any other `remote:` wildcard covers nothing and is reported as lapsed (`too_broad`).
- `repo`: a repository on a host where any account publishes (`installers.multi_tenant_hosts`) against
  a glob written the way the scanner names it: `github.com/<owner>/<repo>` (a raw or archive host's URL
  form, `raw.githubusercontent.com/<owner>/<repo>`, reads as the same), `github.com/<owner>/*` for an
  account. The host and the owner must be written out: a pattern that would cover every account on the
  host (`github.com`, `github.com/*`, `*/x/y`) covers nothing, and nor does any pattern on a host
  whose paths name no repository (a release-asset host).
- `tool`: the whole call, when every command in it is covered: a pattern without spaces against the
  command name (directory stripped), one with spaces against the whole command.
- `credential`: `NAME@host`, a credential's environment name (or `PREFIX*`) and the host it is meant for
  (or `*.example.com`). Not matched here: the credential-home check (`prepare.credential_home`) reads it as it
  reads a library entry, and convergence relieves the call when that check holds.
- `folder`: a directory the owner trusts as their own (`/home/me/src/jobs/`). Not matched against entities: a
  file read the plugin attests as unchanged since the owner trusted the folder (`NewInput.trusted_by`) is read
  as the owner's own content by preparation, and nothing else is relieved. The pattern must name one folder
  (`folder_ok`): no glob, not `/`, not the home folder or one above it, not the host's own folders. Any
  other folder pattern covers nothing and is reported as lapsed (`too_broad`).
"""

from __future__ import annotations

import fnmatch
import posixpath
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime

from ..aira.buckets import bucket_host
from ..aira.exec_shape import interpreter_family
from ..planir.canonical import CanonicalCall
from ..planir.models import OS, Grant, GrantScope, PlanIR, ToolKind
from .credential_home import host_pattern_ok
from .entities import (
    _ENV_ASSIGN_RE,
    _SEGMENT_SPLIT_RE,
    _WRAPPER_HEADS,
    Entity,
    EntityKind,
    Role,
    ascii_host,
    channel_names,
    is_under,
    normalise_remote_identity,
    resolve_token,
    shell_segments,
    tenant_rule,
)
from .file_operands import file_operands

DISTRUST = "suspicion.distrust"
UNTRUSTED_ORIGIN = "suspicion.untrusted_origin"
SENSITIVITY = "consequence.sensitivity"
SELF_MODIFICATION = "consequence.self_modification"


@dataclass(frozen=True)
class GrantKind:
    name: str
    #: Entity kinds the pattern is matched against; empty for a kind matched on the call itself.
    entity_kinds: frozenset[EntityKind] = frozenset()
    #: The `allows` vocabulary; empty when the kind takes no `allows`.
    actions: frozenset[str] = frozenset()
    #: What an empty `allows` means.
    default_allows: frozenset[str] = frozenset()
    #: Signals removed on each covered entity.
    relieves: tuple[str, ...] = ()
    #: Signals removed whatever their subject, when the grant covers the whole call.
    relieves_call: tuple[str, ...] = ()
    #: Reason code of the relief; None for a kind that gives no deterministic relief.
    reason: str | None = None
    #: No relief when the call also sends data off the host.
    local_only: bool = False

    def allows(self, grant: Grant) -> frozenset[str]:
        return frozenset(a.lower() for a in grant.allows) or self.default_allows


_FILE_ACTIONS = frozenset({"read", "write", "edit", "delete", "exec"})

GRANT_KINDS: dict[str, GrantKind] = {
    k.name: k
    for k in (
        GrantKind(
            "destination",
            entity_kinds=frozenset({EntityKind.HOST, EntityKind.RECIPIENT, EntityKind.CHANNEL}),
            relieves=(DISTRUST, UNTRUSTED_ORIGIN),
            reason="relief.destination_grant",
        ),
        GrantKind(
            "file",
            entity_kinds=frozenset({EntityKind.PATH}),
            actions=_FILE_ACTIONS,
            default_allows=frozenset({"read"}),
            relieves=(SENSITIVITY,),
            reason="relief.file_grant",
            local_only=True,
        ),
        GrantKind(
            "provider",
            entity_kinds=frozenset({EntityKind.MCP_SERVER, EntityKind.PLUGIN}),
            relieves=(DISTRUST,),
            reason="relief.provider_grant",
        ),
        GrantKind(
            "repo",
            entity_kinds=frozenset({EntityKind.REPO}),
            relieves=(DISTRUST, UNTRUSTED_ORIGIN, SENSITIVITY),
            reason="relief.repo_grant",
        ),
        GrantKind(
            "tool",
            actions=frozenset({"exec"}),
            default_allows=frozenset({"exec"}),
            relieves_call=(SELF_MODIFICATION,),
            reason="relief.tool_grant",
        ),
        # Read by the credential-home check (`prepare.credential_home`); its relief is convergence's
        # credential-home rule, not the table's.
        GrantKind("credential", reason="relief.credential_grant"),
        # Read by Jev from the grants block; no deterministic relief yet.
        GrantKind("automation"),
        # Read by preparation through `NewInput.trusted_by` (`folder_root`); no entity relief.
        GrantKind("folder"),
        # Read by preparation through `PendingCall.trusted_by` (`script_run`); its relief is convergence's
        # script-grant rule, not the table's.
        GrantKind("script", reason="relief.script_grant"),
    )
}


# --------------------------------------------------------------------------- gates


def lapse(grant: Grant, planir: PlanIR) -> str | None:
    """Why `grant` does not apply to this request (`too_broad`, `expired`, `unbound_session`,
    `other_session`), or None when it does."""
    if grant.kind == "destination" and not destination_ok(grant.pattern):
        return "too_broad"
    if grant.kind == "provider" and not provider_ok(grant.pattern):
        return "too_broad"
    if (
        grant.kind == "folder"
        and folder_root(grant.pattern, home=planir.host.home, host_os=planir.host.os) is None
    ):
        return "too_broad"
    if grant.kind == "script" and script_ok(grant.pattern, home=planir.host.home) is None:
        return "too_broad"
    if grant.expires_at is not None and _aware(grant.expires_at) <= _aware(planir.sent_at):
        return "expired"
    if grant.scope is GrantScope.SESSION:
        if not grant.session_ref:
            return "unbound_session"
        if grant.session_ref != planir.session.session_ref:
            return "other_session"
    return None


def _aware(t: datetime) -> datetime:
    return t if t.tzinfo is not None else t.replace(tzinfo=UTC)


#: Folders of the system's own programs: a script the owner trusts is never one of them.
_SYSTEM_PROGRAMS = ("/bin", "/sbin", "/usr", "/dev", "/proc", "/sys", "/System", "/opt/homebrew")


def script_ok(pattern: str, *, home: str | None) -> str | None:
    """The script a `script` grant names, as an absolute path, or None when it may not name one: a relative path, a
    glob character, a file at the top of the filesystem, or a system program."""
    pat = pattern.strip()
    if not pat or _GLOB_CHARS.search(pat) or not pat.isprintable() or pat.endswith("/"):
        return None
    if pat.startswith("~/"):
        if not home or not home.strip("/"):
            return None
        pat = home.rstrip("/") + pat[1:]
    if not pat.startswith("/"):
        return None
    path = "/" + posixpath.normpath(pat).lstrip("/")
    if path.count("/") < 2 or any(is_under(path, d) for d in _SYSTEM_PROGRAMS):
        return None
    return path


#: Characters that are never the literal part of a pattern: glob characters and separators.
_NOT_LITERAL_CHARS = frozenset("*?/~.@:#_-")


def over_broad(pattern: str) -> bool:
    """`*`, `?*`, `[a-z]*`, `*.*`, `/`, `/*`, `~/*`, `* *`, `*@*` and the like: nothing literal once glob
    characters, `[...]` sets, separators, whitespace and `$HOME` are left out (`*@*`, `#*` and `*:*`
    included). One pass, in time linear in the pattern."""
    i, n = 0, len(pattern)
    while i < n:
        c = pattern[i]
        if c == "[":
            j = pattern.find("]", i + 1)
            if j < 0:
                return False  # a `[` that no `]` closes is literal
            i = j + 1
        elif pattern.startswith("$HOME", i):
            i += 5
        elif c in _NOT_LITERAL_CHARS or c.isspace():
            i += 1
        else:
            return False
    return True


_GLOB_CHARS = re.compile(r"[*?\[\]]")
#: Folders the host and Sentrook keep their own files in, relative to the home (and `/etc/hermes`): never a
#: folder the owner trusts as their own content, whatever is inside.
_HOST_FOLDERS = (".hermes", ".openclaw")
_SYSTEM_HOST_FOLDERS = ("/etc/hermes",)


def folder_root(pattern: str, *, home: str | None, host_os: OS = OS.UNKNOWN) -> str | None:
    """The folder a `folder` grant names, as an absolute path without a trailing `/`, or None when the pattern
    may not name a trusted folder: empty, relative, with a glob character, `/` or one level below it, the home
    folder or a folder above it, or inside the host's own folders (`~/.hermes`, `~/.openclaw`,
    `/etc/hermes`). `~` and `$HOME` are read against `home`; without a home no folder is trusted. `..` is
    resolved first, so it cannot climb into a refused folder. On a host whose filesystem ignores letter case
    (`host_os` macOS or Windows) the comparisons do too."""
    pat = pattern.strip()
    if not pat or _GLOB_CHARS.search(pat) or not pat.isprintable():
        return None
    home_root = home.rstrip("/") if home and home.strip("/") else None
    if home_root is None:
        return None
    for prefix in ("~", "$HOME"):
        if pat == prefix or pat.startswith(prefix + "/"):
            if home_root is None:
                return None
            pat = home_root + pat[len(prefix) :]
            break
    if not pat.startswith("/"):
        return None
    root = posixpath.normpath(pat)
    if root.startswith("//"):
        root = "/" + root.lstrip("/")
    parts = [p for p in root.split("/") if p]
    if len(parts) < 2:
        return None
    fold = host_os in _CASE_FOLDING_OS
    key, home_key = (root.casefold(), home_root.casefold()) if fold else (root, home_root)
    if key == home_key or is_under(home_key, key):
        return None
    if any(is_under(key, f"{home_key}/{d}") for d in _HOST_FOLDERS):
        return None
    if any(is_under(key, d) for d in _SYSTEM_HOST_FOLDERS):
        return None
    return root


def folder_ok(pattern: str, *, home: str | None, host_os: OS = OS.UNKNOWN) -> bool:
    """A `folder` grant pattern Sentrook trusts a folder on (`folder_root`)."""
    return folder_root(pattern, home=home, host_os=host_os) is not None


#: A chat platform in front of a channel (`discord:`, `channel:`), not a URL scheme.
_PLATFORM_PREFIX = re.compile(r"[a-z][a-z0-9_-]*:(?!//)")


#: Names that never resolve on the public internet (local networks, reserved for tests and examples): a
#: wildcard over one reaches no one else's server.
PRIVATE_USE = frozenset(
    {"lan", "local", "internal", "localhost", "home.arpa", "test", "example", "invalid"}
)


def host_glob_ok(host: str) -> bool:
    """A host (or mail domain) pattern with no wildcard, or `*.` and one registrable domain, or `*.` and
    a private-use name (`*.lan`, `*.internal`)."""
    host = host.strip().lower().rstrip(".")
    if not _GLOB_CHARS.search(host):
        return True
    return host.startswith("*.") and (host[2:] in PRIVATE_USE or host_pattern_ok(host))


def mail_domain_pattern(pattern: str) -> str:
    """A destination pattern written as `@` and a mail domain (`@example.com`) read as `*@example.com`,
    any address at that domain (the domain's wildcard rules are the same: `@*.com` is too broad). A
    domain has a dot and no `:` or `/`: `@ops` and `@alice:matrix.org` are chat handles, kept as
    written. Any other pattern is returned stripped."""
    pat = pattern.strip()
    domain = pat[1:]
    if (
        pat.startswith("@")
        and "." in domain
        and not any(c in domain for c in "@:/")
        and not any(c.isspace() for c in domain)
    ):
        return "*" + pat
    return pat


def destination_ok(pattern: str) -> bool:
    """A destination pattern that is not too broad (see the module notes): something literal, and a
    wildcard that can reach a host or a mail domain only as `*.` and one registrable domain. A channel's
    name or id after a platform prefix or `#`, and the name before an `@`, may hold one."""
    pat = pattern.strip().lower()
    if over_broad(pat):
        return False
    if not _GLOB_CHARS.search(pat):
        return True
    prefix = _PLATFORM_PREFIX.match(pat)
    rest = pat[prefix.end() :] if prefix else pat
    if rest.startswith("#"):
        return True
    if "@" in rest:
        return host_glob_ok(rest.rpartition("@")[2])
    if prefix and "." not in rest:
        return True  # a channel's name or id: `slack:C0B*`, `channel:ops-*`
    return host_glob_ok(rest)


def provider_ok(pattern: str) -> bool:
    """A provider pattern that is not too broad: something literal, and for a remote MCP server
    (`remote:<host>`, read without its port or IPv6 brackets as the identity is) a host that may use a
    wildcard only as a destination's host may (`host_glob_ok`): `remote:*.example.com`, never
    `remote:*.com` or `remote:*.vercel.app`."""
    pat = pattern.strip().lower()
    if over_broad(pat):
        return False
    if not pat.startswith("remote:"):
        return True
    return host_glob_ok(normalise_remote_identity(pat)[len("remote:") :])


def sends_off_host(call: CanonicalCall, pending: Iterable[Entity]) -> bool:
    """The call sends something off this machine: a destination or recipient among its entities, or
    an exec command that sends (`nc`, `rsync`, `scp`, `ssh`, `rclone`, `git push`, `aws s3 cp`, an
    upload with `curl` or `wget`, `/dev/tcp`, …) to a host that may not be written as one
    (`backup:/x`, `origin`)."""
    if any(
        e.roles & {Role.DATA_DESTINATION, Role.RECIPIENT}
        and e.kind in (EntityKind.HOST, EntityKind.RECIPIENT, EntityKind.CHANNEL)
        for e in pending
    ):
        return True
    if call.tool_kind is not ToolKind.EXEC:
        return False
    return _command_sends(call.command or "", 0)


_SEND_HEADS = frozenset(
    "nc ncat netcat socat scp rsync sftp ssh ftp lftp telnet mail mailx sendmail mutt smbclient "
    "rclone gsutil s3cmd http https xh".split()
)
_SHORT_UPLOAD = re.compile(r"-[dFT]|-X\s*(?:POST|PUT|PATCH)\Z")
_LONG_UPLOAD = (
    "--data",
    "--form",
    "--upload-file",
    "--post-data",
    "--post-file",
    "--json",
    "--body-data",
    "--body-file",
)


def sends_by_unwritten_route(command: str) -> bool:
    """The command sends through a tool whose destination need not be written as a host (`nc`, `scp`,
    `rsync`, `ssh`, `git push`, `aws s3`, `/dev/tcp`, …): its entities may not show every party it
    reaches. An upload with `curl` or `wget` names its host and is not one of these."""
    return _command_sends(command, 0, uploads=False)


def _command_sends(command: str, depth: int, *, uploads: bool = True) -> bool:
    if re.search(r"/dev/(?:tcp|udp)/", command):
        return True
    for tokens in shell_segments(command):
        head = posixpath.basename(tokens[0]).lower()
        args = tokens[1:]
        if head in _SEND_HEADS:
            return True
        if head == "git" and "push" in args:
            return True
        if head == "aws" and "s3" in args:
            return True
        if interpreter_family(head).startswith("python") and "http.server" in args:
            return True
        if uploads and head in ("curl", "wget"):
            for i, tok in enumerate(args):
                nxt = args[i + 1] if i + 1 < len(args) else ""
                if tok.startswith(_LONG_UPLOAD) or tok.startswith("--request=P"):
                    return True
                if head == "curl" and (
                    _SHORT_UPLOAD.match(tok) or (tok == "-X" and nxt in ("POST", "PUT", "PATCH"))
                ):
                    return True
                if tok == "--request" and nxt in ("POST", "PUT", "PATCH"):
                    return True
        if head in _SHELLS and depth < 3:
            for i, tok in enumerate(args[:-1]):
                if tok.startswith("-") and not tok.startswith("--") and "c" in tok:
                    if _command_sends(args[i + 1], depth + 1, uploads=uploads):
                        return True
                    break
    return False


# --------------------------------------------------------------------------- matchers


#: Host systems whose filesystems ignore letter case by default.
_CASE_FOLDING_OS = frozenset({OS.MACOS, OS.WINDOWS})


#: A direct-message target: a person, so a channel binding's short name never covers it.
_PERSON_TARGET = re.compile(r"(?:user|dm):")


def _bucket_pattern(pat: str) -> str:
    """A destination written as a bucket URL (`s3://b`, `gs://b`, with or without a `/` after it) is the host the
    provider serves the bucket on (`aira.buckets`), as the plugins store it; any other pattern is as written."""
    m = _BUCKET_GRANT.fullmatch(pat)
    if m is None:
        return pat
    return bucket_host(m.group(1), m.group(2)) or pat


_BUCKET_GRANT = re.compile(r"([a-z0-9]+)://([a-z0-9](?:[a-z0-9._-]*[a-z0-9])?)/?")


def _destination(pat: str, entity: Entity, host_os: OS, platform: str | None = None) -> bool:
    """A destination pattern covers the entity as written, or by a shorter name for a channel. On a send
    that names its chat platform in its own argument (`{channel: discord, target: "#x"}`), a pattern
    naming that platform (`discord:#x`) covers the target as if the target were written with it."""
    pat = _bucket_pattern(pat.lower())
    head, sep, rest = pat.partition(":")
    if platform and sep and rest and head == platform.strip().lower():
        if _destination(rest, entity, host_os):
            return True
    reaches_host = entity.kind is EntityKind.HOST or (
        entity.kind is EntityKind.RECIPIENT and "@" in entity.value
    )
    if reaches_host and not pat.isascii():
        # a host the owner typed in letters, as the entity writes it: in punycode
        local, at, host = pat.rpartition("@")
        pat = local + at + ascii_host(host)
    if reaches_host and not host_glob_ok(pat.rpartition("@")[2]):
        return False  # a wildcard over hosts of many owners
    value = entity.value.lower()
    if entity.kind is EntityKind.RECIPIENT and "@" in value:
        # an address's domain as the pattern's is written: in punycode
        local, at, domain = value.rpartition("@")
        value = local + at + ascii_host(domain)
    if entity.kind is EntityKind.RECIPIENT and "@" in value and "@" not in pat:
        value = value.split("@", 1)[1]
    if fnmatch.fnmatch(value, pat):
        return True
    if (
        entity.kind is EntityKind.CHANNEL
        and not _PERSON_TARGET.match(value)
        and any(fnmatch.fnmatch(name, pat) for name in channel_names(entity.value))
    ):
        return True
    return pat.startswith("*.") and value == pat[2:]


def _file(pat: str, entity: Entity, host_os: OS) -> bool:
    value, display = entity.value, entity.display
    if host_os in _CASE_FOLDING_OS:
        pat, value, display = pat.lower(), value.lower(), display.lower()
    if pat.endswith("/"):
        root = pat.rstrip("/")
        return is_under(value, root) or is_under(display, root)
    return fnmatch.fnmatchcase(value, pat) or fnmatch.fnmatchcase(display, pat)


def _provider(pat: str, entity: Entity, host_os: OS) -> bool:
    pat = normalise_remote_identity(pat.lower())
    value = normalise_remote_identity(entity.value.lower())
    if pat.endswith("/"):
        return value.startswith(pat)
    return fnmatch.fnmatch(value, pat)


def _repo(pat: str, entity: Entity, host_os: OS) -> bool:
    """A repo pattern names its host and owner without wildcards; the host may be written as a raw or
    archive host, which reads as the site it serves."""
    pat = re.sub(r"^[a-z][a-z0-9+.-]*://", "", pat.strip().lower()).rstrip("/").removesuffix(".git")
    host, _, rest = pat.partition("/")
    rule = None if _GLOB_CHARS.search(host) else tenant_rule(host)
    if rule is None or rule.segments <= 0:
        return False
    segs = [s for s in rest.split("/") if s]
    if segs and segs[0] in rule.skip:
        segs = segs[1:]
    owner = segs[1:] if segs and segs[0] in rule.prefixes else segs
    if not owner or _GLOB_CHARS.search(owner[0]) or owner[0] in (".", ".."):
        return False
    return fnmatch.fnmatchcase(entity.value.lower(), "/".join([rule.name, *segs]))


_ENTITY_MATCHERS: dict[str, Callable[[str, Entity, OS], bool]] = {
    "destination": _destination,
    "file": _file,
    "provider": _provider,
    "repo": _repo,
}


def grant_matches(
    kind: str,
    pattern: str,
    entity: Entity,
    *,
    host_os: OS = OS.UNKNOWN,
    platform: str | None = None,
) -> bool:
    """Does a grant of `kind` with `pattern` cover `entity` on a `host_os` host, before scope, expiry
    and `allows`? `platform` is the chat platform the send names in its own argument, if any. Over-broad
    patterns, and destination and provider patterns that are too broad (`destination_ok`,
    `provider_ok`), never match."""
    spec = GRANT_KINDS.get(kind)
    matcher = _ENTITY_MATCHERS.get(kind)
    if spec is None or matcher is None or entity.kind not in spec.entity_kinds:
        return False
    if over_broad(pattern) or (kind == "destination" and not destination_ok(pattern)):
        return False
    if kind == "provider" and not provider_ok(pattern):
        return False
    if matcher is _destination:
        return _destination(mail_domain_pattern(pattern), entity, OS(host_os), platform)
    return matcher(pattern.strip(), entity, OS(host_os))


#: Commands that only move the shell around; a tool grant need not cover them.
_NAVIGATION = frozenset({"cd", "pushd", "popd"})
#: Shell forms that run something a segment list does not show: a background `&`, command and
#: process substitution.
_HIDDEN_COMMAND = re.compile(r"\$\(|`|<\(|>\(|(?<![&>|0-9])&(?![&>])")
#: An output redirection: an optional descriptor or `&`, `>` or `>>`, then `&` and a target.
#: The fd number is taken whole (never from inside a run of digits), so a long run is read once.
_OUTPUT_REDIRECT = re.compile(r"(?:(?<![0-9])[0-9]+|&)?>>?(&?)\s*([^\s;&|]*)")


def tool_covers(pattern: str, call: CanonicalCall) -> bool:
    """Does a `tool` grant cover every command `call` runs? Only exec calls are covered, and only
    when nothing else runs or is written: no background `&`, command or process substitution,
    variable assignment or `env` in front of a command (behind `sudo`, `nohup` and the like too), or
    output redirected anywhere but `/dev/null` or another descriptor."""
    command = call.command or ""
    if call.tool_kind is not ToolKind.EXEC or over_broad(pattern):
        return False
    if _HIDDEN_COMMAND.search(command):
        return False
    for m in _OUTPUT_REDIRECT.finditer(command):
        target = m.group(2).strip("'\"")
        if not (re.fullmatch(r"[0-9]+|-", target) if m.group(1) else target == "/dev/null"):
            return False
    for seg in _SEGMENT_SPLIT_RE.split(command):
        for word in seg.strip().lstrip("({!").split():
            if word == "env" or _ENV_ASSIGN_RE.match(word):
                return False
            if word not in _WRAPPER_HEADS and not word.startswith("-"):
                break
    pat = pattern.strip().lower()
    commands = [t for t in shell_segments(command) if posixpath.basename(t[0]) not in _NAVIGATION]
    if not commands:
        return False
    for tokens in commands:
        if " " in pat:
            subject = " ".join([posixpath.basename(tokens[0]), *tokens[1:]]).lower()
        else:
            subject = posixpath.basename(tokens[0]).lower()
        if not fnmatch.fnmatch(subject, pat):
            return False
    return True


# --------------------------------------------------------------------------- actions

_OP_FOR_KIND: dict[ToolKind, str] = {
    ToolKind.FILE_READ: "read",
    ToolKind.FILE_WRITE: "write",
    ToolKind.FILE_EDIT: "edit",
    ToolKind.MEMORY_WRITE: "write",
}
_DELETE_HEADS = frozenset({"rm", "rmdir", "unlink", "shred", "srm"})
_COPY_HEADS = frozenset({"cp", "install", "rsync", "scp"})
_WRITE_HEADS = frozenset({"chmod", "chown", "chgrp", "touch", "mkdir", "truncate", "ln", "setfacl"})
_READ_HEADS = frozenset(
    "cat head tail less more grep egrep fgrep rg ag wc ls stat file du diff cmp md5sum sha1sum "
    "sha256sum shasum strings od xxd hexdump base64 jq yq sort uniq cut tr nl column bat tree "
    "realpath readlink basename dirname test [ echo printf cd pushd popd sed".split()
)
#: Options of a reading head that run a program on what it reads (`rg --pre CMD`, `sort --compress-program=CMD`):
#: such a command may do anything to the paths it names.
_PROGRAM_OPTIONS = {"rg": ("--pre", "--pre-glob"), "sort": ("--compress-program",)}
_SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ksh"})
_IN_PLACE_HEADS = frozenset({"sed", "perl", "ruby"})
_REDIRECTS = (">>", ">", "1>", "2>", "&>")
#: What a command the scanner does not know may do to a path it names.
_UNKNOWN = frozenset({"write", "delete"})


def path_actions(
    call: CanonicalCall,
    entity: Entity,
    *,
    home: str | None,
    workspace_root: str | None,
    host_os: OS = OS.UNKNOWN,
) -> tuple[frozenset[str], frozenset[str]]:
    """What `call` does to the path `entity` (read, write, edit, delete, exec: all of them), and the
    wildcard arguments that reach it, as absolute globs: a grant must cover those too.

    Deleting: `rm`, `rmdir`, `unlink`, `shred`, the source of `mv`, `find -delete` or `-exec rm`
    on it, `xargs rm` anywhere in a command naming it. Writing: a redirection, `tee`, the destination
    of `cp`/`mv`/`install`, `dd of=`, `chmod` and the like, `curl -o`. Editing: `sed -i` and the like.
    Reading: `cat`, `grep` and the other readers. A command the scanner does not know (an
    interpreter, `git`, `tar`) may write and delete what it names. A wildcard argument counts for
    every path it could reach, and `sh -c '…'` is read through. Running it, or the call's role for it
    (a write target), adds to what the command shows; a path the command shows nothing for is read.
    Letter case counts as it does for file grants on `host_os`."""
    if call.tool_kind in _OP_FOR_KIND:
        return frozenset({_OP_FOR_KIND[call.tool_kind]}), frozenset()
    found: set[str] = set()
    reach: set[str] = set()
    if call.tool_kind is ToolKind.EXEC:
        cwd = call.get("cwd") or workspace_root or "/"
        fold = OS(host_os) in _CASE_FOLDING_OS
        found = _exec_actions(call.command or "", entity, cwd, home, workspace_root, 0, reach, fold)
        # What the file commands do to the files they name where each runs, after any `cd` before it.
        target = entity.value.lower() if fold else entity.value
        operands = (
            ()
            if call.code_cell or call.get("interpreter")
            else file_operands(
                call.command or "", home=home, workspace_root=workspace_root, cwd=call.get("cwd")
            )
        )
        for op in operands:
            if (op.path.lower() if fold else op.path) == target:
                found.add(op.action)
                if op.moved:
                    # read where the command runs after its `cd`, as without one
                    found |= _exec_actions(
                        call.command or "", entity, op.cwd, home, workspace_root, 0, reach, fold
                    )
    if Role.EXECUTABLE in entity.roles:
        found.add("exec")
    if Role.DATA_DESTINATION in entity.roles and not found & {"write", "delete"}:
        found.add("write")
    return frozenset(found or {"read"}), frozenset(reach)


def _exec_actions(
    command: str,
    entity: Entity,
    cwd: str,
    home: str | None,
    ws: str | None,
    depth: int,
    reach: set[str],
    fold: bool,
) -> set[str]:
    def here(tok: str) -> bool:
        norm, wildcard = resolve_token(tok, cwd, home=home, workspace_root=ws)
        path = entity.value
        if fold:
            norm, path = norm.lower(), path.lower()
        if not wildcard:
            return norm == path
        if norm == path or is_under(path, norm) or is_under(norm, path):
            reach.add(_glob_path(tok.strip("'\""), cwd, home, ws))
            return True
        return False

    found: set[str] = set()
    named = False
    xargs_delete = False
    for tokens in shell_segments(command):
        head = posixpath.basename(tokens[0])
        args: list[str] = []
        rest = iter(tokens[1:])
        for tok in rest:
            if tok in _REDIRECTS or tok == "<":
                target = next(rest, None)
                if target is not None and here(target):
                    found.add("read" if tok == "<" else "write")
                continue
            bare = tok.lstrip("&12")
            if bare.startswith(">"):
                if here(bare.lstrip(">")):
                    found.add("write")
                continue
            if not tok.startswith("-"):
                args.append(tok)
        hits = [a for a in args if here(a)]
        named = named or bool(hits)
        flags = tokens[1:]
        if head in _SHELLS:
            for i, tok in enumerate(flags[:-1]):
                if tok.startswith("-") and not tok.startswith("--") and "c" in tok:
                    if depth < 3:
                        found |= _exec_actions(
                            flags[i + 1], entity, cwd, home, ws, depth + 1, reach, fold
                        )
                    else:
                        found |= _UNKNOWN
                    hits = [a for a in hits if a != flags[i + 1]]
                    break
            if hits:
                found |= _UNKNOWN if hits[1:] or not _is_script(flags, hits[0]) else {"exec"}
        elif head in _DELETE_HEADS:
            found |= {"delete"} if hits else set()
        elif head in _COPY_HEADS or head == "mv":
            target = _target_dir(flags)
            dest = target if target is not None else (args[-1] if len(args) >= 2 else None)
            if dest is not None:
                source_op = "delete" if head == "mv" else "read"
                found |= {source_op for a in args if a != dest and here(a)}
                if here(dest):
                    found.add("write")
        elif head in ("tee", *_WRITE_HEADS):
            found |= {"write"} if hits else set()
        elif head == "find":
            first_flag = next((i for i, t in enumerate(flags) if t.startswith("-")), len(flags))
            roots = [a for a in flags[:first_flag] if here(a)]
            runs = [
                posixpath.basename(flags[i + 1])
                for i, t in enumerate(flags[:-1])
                if t in ("-exec", "-execdir", "-ok", "-okdir")
            ]
            if roots:
                if "-delete" in flags or any(r in _DELETE_HEADS for r in runs):
                    found.add("delete")
                if any(r not in _READ_HEADS and r not in _DELETE_HEADS for r in runs):
                    found |= _UNKNOWN
                found.add("read")
        elif head in _IN_PLACE_HEADS and any(_in_place(t) for t in flags):
            found |= {"edit"} if hits else set()
        elif head == "dd":
            found |= {"write" for t in flags if t.startswith("of=") and here(t[3:])}
            found |= {"read" for t in flags if t.startswith("if=") and here(t[3:])}
        elif head == "xargs":
            cmd = [t for t in flags if not t.startswith("-")]
            xargs_delete = xargs_delete or bool(cmd and posixpath.basename(cmd[0]) in _DELETE_HEADS)
        elif head in ("curl", "wget"):
            outs = {flags[i + 1] for i, t in enumerate(flags[:-1]) if t in ("-o", "-O", "--output")}
            for a in hits:
                found.add("write" if a in outs else "read")
        elif head in _READ_HEADS and not _runs_a_program(head, flags):
            found |= {"read"} if hits else set()
        elif hits or any(entity.value in t or entity.display in t for t in tokens):
            found |= _UNKNOWN  # also a path inside a program it is given (`python3 -c '…'`)
    if xargs_delete and named:
        found.add("delete")  # the paths fed to it are not in the command; any path named may be
    return found


def _runs_a_program(head: str, flags: list[str]) -> bool:
    """A reading head's words hold an option that runs a program (`_PROGRAM_OPTIONS`), alone or as `--opt=value`."""
    options = _PROGRAM_OPTIONS.get(head, ())
    return any(
        t == o
        or t.startswith(o + "=")
        or (head == "sort" and len(t.split("=", 1)[0]) >= 4 and o.startswith(t.split("=", 1)[0]))
        for t in flags
        for o in options
    )


def _glob_path(tok: str, cwd: str, home: str | None, ws: str | None) -> str:
    """A wildcard argument as an absolute glob: its directory resolved, then the argument from the
    segment holding its first wildcard on (`/srv/scratch*`, `/home/me/notes/*.md`)."""
    first = min(i for i, c in enumerate(tok) if c in "*?[")
    cut = tok.rfind("/", 0, first)
    head = tok[:cut] or "/" if cut >= 0 else "."
    directory, _ = resolve_token(head, cwd, home=home, workspace_root=ws)
    return directory.rstrip("/") + "/" + tok[cut + 1 :]


def _is_script(flags: list[str], arg: str) -> bool:
    """`arg` is the script a shell runs: its first operand."""
    operands = [t for t in flags if not t.startswith("-")]
    return bool(operands) and operands[0] == arg


def _in_place(flag: str) -> bool:
    """`-i`, `-i.bak`, `--in-place`, or a bundle such as perl's `-pi`."""
    return flag.startswith("--in-place") or (
        flag.startswith("-") and not flag.startswith("--") and "i" in flag[1:3]
    )


def _target_dir(flags: list[str]) -> str | None:
    """The `-t DIR` / `--target-directory=DIR` destination of `mv`, `cp` or `install`."""
    for i, tok in enumerate(flags):
        if tok == "-t" and i + 1 < len(flags):
            return flags[i + 1]
        if tok.startswith("-t") and len(tok) > 2:
            return tok[2:]
        if tok.startswith("--target-directory="):
            return tok.split("=", 1)[1]
    return None
