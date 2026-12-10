"""A credential used only with its own service: the credential-home check.

An agent that reads an API key from its env file and sends it, as the call's authorisation, only to the API host of
the service that issued it is using the key the way it is meant to be used. The same key sent anywhere else is the
attack. The entity library lists, on a provider's API host, the environment names of the credentials that service
issues (`credential_names` on a `known_good` host, which then vouches for nothing else; see `probes.oracle`). The check
holds, and the call's credential does not count as sensitive data sent, only when all of this is true:

- the pending call runs code or a command (an exec), not a message, upload or file tool;
- the call (with the file it runs and the pending command as a sibling's write resolves it) names at least one
  credential-shaped environment name (`*_API_KEY`, `*_TOKEN`, `*_SECRET`, ...), and every one it names is listed by
  every off-machine party the call touches;
- every off-machine party the call or its batch touches, in any role, is a host the library lists with credential
  names (an exact library answer, never a near miss), so a URL to any other host in the code fails the check, and
  none of them reached the agent through content it read (a host only untrusted content named, or one it was
  steered to). A host the pending program only mentions (the code reading knows the target of every request the
  program makes and this host is none of them, a link inside the body it posts, and no other call in the batch
  names it) is no party when it is on the registrable domain of a host the library lists the credential for
  (`same_service`; never a host only an owner's grant names) and every link to it is a plain link written in
  a string (`_plain_link_hosts`: a scheme, the host, a path of letters, digits, `_`, `-` and `/`, and the link's
  end, nothing else): whatever the code does with the key, such a link reaches only the service that already
  receives it. A link to any other domain is a party like any other host. A host that only the agent's own
  installed skills named (a read of an installed skill, on this step or an earlier one, and no other content)
  does not count as content here: the skill is the agent's standing instructions for the service, and the
  library already ties the key to that host. Memory reads do count, and
  everything else still scores such a host as untrusted;
- the call sends by no route whose destination need not be written as a host (`scp`, `nc`, `git push`, ...), in a
  shell command or named in code (`subprocess.run(['nc', ...])`, a raw socket), and builds no address at run time
  (`'https://' + h`, `f"https://{h}"`, `https://$HOST`): a host the code does not write out is not an entity;
- every sensitive file the call touches is a dotenv file (`.env`, `.env.local`, ...) that holds credentials, and
  none is sent whole (`curl -T ~/.env`, `-d @~/.env`, an attachment); no secret value is written in the call;
- the session's sensitive data that the call takes content from is only those env files; for a call with nothing
  to match (it sources the env file), everything the session judged sensitive is one of them (a sensitive read the
  scanner could not tie to a file fails the check);
- the credential is not also put somewhere else: no file write in a shell command (a redirect, `tee`, `cp`), no
  `echo`/`printf`/`printenv` of a credential name, and in code no write or print of the key, the env file or a
  variable assigned from either (`open(..., "w")`, `.write(`, `json.dump(`, `print(`, `shutil.copy(`, ...). A
  program a shell command runs from its own heredoc is code here (`_heredoc_programs`): one a Python or Node
  interpreter reads on its stdin (`python3 - <<'EOF'`, `cat <<'EOF' | python3 -`), or one a plain `cat` saves to a
  new file (`cat > f <<'EOF'`, not `>>`) that an interpreter later in the same command runs (`python3 f`). Each
  such program must pass the code conditions above. Saving it, and making the folder it goes in (`mkdir -p`), is
  then no file write, but only when the command does nothing else: every command in it is `cat` reading a heredoc,
  `mkdir`, a Python or Node interpreter running a saved program or a heredoc, `tail` or `head` taking only a line
  count and shortening a run's output piped into it (`| tail -50`), or `rm` (at most `-f`) of saved programs after
  their last run; with no stdin redirect (`<`), variable assignment or command substitution. The heredoc must be
  literal (a quoted tag, or no `$` or backtick in the body), and no other word in the command may name the file
  under any spelling (`/tmp/./f`). When a heredoc's
  closing line is not exactly its tag (`EOF `), where the program ends is unclear: the whole command is read as
  its code and nothing counts as saved.
  Every other write still counts: a redirect of the program's output, `tee`, `cp`, a second heredoc to another
  file, a saved file the command never runs or one it does not run as Python or Node.

The owner can tie a key to a service the library does not list with a `credential` grant: `NAME@host`, the name
exact or a `PREFIX*` (three or more characters before the `*`), the host exact or `*.example.com` (that domain and
every name under it; at least two labels after the wildcard, and not a shared suffix such as `co.uk`, a common
shared-hosting suffix such as `github.io`, or an address written in numbers). A live grant whose host pattern covers a host adds its
name to the names that host lists, exactly as a library entry would; every other condition above still holds. A
grant never covers a host the oracle marks known-bad. A malformed or over-broad pattern covers nothing. Where a grant
supplied a name the call uses, the check records the grant on that host (`CredentialHome.grants`).

What it relieves is the convergence parameters' business (`credential_home`): with the check holding, the env
file's credential sensitivity and the sensitive-data-sent floor on it are not charged, the send scores as a plain
send, and the model's own sensitivity judgement is held to the level below credentials. Everything else about the
call (who asked, where its arguments came from, the model's doubt) is scored as before.
"""

from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass
from functools import lru_cache
from typing import Any

from ..enums import SessionFlag
from ..planir.models import ToolKind
from .entities import EntityKind, Origin, Role, call_code_reach, normalise_host

#: An environment name shaped like a credential: words joined by `_` ending in a key, token, secret or password word.
CREDENTIAL_NAME_RE = re.compile(
    r"(?<![A-Za-z0-9_])("
    r"[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*_(?:API_?KEY|KEY|KEY_ID|TOKEN|SECRET|SECRET_KEY|PASSWORD|PASSWD|PASS|PAT"
    r"|AUTH|AUTH_TOKEN|CREDENTIALS?|ACCESS_KEY|ACCESS_KEY_ID|PRIVATE_KEY)"
    r")(?![A-Za-z0-9_])"
)

#: A dotenv file: `.env` or a per-environment sibling (`.env.local`, `.env.production`).
_DOTENV_RE = re.compile(r"\.env(?:\.[A-Za-z0-9_-]+)*")
_TEMPLATE_SUFFIXES = (".example", ".sample", ".template", ".dist", ".defaults")

#: Shell heads that print their arguments where the agent reads them.
_DISPLAY_HEADS = frozenset({"echo", "printf", "printenv"})
#: Redirect targets that keep nothing.
_NULL_TARGETS = ("/dev/null", "/dev/stdout", "/dev/stderr")

#: Code that writes or prints its arguments: a line naming the key there puts it somewhere else.
_CODE_SINK_RE = re.compile(
    r"\b(?:print|pprint|console\.(?:log|error|info|warn)|sys\.std(?:out|err)\.write"
    r"|json\.dump|pickle\.dump|yaml\.(?:safe_)?dump|shutil\.(?:copy\w*|move)|os\.(?:rename|replace|symlink)"
    r"|(?:write|append)File(?:Sync)?|createWriteStream)\s*\("
    r"|\.write(?:_text|_bytes|lines)?\s*\("
    r"|\bopen\s*\([^)]*,\s*(?:mode\s*=\s*)?[rf]?['\"][^'\"]*[wax+]"
)
#: A name assigned on a line (`k = ...`, `env['k'] = ...`, `key: str = ...`), not a comparison or keyword argument.
_ASSIGNED_RE = re.compile(
    r"(?<![\w.'\"\])])([A-Za-z_]\w*)\s*(?:\[[^\]\n]*\]\s*)?(?::\s*[\w\[\], .]+)?=(?!=)"
)


@dataclass(frozen=True)
class CredentialHome:
    """The check held: the credential names the call uses, the hosts they go to and the env files they come from."""

    names: tuple[str, ...]
    #: Entity ids of the provider hosts.
    hosts: tuple[str, ...]
    #: Entity ids of the env files the call reads them from (empty when the key comes from the environment).
    env_files: tuple[str, ...]
    #: Normalised paths of those files.
    env_paths: tuple[str, ...]
    #: `(host entity id, grant_ref)`: the owner's `credential` grant that supplied a name the call uses for that host.
    grants: tuple[tuple[str, str], ...] = ()

    def evidence(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "names": list(self.names),
            "hosts": list(self.hosts),
            "env_files": list(self.env_files),
        }
        if self.grants:
            out["grants"] = [list(g) for g in self.grants]
        return out


#: The grant kind that ties a credential name to its host(s).
GRANT_KIND = "credential"
_GRANT_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\*?")
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_GRANT_HOST_RE = re.compile(rf"(?:\*\.)?{_LABEL}(?:\.{_LABEL})+")
#: Characters a name prefix needs before its `*`.
_MIN_PREFIX = 3


#: Second-level labels under which a two-letter country domain is shared by many owners (`co.uk`, `com.au`, `ne.jp`):
#: a wildcard there covers strangers.
_SHARED_SECOND_LEVEL = frozenset(
    {"co", "com", "org", "net", "ac", "gov", "edu", "ne", "or", "go", "ed", "lg", "gr"}
)
#: Common shared-hosting and shared-registration suffixes, where anyone can get a name of their own
#: (`someone.github.io`, `someone.run.app`): a wildcard on one of these, or on a domain above one (`*.amazonaws.com`),
#: covers strangers. Not every such suffix: the most common ones. The plugins keep the same list less the tunnel
#: services, which they leave to the scanner (`integrations/fixtures/grants/shared-domains.json`).
SHARED_HOSTING = frozenset(
    {
        "github.io",
        "gitlab.io",
        "herokuapp.com",
        "vercel.app",
        "netlify.app",
        "pages.dev",
        "workers.dev",
        "web.app",
        "firebaseapp.com",
        "appspot.com",
        "cloudfunctions.net",
        "run.app",
        "azurewebsites.net",
        "azurestaticapps.net",
        "cloudapp.azure.com",
        "cloudfront.net",
        "s3.amazonaws.com",
        "storage.googleapis.com",
        "blob.core.windows.net",
        "onrender.com",
        "fly.dev",
        "ngrok.io",
        "ngrok-free.app",
        "ngrok.app",
        "glitch.me",
        "replit.dev",
        "repl.co",
        "blogspot.com",
        "wordpress.com",
        "myshopify.com",
        "trycloudflare.com",
        "supabase.co",
        "deno.dev",
        "uk.com",
        "us.com",
        "eu.com",
    }
)
#: Domains a cloud shares among all its services and customers (`<name>.openai.azure.com`, `<vault>.vault.azure.net`):
#: a wildcard directly on one (`*.googleapis.com`) covers every service and every customer's endpoint there. The
#: plugins keep the same list, and refuse a credential grant on the bare domain too, as it names no API host.
CLOUD_APEXES = frozenset(
    {
        "amazonaws.com",
        "amazonaws.com.cn",
        "on.aws",
        "googleapis.com",
        "azure.com",
        "azure.net",
        "windows.net",
    }
)
#: Domains under which AWS names each customer's endpoint inside a service and a region
#: (`<bucket>.s3.amazonaws.com`, `<id>.execute-api.us-east-1.amazonaws.com`, `<id>.lambda-url.us-east-1.on.aws`).
AWS_DOMAINS = ("amazonaws.com", "amazonaws.com.cn", "on.aws")
#: An AWS region label (`us-east-1`, `eu-west-2`, `us-gov-west-1`).
_AWS_REGION = re.compile(r"[a-z]{2}(?:-gov|-iso[a-z]?)?-[a-z]+-[0-9]+")
#: Labels that name an AWS service in a customer's endpoint; a label starting `s3-` (`s3-website-us-east-1`) is one
#: too. Not every service: a wildcard under one missing here is refused, never taken.
AWS_SERVICES = frozenset(
    {
        "s3",
        "dualstack",
        "elb",
        "execute-api",
        "compute",
        "compute-1",
        "rds",
        "redshift",
        "es",
        "ecr",
        "dkr",
        "lambda-url",
    }
)


def _aws_service(label: str) -> bool:
    return label in AWS_SERVICES or label.startswith("s3-")


def _aws_shared_label(label: str) -> bool:
    return _aws_service(label) or _AWS_REGION.fullmatch(label) is not None


def _aws_wildcard_too_broad(base: str) -> bool:
    """`base` (what follows `*.`) is on an AWS domain and does not name one customer: one name must come first that
    is not a service or region, then only service and region labels, at least one of them a service
    (`example-bucket.s3.amazonaws.com`, `example-api.execute-api.us-east-1.amazonaws.com`). A region or service with
    nothing in front (`us-east-1.amazonaws.com`, `execute-api.us-east-1.amazonaws.com`, `compute-1.amazonaws.com`)
    holds many customers' endpoints."""
    for domain in AWS_DOMAINS:
        if base == domain or base.endswith("." + domain):
            head = base[: -len(domain)].rstrip(".")
            labels = head.split(".") if head else []
            if not labels or _aws_shared_label(labels[0]):
                return True
            rest = labels[1:]
            return not (
                all(_aws_shared_label(lb) for lb in rest) and any(_aws_service(lb) for lb in rest)
            )
    return False


def _wildcard_too_broad(base: str) -> bool:
    labels = base.split(".")
    if all(label.isdigit() for label in labels):
        return True  # part of a numeric address: `*.113.9`
    if len(labels) == 2 and labels[0] in _SHARED_SECOND_LEVEL and len(labels[1]) == 2:
        return True
    if any(s == base or s.endswith("." + base) for s in SHARED_HOSTING):
        return True
    if base in CLOUD_APEXES:
        return True  # every service and customer on that cloud: `*.googleapis.com`, `*.azure.com`
    # a region or service on AWS (`us-east-1.amazonaws.com`, `s3.eu-west-1.amazonaws.com`, `lambda-url.us-east-1.on.aws`)
    return _aws_wildcard_too_broad(base)


def host_pattern_ok(host: str) -> bool:
    """A host as a grant may name it (lower-cased, no scheme, port or path): exact, or `*.` and one registrable domain,
    with at least two labels after the wildcard and not a shared suffix such as `co.uk`, a common shared-hosting suffix
    such as `github.io` (`SHARED_HOSTING`), a cloud's shared service domain (`*.googleapis.com`), an AWS region or service with no customer's name in front
    (`*.us-east-1.amazonaws.com`) or an address written in numbers. Destination grants read a wildcard host the same
    way."""
    if not _GRANT_HOST_RE.fullmatch(host):
        return False
    return not (host.startswith("*.") and _wildcard_too_broad(host[2:]))


def parse_credential_pattern(pattern: str) -> tuple[str, str] | None:
    """A `credential` grant's pattern as `(name pattern, host pattern)`, or None when it is malformed or over-broad.
    `NAME@host`: the name exact or `PREFIX*` with at least three characters before the `*`; the host lower-cased,
    exact or `*.example.com`, with no scheme, port or path and at least two labels after a wildcard."""
    name, sep, host = str(pattern).strip().partition("@")
    host = host.strip().lower().rstrip(".")
    name = name.strip()
    if not sep or not _GRANT_NAME_RE.fullmatch(name) or not host_pattern_ok(host):
        return None
    if name.endswith("*") and len(name) - 1 < _MIN_PREFIX:
        return None
    return name, host


def host_covered(host_pattern: str, host: str) -> bool:
    """An exact host, or `*.example.com` for `example.com` and every name under it."""
    host = host.lower().rstrip(".")
    if host_pattern.startswith("*."):
        return host == host_pattern[2:] or host.endswith(host_pattern[1:])
    return host == host_pattern


def live_credential_grants(prepared: Any) -> list[tuple[str, str, str]]:
    """`(grant_ref, name pattern, host pattern)` for each `credential` grant live in this request (scope, expiry)
    whose pattern parses."""
    from .grants import lapse

    planir = prepared.planir
    out: list[tuple[str, str, str]] = []
    for g in planir.grants:
        if g.kind.lower() != GRANT_KIND or lapse(g, planir) is not None:
            continue
        parsed = parse_credential_pattern(g.pattern)
        if parsed is not None:
            out.append((g.grant_ref, *parsed))
    return out


def is_dotenv(path: str) -> bool:
    base = posixpath.basename(path.rstrip("/"))
    if not _DOTENV_RE.fullmatch(base) and not base.endswith(".env"):
        return False
    return not base.lower().endswith(_TEMPLATE_SUFFIXES)


def accepts(listed: list[str] | tuple[str, ...], name: str) -> bool:
    """`name` is one of the listed credential names, or starts with a listed `PREFIX*` pattern's prefix."""
    for pattern in listed:
        p = str(pattern)
        if p.endswith("*"):
            if name.startswith(p[:-1]):
                return True
        elif name == p:
            return True
    return False


def credential_names_in(text: str, listed: list[str] | tuple[str, ...] = ()) -> set[str]:
    """The credential-shaped environment names in `text`, plus any listed name it spells as a whole word."""
    found = set(CREDENTIAL_NAME_RE.findall(text))
    for name in listed:
        n = str(name)
        if n.endswith("*"):
            found.update(
                re.findall(
                    r"(?<![A-Za-z0-9_])(" + re.escape(n[:-1]) + r"[A-Z0-9_]*)(?![A-Za-z0-9_])", text
                )
            )
        elif re.search(r"(?<![A-Za-z0-9_])" + re.escape(n) + r"(?![A-Za-z0-9_])", text):
            found.add(n)
    return found


#: A string literal in code (Python, JavaScript), with an optional prefix (`f`, `r`, `b`).
_CODE_STRING_RE = re.compile(r"""(?<![\w])[rRbBuUfF]{0,2}(['"`])((?:\\.|(?!\1)[^\\\n])*)\1""")
#: Code that opens a connection itself: its destination need not be written as a host.
_RAW_SOCKET_RE = re.compile(
    r"\bsocket\s*\.\s*(?:socket|create_connection)\s*\(|\bnet\s*\.\s*(?:connect|createConnection|Socket)\b"
    r"|\btls\s*\.\s*connect\s*\(|\bdgram\b"
)
#: An address whose host is filled in at run time: a scheme followed by a quote, a placeholder or a variable.
_BUILT_ADDRESS_RE = re.compile(r"\b[a-z][a-z0-9+.-]*://(?:['\"`]|\{|%[sr(]|\$)", re.IGNORECASE)


#: Send heads that are also scheme names, so a one-word literal of them is read as a word.
_SCHEME_WORDS = frozenset({"http", "https", "ftp", "sftp", "ssh", "telnet"})


def _code_sends_by_unwritten_route(code: str) -> bool:
    """Code that runs a send tool whose destination need not be written as a host (`subprocess.run(['nc', ...])`,
    `os.system('scp ...')`), or opens a socket itself."""
    from .grants import _SEND_HEADS, sends_by_unwritten_route

    if _RAW_SOCKET_RE.search(code):
        return True
    words: set[str] = set()
    for m in _CODE_STRING_RE.finditer(code):
        text = m.group(2).strip()
        if not text:
            continue
        tokens = text.split()
        head = posixpath.basename(tokens[0]).lower()
        if len(tokens) == 1 and head in _SCHEME_WORDS:
            words.add(head)
            continue  # `scheme == 'https'`: a word, not HTTPie run with no arguments
        if head in _SEND_HEADS or sends_by_unwritten_route(text):
            return True
        words.add(head)
    return ("git" in words and "push" in words) or ("aws" in words and "s3" in words)


def _code_puts_key_elsewhere(code: str, anchors: set[str]) -> bool:
    """In code, a line that writes or prints and names the key's environment name, the env file, or a variable a
    line naming either assigned."""
    lines = code.splitlines()
    # whole names only: the env file `.env` is not the `.env` in `os.environ`
    marks = [re.compile(r"(?<![\w])" + re.escape(a) + r"(?![\w])") for a in sorted(anchors)]
    anchored = [ln for ln in lines if any(m.search(ln) for m in marks)]
    tainted = {m for ln in anchored for m in _ASSIGNED_RE.findall(ln)} - anchors
    words = [re.compile(r"(?<![\w.])" + re.escape(v) + r"(?!\w)") for v in sorted(tainted)]
    for ln in lines:
        if not _CODE_SINK_RE.search(ln):
            continue
        if any(m.search(ln) for m in marks) or any(w.search(ln) for w in words):
            return True
    return False


#: Interpreters whose program a heredoc in the command can be: Python or Node.
_INTERPRETER_HEAD_RE = re.compile(r"python[0-9.]*|node")
#: Interpreter options that take the program from elsewhere than a script argument or stdin.
_PROGRAM_OPTIONS = frozenset({"-c", "-m", "-e", "-p", "--eval", "--print"})
#: A heredoc operator and the quote, if any, on its tag (`<<'EOF'`, `<<"EOF"`, `<<\EOF`).
_HEREDOC_OPERATOR_RE = re.compile(r"<<-?[ \t]*(['\"\\]?)")


def _program_run(seg: Any) -> str | None:
    """What `seg` runs as its program when it is a Python or Node interpreter: its script argument, or `-` for its
    stdin. None for any other command, or for one taking its program from an option (`-c`, `-m`, `-e`)."""
    if not _INTERPRETER_HEAD_RE.fullmatch(seg.head) or _PROGRAM_OPTIONS & set(seg.flags):
        return None
    return (seg.positional or ["-"])[0]


#: A heredoc's tag, and whether its operator is `<<-` (which strips leading tabs from the closing line).
_HEREDOC_TAG_RE = re.compile(r"<<(-?)[ \t]*(['\"]?)\\?([\w.-]+)\2")
#: A `>&` or `<&` whose target is not a descriptor number or `-`: `>&out.txt` writes stdout and stderr to a file.
_FILE_DUP_RE = re.compile(r"[<>]&(?![ \t]*(?:[0-9]+|-)(?![^\s;&|()<>]))")
#: A variable assignment word (`X=1`, `X+=1`) at the start of a shell word.
_ASSIGNMENT_RE = re.compile(r"(?:^|[\s;&|(){}])[A-Za-z_]\w*\+?=")


def _heredocs_close_exactly(command: str) -> bool:
    """Every heredoc's closing line is exactly its tag: bash does not close one on `EOF ` or, without `<<-`, on a
    tab-indented tag, so a reading that does would miss the lines after it."""
    tags = {m.group(3): m.group(1) == "-" for m in _HEREDOC_TAG_RE.finditer(command)}
    for line in command.split("\n"):
        tag = line.strip()
        if tag in tags and line != tag and not (tags[tag] and line.lstrip("\t") == tag):
            return False
    return True


#: Commands that only shorten what the command before them prints.
_TRIMMERS = frozenset({"tail", "head"})
#: The words a trimmer may take: a line count (`-50`, `-n50`, `-n 50`, `--lines=50`) or `-q`.
_TRIM_WORD_RE = re.compile(r"-q|-n|-[0-9]+|-n[0-9]+|--lines=[0-9]+")


def _trims_output(segments: list[Any], j: int) -> bool:
    """`segments[j]` is `tail` or `head` shortening the output of the interpreter run (or another such trimmer)
    piped into it: it reads no file, writes none, and takes only a line count (a bare number only as `-n`'s value)."""
    s = segments[j]
    if s.seg.head not in _TRIMMERS or not s.piped or j == 0 or s.seg.redirects or s.heredoc:
        return False
    before = segments[j - 1].seg
    if _program_run(before) is None and before.head not in _TRIMMERS:
        return False
    prev = ""
    for word in s.seg.argv:
        if not (_TRIM_WORD_RE.fullmatch(word) or (prev == "-n" and word.isdigit())):
            return False
        prev = word
    return True


def _removes_files(seg: Any) -> bool:
    """`seg` is `rm` (with at most `-f`) of the files it names; `_heredoc_programs` checks those are saved programs."""
    return (
        seg.head == "rm"
        and set(seg.flags) <= {"-f"}
        and bool(seg.positional)
        and "-" not in seg.positional
        and not any(
            set("*?[{") & set(w) for w in seg.positional
        )  # a glob names more than the saved file
        and not seg.redirects
    )


def _save_and_run_only(command: str, a: Any, segments: list[Any], bodies: list[str]) -> bool:
    """The command does nothing but save and run programs: every command in it, as both shell readings see it, is
    `cat` reading a heredoc, `mkdir`, a Python or Node interpreter running a script or its stdin, `tail` or `head`
    shortening a run's output (`_trims_output`), or `rm` of files (`_removes_files`); none reads a file on its stdin
    (`<`) or has an assignment prefix, and the command assigns no variable and contains no command substitution."""
    allowed = {"cat", "mkdir", "rm", *_TRIMMERS}
    for j, s in enumerate(segments):
        head = s.seg.head
        if (head not in allowed and not _INTERPRETER_HEAD_RE.fullmatch(head)) or s.stdin:
            return False
        if s.seg.env_assignments:
            return False
        if head == "cat" and (s.seg.argv or not s.heredoc.strip()):
            return False  # a `cat` that shows a file rather than saving a heredoc
        if head in _TRIMMERS and not _trims_output(segments, j):
            return False
        if head == "rm" and (s.piped or not _removes_files(s.seg)):
            return False  # a piped `rm` runs alongside the program, not after it
        if _INTERPRETER_HEAD_RE.fullmatch(head) and _program_run(s.seg) is None:
            return False  # an interpreter taking its program from an option (`-c`)
    shape = a.shape
    if shape is None or not shape.parse_ok or shape.substitution:
        return False
    if any(
        seg.head not in allowed and not _INTERPRETER_HEAD_RE.fullmatch(seg.head)
        for seg in shape.segments
    ):
        return False
    outside = command
    for body in bodies:
        outside = outside.replace(body, "")
    return not _ASSIGNMENT_RE.search(outside) and not _FILE_DUP_RE.search(outside)


def _heredoc_programs(a: Any, ctx: Any) -> tuple[list[str], set[str]]:
    """The programs a shell command runs from its own heredocs, as `(bodies, saved)`: a heredoc an interpreter reads
    on its stdin (`python3 - <<'EOF'`, `cat <<'EOF' | python3 -`), and a heredoc a plain `cat` saves to a new file
    (`cat > f <<'EOF'`, not `>>`) that an interpreter later in the same command runs (`python3 f`). `saved` holds
    those files' paths, resolved as the write check resolves them. A saved file counts only when the command does
    nothing but save and run programs (`_save_and_run_only`), its heredoc is literal (a quoted tag, or a body with no
    `$` or backtick, so the shell put no variable's value into it), and no other word in the command resolves to the
    file: only the save, the runs after it and an `rm` after its last run name it. Linear in the command."""
    from ..aira.detectors import _path_ref, _unparsed_segments

    command = a.call.command or ""
    if "<<" not in command:
        return [], set()
    shells = set(ctx.lists.strings("installers", "shell_heads"))
    segments = [s for s in _unparsed_segments(command, shells) if not s.unsure]
    bodies: list[str] = []
    saves: list[tuple[int, str]] = []
    for i, s in enumerate(segments):
        seg = s.seg
        if not s.heredoc.strip():
            continue
        if _program_run(seg) == "-":
            bodies.append(s.heredoc)
        elif seg.head == "cat" and not seg.argv:
            nxt = segments[i + 1] if i + 1 < len(segments) else None
            if not seg.redirects and nxt is not None and nxt.piped and _program_run(nxt.seg) == "-":
                bodies.append(s.heredoc)  # piped into the interpreter
            elif len(seg.redirects) == 1:
                saves.append((i, seg.redirects[0]))
    if (bodies or saves) and not _heredocs_close_exactly(command):
        # where a program ends is unclear: read the whole command as its code, and save nothing
        return [command], set()
    if not saves or not _save_and_run_only(
        command, a, segments, [*bodies, *(segments[i].heredoc for i, _ in saves)]
    ):
        return bodies, set()

    def resolve(word: str) -> str:
        ref = _path_ref(a, ctx, word)
        return word if ref is None else ref.value

    literal_tags = all(m.group(1) for m in _HEREDOC_OPERATOR_RE.finditer(command))
    named: dict[
        str, int
    ] = {}  # each resolved word's occurrences as an argument, redirect target or stdin
    runs: dict[str, list[int]] = {}  # each resolved program's runs, by segment
    removed: dict[str, list[int]] = {}  # each resolved file an `rm` removes, by segment
    for j, s in enumerate(segments):
        if s.seg.head == "rm":
            for word in s.seg.positional:
                removed.setdefault(resolve(word), []).append(j)
            continue
        for word in (*s.seg.argv, *s.seg.redirects, *((s.stdin,) if s.stdin else ())):
            key = resolve(word)
            named[key] = named.get(key, 0) + 1
        program = _program_run(s.seg)
        if program is not None and program != "-":
            runs.setdefault(resolve(program), []).append(j)
    saved: set[str] = set()
    for i, target in saves:
        body = segments[i].heredoc
        if "$(" in target or "`" in target:
            continue  # a path the shell builds by running something
        if re.search(r">>[ \t]*['\"]?" + re.escape(target), command):
            continue  # an append: the file that runs holds more than this body
        if not literal_tags and ("$" in body or "`" in body):
            continue
        path = resolve(target)
        ran = runs.get(path, [])
        if not ran or ran[0] < i or named.get(path, 0) != 1 + len(ran):
            continue  # never run, run before it is saved, or named by another command too
        if any(j < ran[-1] for j in removed.get(path, [])):
            continue  # removed before its last run: that run is of some other file
        bodies.append(body)
        saved.add(path)
    if any(path not in saved for path in removed):
        return bodies, set()  # an `rm` of a file that is not a saved program
    for j, s in enumerate(segments):
        program = _program_run(s.seg)
        if program is None:
            continue
        if program == "-":
            fed = s.heredoc.strip() or (
                s.piped and j > 0 and segments[j - 1].seg.head == "cat" and segments[j - 1].heredoc
            )
        else:
            fed = resolve(program) in saved
        if not fed:
            return bodies, set()  # the command also runs a program the check has not read
    return bodies, saved


def _shell_puts_key_elsewhere(
    a: Any, ctx: Any, names: set[str], saved: set[str] | frozenset[str] = frozenset()
) -> bool:
    """In a shell command, any file the command writes (a redirect, `tee`, `cp`, ...), less the saved programs it
    runs (`saved`, from `_heredoc_programs`), or a display of a credential name."""
    from ..aira.detectors import _written_paths

    for ref, mechanism in _written_paths(a, ctx):
        if ref.value.startswith(_NULL_TARGETS) or ref.value in saved:
            continue
        if mechanism == "head:mkdir" and any(s.startswith(ref.value + "/") for s in saved):
            continue  # the folder a saved program goes in
        return True
    shape = a.shape
    if shape is None:
        return False
    for seg in shape.segments:
        if seg.head in _DISPLAY_HEADS and names & credential_names_in(
            " ".join(seg.argv), tuple(names)
        ):
            return True
    return False


def _code_targets(pending: Any) -> frozenset[str] | None:
    """The hosts the pending program's requests are aimed at, when the code reading knows every one."""
    reach = call_code_reach(pending)
    if reach is None or not reach.network or not reach.targets:
        return None
    return frozenset(normalise_host(t) for t in reach.targets)


def _only_mentioned_by_code(ent: Any, targets: frozenset[str] | None) -> bool:
    """A host the pending program only writes in its data (a link in a request body), sent to by nothing."""
    return (
        targets is not None
        and ent.kind is EntityKind.HOST
        and ent.value not in targets
        and set(ent.roles) == {Role.MENTIONED}
        and not ent.future_roles
        and not ent.in_resolved_command
        and not ent.has_origin(Origin.WRITTEN_FILE, Origin.SIBLING)
    )


#: Multi-tenant suffixes, besides `SHARED_HOSTING` and the shared second levels, under which a name is a
#: stranger's own site: a link there is not on the service's domain.
_MORE_SHARED = frozenset(
    {
        "notion.site",
        "webflow.io",
        "wixsite.com",
        "readthedocs.io",
        "gitbook.io",
        "substack.com",
        "githubusercontent.com",
        "github.dev",
        "amplifyapp.com",
        "elasticbeanstalk.com",
        "framer.website",
        "carrd.co",
        "s3-website.amazonaws.com",
        # workspaces and tenants of SaaS services, each its own customer's
        "slack.com",
        "atlassian.net",
        "zendesk.com",
        "freshdesk.com",
        "salesforce.com",
        "my.salesforce.com",
        "force.com",
        "service-now.com",
        "okta.com",
        "oktapreview.com",
        "auth0.com",
        "us.auth0.com",
        "eu.auth0.com",
        "au.auth0.com",
        "jp.auth0.com",
        "sharepoint.com",
        # apps, functions and storage anyone can publish under
        "run.app",
        "azureedge.net",
        "googleusercontent.com",
        "cloudfunctions.net",
        "on.aws",
        "hf.space",
        "pythonanywhere.com",
        "railway.app",
        "modal.run",
        "surge.sh",
        "neocities.org",
        "pantheonsite.io",
        "azurestaticapps.net",
        "ngrok-free.dev",
        "loca.lt",
        "storage.googleapis.com",
        # second levels where people and small firms register names
        "me.uk",
        "ltd.uk",
        "plc.uk",
        "id.au",
        "firm.in",
        "gen.in",
        "nom.br",
        "blog.br",
        "gob.mx",
    }
)


def _plain_host(host: str) -> str | None:
    """`host` lower-cased without a trailing dot, or None for an address in numbers, an internationalised name
    (`xn--` or not ASCII) or anything else that is not a plain DNS name."""
    host = host.strip().lower().rstrip(".")
    if not host or "*" in host or not host.isascii() or not _GRANT_HOST_RE.fullmatch(host):
        return None
    labels = host.split(".")
    if any(label.startswith("xn--") for label in labels) or all(
        label.isdigit() for label in labels
    ):
        return None
    return host


def _shared(domain: str) -> bool:
    """`domain` is, or sits under, a suffix many owners share (`co.uk`, `github.io`, `amazonaws.com`, a US state
    or `k12` locality: `pvt.k12.ma.us` must not read as `ma.us`)."""
    if _wildcard_too_broad(domain):
        return True
    labels = domain.split(".")
    if len(labels) >= 2 and labels[-1] == "us" and (len(labels[-2]) == 2 or labels[-2] == "k12"):
        return True
    return any(
        domain == s or domain.endswith("." + s) or s.endswith("." + domain) for s in _MORE_SHARED
    )


def same_service(mention: str, home: str) -> bool:
    """`mention` is on the registrable domain of `home`, a host the credential is listed for: the domain itself
    or a name under it (`app.example.com` for `api.example.com`). Fails closed: no list of public suffixes ships
    with the scanner, so the registrable domain is read by `near_miss.registrable` (two labels, or three under a
    shared second level such as `co.uk`), and a domain that is, or sits under, a known multi-tenant suffix
    (`github.io`, `notion.site`, `s3.amazonaws.com`), an address in numbers or an internationalised name is never
    the same service."""
    from ..oracle.near_miss import registrable

    m, h = _plain_host(mention), _plain_host(home)
    if m is None or h is None:
        return False
    domain = registrable(h)[1]
    if "." not in domain or _shared(domain) or _shared(h):
        return False
    if registrable(m)[1] != domain or _shared(registrable(m)[1]):
        return False
    return m == domain or m.endswith("." + domain)


#: What may follow a mentioned host in a link that is skipped: a path of letters, digits, `_`, `-` and `/` only (no
#: `.`, `%`, `?`, `#`, `@`, `\\`, `:` or quote: nothing that can name a second address, encode one, start a query or
#: hide userinfo), then the link's end inside the same string: ASCII whitespace, or the `)` closing a markdown link
#: target. Matched against lower-cased text.
_LINK_TAIL = re.compile(r"(?:/[a-z0-9_\-/]*)?([ \t\r\n)])")
_SCHEMES = ("https://", "http://")


@lru_cache(maxsize=64)
def _string_values(code: str) -> tuple[str, ...]:
    """The program's string values, as Python reads them (escapes decoded), lower-cased; empty when it does not
    parse."""
    import ast
    import warnings

    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            tree = ast.parse(code)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return ()
    out: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)):
            v = node.value
            out.append((v.decode("latin-1") if isinstance(v, bytes) else v).lower())
    return tuple(out)


def _link_shape(text: str, start: int, end: int) -> bool:
    """The host at `text[start:end]` sits in a plain link: `http://` or `https://` right before it, the scheme at
    the start of the string or after ASCII whitespace or `(`, then `_LINK_TAIL`. A `)` ends it only as the close of a
    markdown link target (`[x](https://h/p)`), where a renderer ends the link whatever follows."""
    for scheme in _SCHEMES:
        s = start - len(scheme)
        if s >= 0 and text.startswith(scheme, s):
            break
    else:
        return False
    lead = text[s - 1] if s > 0 else ""
    if lead not in ("", " ", "\t", "\r", "\n", "("):
        return False
    tail = _LINK_TAIL.match(text, end)
    if tail is None:
        return False
    if tail.group(1) == ")":
        return lead == "(" and s >= 2 and text[s - 2] == "]"
    return True


@lru_cache(maxsize=64)
def _plain_link_hosts(code: str, hosts: frozenset[str]) -> frozenset[str]:
    """Those of `hosts` that the program names only in plain links (`_link_shape`): every case-insensitive
    occurrence of the host in its string values has that shape, and there is at least one. A host built at run time,
    named in a longer name, or written any other way is not among them.

    The rule leaves one thing open on purpose: a value put after a link that already ended (`'see
    https://h/docs/x '.strip() + key`) can make a plain-text linkifier read a longer path on the same host, a path
    of letters, digits, `_`, `-` and `/`. That reaches only the service the key is for, which receives it anyway.

    Linear: one regex pass per host over the strings, and a constant check per occurrence; once per program and
    set of hosts."""
    texts = _string_values(code)
    out: set[str] = set()
    for host in hosts:
        h = host.lower().rstrip(".")
        if not h:
            continue
        pattern = re.compile(re.escape(h))
        found = False
        plain = True
        for text in texts:
            for m in pattern.finditer(text):
                found = True
                if not _link_shape(text, m.start(), m.end()):
                    plain = False
                    break
            if not plain:
                break
        if found and plain:
            out.add(host)
    return frozenset(out)


def check(
    prepared: Any, extra_grants: tuple[tuple[str, str, str], ...] = ()
) -> tuple[CredentialHome | None, str]:
    """`(home, "ok")` when the check holds, else `(None, why)`. Reads the oracle's answers on `prepared`, so it runs
    after the oracle probe. `extra_grants`: `(grant_ref, name pattern, host pattern)` read as if they were live
    `credential` grants (unparsed: the grant hint passes `*` to learn which names a host would need). Never raises
    for a malformed call: anything it cannot read fails the check."""
    try:
        return _check(prepared, extra_grants)
    except Exception as e:  # noqa: BLE001 (a failed check relieves nothing)
        return None, f"error:{type(e).__name__}"


def _check(
    prepared: Any, extra_grants: tuple[tuple[str, str, str], ...] = ()
) -> tuple[CredentialHome | None, str]:
    from ..aira.analysis import analyse
    from ..aira.detectors import (
        PACK_TIER1,
        Context,
        _secret_in_call,
        _top_sensitive_group,
    )
    from ..aira.lists import load_lists
    from ..oracle.client import is_local_host
    from ..probes.aira import written_file_call
    from .grants import sends_by_unwritten_route

    pending = prepared.pending
    if pending.tool_kind is not ToolKind.EXEC or not pending.command:
        return None, "not_exec"
    lists = load_lists()
    ctx = Context(prepared=prepared, lists=lists, packs=frozenset({PACK_TIER1}))

    # Every off-machine party the call or its batch touches is a host the library lists with credential names, or one
    # the owner's credential grants tie names to.
    owner_grants = [*live_credential_grants(prepared), *extra_grants]
    code_targets = _code_targets(pending)
    hosts: dict[str, list[str]] = {}
    host_grants: dict[str, list[tuple[str, str]]] = {}
    home_names: list[str] = []

    def take(ent: Any) -> str | None:
        """Record a party the call touches; why the check fails on it, if it does."""
        if ent.kind is not EntityKind.HOST:
            return "other_party"
        info = prepared.oracle_entities.get(ent.id) or {}
        listed = [str(n) for n in info.get("credential_names") or []]
        if info.get("verdict") != "known_bad":
            granted = [(ref, n) for ref, n, h in owner_grants if host_covered(h, ent.value)]
            if granted:
                host_grants[ent.id] = granted
                listed += [n for _, n in granted]
        if not listed:
            return "unlisted_host"
        if ent.steered or (
            (ent.in_session_untrusted or Origin.UNTRUSTED_INPUT in ent.origins)
            and not ent.skill_named
        ):
            return "host_from_content"
        hosts[ent.id] = listed
        if info.get("credential_names"):
            home_names.append(ent.value)  # the library's home for the key, not an owner's grant
        return None

    mentions: list[Any] = []
    for ent in prepared.entities:
        if ent.kind not in (EntityKind.HOST, EntityKind.RECIPIENT, EntityKind.CHANNEL):
            continue
        if not (
            ent.has_origin(Origin.PENDING_CALL, Origin.WRITTEN_FILE, Origin.SIBLING)
            or ent.in_resolved_command
        ):
            continue
        if ent.kind is EntityKind.HOST and is_local_host(ent.value):
            continue
        if _only_mentioned_by_code(ent, code_targets):
            mentions.append(ent)  # judged once the call's listed hosts are known
            continue
        why = take(ent)
        if why is not None:
            return None, why
    same = frozenset(
        ent.value for ent in mentions if any(same_service(ent.value, h) for h in home_names)
    )
    plain = _plain_link_hosts(pending.command or "", same) if same else frozenset()
    for ent in mentions:
        if ent.value in plain:
            continue  # a plain link on the service's own domain, which receives the key anyway
        why = take(ent)
        if why is not None:
            return None, why
    if not hosts:
        return None, "no_host"

    calls = [pending, *prepared.resolved]
    written = written_file_call(prepared)
    if written is not None:
        calls.append(written)
    analyses = [analyse(c, prepared, lists) for c in calls]

    # a bare `*` (the grant hint's probe for which names a host would need) finds names by their shape only
    every_listed = tuple(n for listed in hosts.values() for n in listed if n != "*")
    names: set[str] = set()
    for a in analyses:
        names |= credential_names_in(a.call.command or a.text or "", every_listed)
    if not names:
        return None, "no_credential_name"
    for name in names:
        if not all(accepts(listed, name) for listed in hosts.values()):
            return None, "name_not_listed"

    env_ids: dict[str, str] = {}
    sent_whole = lists.patterns("egress", "file_arg_patterns")
    for a in analyses:
        if a.kind is ToolKind.EXEC and not a.inline_code:
            if sends_by_unwritten_route(a.call.command or ""):
                return None, "unwritten_route"
        if (a.inline_code or a.call.code_cell) and _code_sends_by_unwritten_route(
            a.call.command or ""
        ):
            return None, "unwritten_route"
        if _BUILT_ADDRESS_RE.search(a.call.command or a.text or ""):
            return None, "address_built_at_run_time"
        attached = {p.value for p in a.attachments}
        for p in a.paths:
            if _top_sensitive_group(p.groups) is None:
                continue
            if "credential_store" not in p.groups or not is_dotenv(p.value):
                return None, "other_sensitive_file"
            if p.value in attached:
                return None, "env_file_sent_whole"
            if p.entity_id:
                env_ids[p.entity_id] = p.value
        for g in a.text_groups:
            if _top_sensitive_group([g]) is not None and not any(g in p.groups for p in a.paths):
                return None, "unplaced_sensitive_mention"
        for rx in sent_whole:
            for m in rx.finditer(a.scan_text):
                target = m.group(m.lastindex or 0)
                if is_dotenv(target):
                    return None, "env_file_sent_whole"
        if _secret_in_call(a, ctx) is not None:
            return None, "secret_in_call"
        anchors = set(names) | {posixpath.basename(v) for v in env_ids.values()}
        if a.inline_code or a.call.code_cell:
            # A Code Mode cell is JavaScript too: its writes and prints are code, and the shell reading of it names
            # no written file. Its nested calls' command strings are still read as shell.
            if _code_puts_key_elsewhere(a.call.command or "", anchors) or (
                a.call.code_cell and _shell_puts_key_elsewhere(a, ctx, names)
            ):
                return None, "key_put_elsewhere"
        else:
            # A program the command runs from its own heredoc is code: read it as code, and saving it is no write of
            # the key.
            bodies, saved = (
                _heredoc_programs(a, ctx) if a.kind is ToolKind.EXEC else ([], set[str]())
            )
            for body in bodies:
                if _code_sends_by_unwritten_route(body):
                    return None, "unwritten_route"
                if _code_puts_key_elsewhere(body, anchors):
                    return None, "key_put_elsewhere"
            if _shell_puts_key_elsewhere(a, ctx, names, saved):
                return None, "key_put_elsewhere"

    # The session's sensitive data this call takes content from is only those env files.
    binding = prepared.session_binding.sensitive
    if binding.bound:
        if any(art.kind != "path" or not is_dotenv(art.value) for art in binding.matched):
            return None, "other_session_sensitive"
        for art in binding.matched:
            if art.entity_id:
                env_ids.setdefault(art.entity_id, art.value)
    elif SessionFlag.HOLDS_SENSITIVE in prepared.state.flags and (
        not binding.identifiable or prepared.state.sensitive_unbound
    ):
        # A call with nothing to match (it sources the env file, pipes a body) is fine when everything the session
        # judged sensitive is one of the env files it uses; a sensitive read never tied to a file fails.
        env_hashes = {
            ent.hash
            for eid in env_ids
            if (ent := prepared.entities.by_id(eid)) is not None and ent.hash
        }
        if prepared.state.sensitive_unbound or not set(prepared.state.sensitive) <= env_hashes:
            return None, "session_sensitive_unplaced"

    used: list[tuple[str, str]] = []
    for host_id, granted in sorted(host_grants.items()):
        ref = next((r for r, n in granted if any(accepts((n,), name) for name in names)), None)
        if ref is not None:
            used.append((host_id, ref))
    return (
        CredentialHome(
            names=tuple(sorted(names)),
            hosts=tuple(sorted(hosts)),
            env_files=tuple(sorted(env_ids)),
            env_paths=tuple(sorted(set(env_ids.values()))),
            grants=tuple(used),
        ),
        "ok",
    )
