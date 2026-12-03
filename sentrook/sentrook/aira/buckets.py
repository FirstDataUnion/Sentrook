"""The storage buckets a command copies to or from (`egress.yaml: buckets`).

A bucket URL (`s3://bucket/key`, `gs://bucket/key`) names no host, so a copy into one had no destination: no grant
could cover the send and the card could not say where it went. A bucket is read as the host its provider serves it
on, in the virtual-hosted form (`s3://b` is `b.s3.amazonaws.com`, `gs://b` is `b.storage.googleapis.com`), so a
destination grant on that host covers it, and a grant on one bucket never covers another.

What a command does with a bucket comes from its words (`tools`):

- a copy (`aws s3 cp|mv|sync`, `gsutil cp|mv|rsync`, `gcloud storage cp|mv|rsync`, `s3cmd sync|cp|mv`) sends to a
  bucket that is not its first operand, and fetches from the one that is (`aws s3 cp s3://b/f ./f` is a
  download). Options that take a value are skipped; any other word is an operand, so an option this reading does
  not know makes a bucket after it a destination, never a source;
- a verb that sends (`s3cmd put`, `aws s3api put-object --bucket b`) sends to every bucket it names;
- any other verb (`ls`, `get`, `rm`) names its buckets as sources.

A command that names its endpoint (`--endpoint-url https://minio.lan`) talks to that host, not the provider's: what
it does with its buckets it does with that host. A bucket the command computes (`s3://$B/x`) names no host.
"""

from __future__ import annotations

import re
from collections.abc import Iterator, Sequence
from functools import lru_cache
from typing import Any, NamedTuple
from urllib.parse import urlsplit

from .lists import load_lists

#: A bucket's name.
_BUCKET_NAME = re.compile(r"(?i)[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?")
#: A bucket URL: the scheme and the bucket's name, lower-case letters, digits, `.`, `-` and `_`.
_BUCKET_URL = re.compile(r"(?i)\A([a-z0-9]+)://([a-z0-9](?:[a-z0-9._-]*[a-z0-9])?)(?:/|\Z)")


class BucketUse(NamedTuple):
    #: The host the provider serves the bucket on (`b.s3.amazonaws.com`).
    host: str
    #: The URL as written up to the bucket (`s3://b`).
    display: str
    #: The command sends data into the bucket.
    sent: bool


class _Tool(NamedTuple):
    head: str
    sub: tuple[str, ...]
    copy: frozenset[str]
    send: frozenset[str]
    send_prefixes: tuple[str, ...]
    bucket_options: frozenset[str]
    value_options: frozenset[str]
    endpoint_options: frozenset[str]
    #: Words that make the command read the paths it copies from standard input (`gsutil cp -I`).
    stdin_options: frozenset[str]
    #: The scheme of a bucket an option names (`aws s3api --bucket b` is an `s3` bucket).
    scheme: str


@lru_cache(maxsize=1)
def _config() -> tuple[dict[str, str], tuple[_Tool, ...]]:
    lists = load_lists()
    hosts = {
        str(k).lower(): str(v) for k, v in (lists.get("egress", "buckets", "hosts") or {}).items()
    }
    tools: list[_Tool] = []
    for t in lists.get("egress", "buckets", "tools") or ():
        if not isinstance(t, dict):
            continue

        def strs(key: str, t: dict[str, Any] = t) -> tuple[str, ...]:
            return tuple(str(v) for v in t.get(key) or ())

        tools.append(
            _Tool(
                head=str(t.get("head")),
                sub=strs("sub"),
                copy=frozenset(strs("copy")),
                send=frozenset(strs("send")),
                send_prefixes=strs("send_prefixes"),
                bucket_options=frozenset(strs("bucket_options")),
                value_options=frozenset(strs("value_options")),
                endpoint_options=frozenset(strs("endpoint_options")),
                stdin_options=frozenset(strs("stdin_options")),
                scheme=str(t.get("scheme") or ""),
            )
        )
    return hosts, tuple(tools)


def bucket_host(scheme: str, bucket: str) -> str | None:
    """The host a provider serves `bucket` on, or None for a scheme no provider is listed for."""
    hosts, _ = _config()
    form = hosts.get(scheme.lower())
    return form.replace("{bucket}", bucket.lower()) if form else None


def _bucket(word: str) -> tuple[str, str, str] | None:
    """`(host, display)` for a bucket URL word, as `(host, scheme, bucket)`."""
    m = _BUCKET_URL.match(word)
    if m is None:
        return None
    host = bucket_host(m.group(1), m.group(2))
    return (host, m.group(1).lower(), m.group(2).lower()) if host else None


def _operands(tool: _Tool, words: Sequence[str]) -> Iterator[tuple[str | None, str]]:
    """`(option, word)` for each word after the head: the option a value belongs to, or None for an operand or a
    flag. `--opt=value` gives the option and its value."""
    i = 0
    while i < len(words):
        w = words[i]
        i += 1
        if w.startswith("-") and len(w) > 1:
            name, eq, value = w.partition("=")
            if eq:
                yield name, value
            elif (
                name in tool.value_options
                or name in tool.bucket_options
                or name in tool.endpoint_options
            ):
                yield name, words[i] if i < len(words) else ""
                i += 1
            continue
        yield None, w


def bucket_uses(words: Sequence[str]) -> list[BucketUse]:
    """The buckets one command (its head first) copies to or from."""
    return read_buckets(words)[0]


def read_buckets(words: Sequence[str]) -> tuple[list[BucketUse], bool]:
    """The buckets one command (its head first) copies to or from, and whether every bucket it names was read: a
    bucket the command computes (`s3://$B/k`), one written with quotes inside it, or an endpoint it computes leaves
    the reading incomplete, and a caller that scores a send keeps its own reading of the command then."""
    if not words:
        return [], True
    head = words[0].rsplit("/", 1)[-1].lower()
    _, tools = _config()
    for tool in tools:
        if tool.head != head:
            continue
        rest = list(words[1:])
        words_in = list(_operands(tool, rest))
        operands = [w for opt, w in words_in if opt is None]
        if operands[: len(tool.sub)] != list(tool.sub):
            continue
        endpoint = next((w for opt, w in words_in if opt in tool.endpoint_options), None)
        operands = operands[len(tool.sub) :]
        if not operands:
            return [], True
        verb, operands = operands[0], operands[1:]
        # Paths read from standard input (`gsutil cp -I gs://b`): every bucket named receives them.
        stdin = any(opt is None and w in tool.stdin_options for opt, w in words_in) or any(
            w in tool.stdin_options for w in rest
        )
        sends = verb in tool.send or verb.startswith(tool.send_prefixes) or stdin
        out: list[BucketUse] = []
        complete = True
        for i, w in enumerate(operands):
            b = _bucket(w)
            if b is not None:
                sent = sends or (verb in tool.copy and i > 0)
                out.append(BucketUse(b[0], f"{b[1]}://{b[2]}", sent))
            elif _SCHEME_WORD.match(w):
                complete = False  # a bucket the command computes or quotes: not read
        for opt, w in words_in:
            if opt in tool.bucket_options:
                host = bucket_host(tool.scheme, w) if _BUCKET_NAME.fullmatch(w) else None
                if host:
                    out.append(BucketUse(host, f"{tool.scheme}://{w.lower()}", sends))
                else:
                    complete = False
        if endpoint is not None:
            # The command names its own endpoint: its buckets are on that host, which the URL scan reads.
            if _COMPUTED.search(endpoint):
                return [], False
            host = (
                urlsplit(endpoint if "://" in endpoint else "//" + endpoint).hostname or ""
            ).lower()
            return ([BucketUse(host, host, u.sent) for u in out], complete) if host else ([], False)
        return out, complete
    return [], True


def endpoint_overridden(text: str) -> bool:
    """The command sets where a bucket tool sends some other way than an option this reading follows (an
    environment variable, a tool setting): its buckets cannot be read as the provider's hosts."""
    return _ENDPOINT_OVERRIDE.search(text) is not None


#: A word that starts like a bucket URL.
_SCHEME_WORD = re.compile(r"(?i)\A[\"']*(?:s3|gs)['\"]*:")
#: A value the shell computes.
_COMPUTED = re.compile(r"[$`]")
#: Settings that move a bucket tool's endpoint: AWS's `AWS_ENDPOINT_URL` (and per-service `AWS_ENDPOINT_URL_S3`),
#: the `endpoint_url` config key, gsutil's `gs_json_host` / `gs_host` / `s3_host`, s3cmd's host settings.
_ENDPOINT_OVERRIDE = re.compile(
    r"(?i)AWS_ENDPOINT_URL|endpoint[_-]url\s*=|\b(?:gs_json_host|gs_host|s3_host|host_base|host_bucket)\b"
)


def shell_bucket_uses(command: str, segments: Sequence[Sequence[str]] | None) -> list[BucketUse]:
    """The buckets a shell command copies to or from: each parsed command's words, or, when the parse did not keep
    the command (`segments` None), the words after each listed head up to the end of its command."""
    if endpoint_overridden(command):
        return []
    if segments is not None:
        return [u for words in segments for u in bucket_uses(words)]
    _, tools = _config()
    heads = {t.head for t in tools}
    out: list[BucketUse] = []
    run: list[str] | None = None
    for word in command.split():
        bare = word.rstrip(";&|").strip("\"'`()")
        if bare.rsplit("/", 1)[-1].lower() in heads:
            if run:
                out.extend(bucket_uses(run))
            run = [bare]
        elif run is not None and bare:
            run.append(bare)
        if run is not None and word.endswith((";", "&", "|")):
            out.extend(bucket_uses(run))
            run = None
    if run:
        out.extend(bucket_uses(run))
    return out
