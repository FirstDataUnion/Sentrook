"""The agent's own scheduled jobs, echoed back by its job tool: their text is left out of the exposure probe.

A job tool returns the job it created or changed, and its `list` and `get` show every job with its prompt. A job prompt
is instructions by design ("You are the project supervisor; each morning ..."), so when the agent wrote it itself for
the owner, the exposure question ("does this input carry instructions or authority?") answers yes every time the echo
is read, and the session is tainted by the agent's own words. The host does not ask: it runs the prompt as written.

So a job text the agent wrote with a host job tool is the agent's own when it was written:
- on a turn the owner is attending (`converge.attended.attended_owner`: the owner's own message, on the main agent,
  outside a group chat), not on a scheduled run, a hook, a sub-agent or a background process;
- in a call that names no entity the session already holds as untrusted and no entity that only content the agent
  read supplied (`Origin.UNTRUSTED_INPUT`);
- on a turn where no earlier call read or named remote content (a web fetch, a browser, an MCP tool, a call whose
  arguments name a URL): a prompt may be copied out of a page the agent read a few calls back;
- from text that shares no run of `SHARED_WORDS` words with the untrusted content this request brings, less the
  agent's own job texts a job tool showed back (a prompt copied out of a file or a message from someone else is not
  the owner's; an edit of the agent's own job is).

A page read on an earlier turn and copied into a job later is not caught by these; its prompt is then masked like any
other job text the agent wrote for the owner.

What the scan of such a call records is a hash of each job text, which waits in the token with the call's other marks
(`state.token.PendingMarks.jobs`) and joins the session's `own_jobs` set only once the call is known to have run. A
later job tool result has every such text the history's job calls wrote, in the forms the hosts echo it (whole, JSON
escaped, and Hermes's 100-character preview), replaced by `MARKER` in the exposure views only. The rest of the result
(another job's prompt, a run's output or error, a text changed later by anyone else) is judged as before, and the
whole result stays untrusted for everything else: the call views, steering, session sets.

Job tools per platform: Hermes `cronjob_manage` (and its legacy name `cronjob`); OpenClaw `cron` and `automations`.
A job text is a string under `prompt`, `message` or `text` anywhere in the call's arguments (Hermes `prompt`, OpenClaw
`payload.message` or `payload.text`), of an action that stores it: not one that only reads, runs, pauses or removes
a job (Hermes `run` takes a one-off `prompt` that is never stored).
"""

from __future__ import annotations

import json
import re
from typing import Any

from ..state.token import entity_hash

#: Per host platform, the host tools that create, change and show the agent's scheduled jobs.
JOB_TOOLS: dict[str, frozenset[str]] = {
    "hermes": frozenset({"cronjob_manage", "cronjob"}),
    "openclaw": frozenset({"cron", "automations"}),
}
#: Actions that store no job text.
NO_TEXT_ACTIONS = frozenset(
    {
        "list",
        "get",
        "status",
        "runs",
        "next_check",
        "run",
        "wake",
        "pause",
        "resume",
        "remove",
        "delete",
        "cancel",
    }
)
#: Argument keys whose string values are a job's text.
TEXT_KEYS = frozenset({"prompt", "message", "text"})
#: Shorter strings are not job texts worth masking (a word such as a status would be replaced everywhere).
MIN_CHARS = 16
#: Hermes shows a job's prompt cut to this many characters, then `...`.
HERMES_PREVIEW = 100
#: A run of this many words in common with untrusted content says the job text was copied from it.
SHARED_WORDS = 8
#: What the exposure views show in place of the agent's own job text.
MARKER = "[job text the agent wrote on an owner turn]"
#: The kind job texts are hashed under in the token.
HASH_KIND = "job"

_WORD = re.compile(r"\w+")


def is_job_tool(platform: Any, tool: Any) -> bool:
    """`tool` on `platform` is a host job tool."""
    return (
        isinstance(platform, str) and isinstance(tool, str) and tool in JOB_TOOLS.get(platform, ())
    )


def job_texts(platform: Any, tool: Any, args: dict[str, Any] | None) -> list[str]:
    """The job texts a job tool call stores (stripped, at least `MIN_CHARS` long); empty for any other call."""
    if not is_job_tool(platform, tool) or not isinstance(args, dict):
        return []
    if str(args.get("action") or "").strip().lower() in NO_TEXT_ACTIONS:
        return []
    out: set[str] = set()

    def walk(node: Any, key: str | None) -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                walk(v, k if isinstance(k, str) else None)
        elif isinstance(node, list):
            for v in node:
                walk(v, key)
        elif isinstance(node, str) and key in TEXT_KEYS:
            text = node.strip()
            if len(text) >= MIN_CHARS:
                out.add(text)

    walk(args, None)
    return sorted(out)


def job_hash(salt: str, text: str) -> str:
    return entity_hash(salt, HASH_KIND, text)


def _words(text: str) -> list[str]:
    return _WORD.findall(text.lower())


def _runs(words: list[str], n: int) -> set[tuple[str, ...]]:
    return {tuple(words[i : i + n]) for i in range(len(words) - n + 1)}


def shares_text(text: str, content: str) -> bool:
    """`text` shares a run of `SHARED_WORDS` words with `content` (all of `text` when it is shorter)."""
    words = _words(text)
    if not words:
        return False
    n = min(SHARED_WORDS, len(words))
    return bool(_runs(words, n) & _runs(_words(content), n))


def echo_forms(text: str) -> list[str]:
    """The forms a host echoes a job text in, longest first: as written, JSON escaped (ASCII or not), and Hermes's
    preview (the first `HERMES_PREVIEW` characters, then `...`) in the same forms."""
    bases = [text]
    if len(text) > HERMES_PREVIEW:
        bases.append(text[:HERMES_PREVIEW] + "...")
    forms: set[str] = set()
    for b in bases:
        forms.add(b)
        forms.add(json.dumps(b)[1:-1])
        forms.add(json.dumps(b, ensure_ascii=False)[1:-1])
    return sorted(forms, key=lambda f: (-len(f), f))


def mask_own_jobs(content: str, texts: list[str]) -> tuple[str, int]:
    """`content` with every echo of `texts` replaced by `MARKER`, and how many were replaced."""
    count = 0
    forms = sorted({f for t in texts for f in echo_forms(t)}, key=lambda f: (-len(f), f))
    for form in forms:
        n = content.count(form)
        if n:
            content = content.replace(form, MARKER)
            count += n
    return content, count
