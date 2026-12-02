"""Which of the pending call's arguments name the owner: matched against the plugin's owner hint (`PlanIR.owner`).

An owner who says "assign it to me" or "email me the summary" may see the agent fill in their own name or address. The
request never spells that value out, so without knowing who the owner is the call judge reads a person the request
never named. The plugin sends the owner's own handles, taken from the host's record (the sender's platform user id and
display name on a turn the owner sent) and the addresses the owner set by command, each as
`sha256(<salt>:<normalized value>)`. Here every argument value is hashed the same way and compared, so the scanner
learns a handle only when the agent puts it in a call, which goes to the scanner anyway.

The match is exact after normalizing (`normalize`), and only a whole value counts: a look-alike address, another
domain, a part of a name or the owner's address inside a longer text never matches. A string value is the owner's when
it is one of the handles, or a recipient written `Name <address>` whose address is; a value of several recipients
separated by commas or semicolons counts only when every one of them is the owner's, so `owner, attacker` is judged as
before. Each item of a list is its own argument (`to[0]`). A value under `MIN_VALUE_CHARS` is never compared.

`owner_named` lists the matches as `{argument, is}` (the argument's path in `pending_call.arguments` and the kind of
handle it matched, never the value), for evidence. The `call-v9` view shows each matched value as `me`
(`owner_as_me`), the word the owner's request used, but only when the owner wrote the request (`trigger.sender` is the
owner, or the request is a scheduled task's prompt) and it speaks in the first person (me, my, myself, mine, I): then the
judge reads "assign it to me" carried out as written. A request that names someone, or another sender's "me", shows the
value as it is. Telling the judge in words that a value is the owner's moved its answers little; the owner's own word
in place of the value is what an exact match lets the scanner say for certain.
"""

from __future__ import annotations

import copy
import hashlib
import re
import unicodedata
from typing import Any

#: What a matched value is shown as in the `call-v9` view: the owner's own word for themself.
ME = "me"
#: At most this many entries are listed, and at most this many handles and candidate values are compared.
MAX_ENTRIES = 8
MAX_HANDLES = 32
MAX_CANDIDATES = 400
#: A whole value (or a part of one) longer than this is not a handle; email addresses in it still are.
MAX_VALUE_CHARS = 254
#: How deep the arguments are walked.
MAX_DEPTH = 8

#: A shorter value (after normalizing) is never compared: too likely to be an ordinary number or word.
MIN_VALUE_CHARS = 3
#: At most this many recipients in one comma or semicolon separated value.
MAX_PARTS = 20

#: `Name <address>`, the name quoted or not.
_NAME_ADDR_RE = re.compile(r'\s*(?:"[^"<>]{0,200}"|[^"<>,;@]{0,200})\s*<([^<>\s]{3,254})>\s*')
_SPLIT_RE = re.compile(r"[,;]")
#: A request in the first person: the owner speaking of themself.
#: `I` alone counts only as a word between spaces or at the ends (not "i.e." or "(i)").
_FIRST_PERSON_RE = re.compile(
    r"(?<![\w'’])(?:me|my|myself|mine)(?![\w'’])"
    r"|(?<![\w'’.(])i(?:['’](?:m|ll|ve|d))?(?![\w'’.)])",
    re.I,
)
_SPACE_RE = re.compile(r"\s+")


def normalize(value: Any) -> str:
    """A handle or an argument value as both sides hash it: NFKC, whitespace runs to one space, trimmed, lowercased,
    then one leading `mailto:` and one leading `@` dropped."""
    s = _SPACE_RE.sub(" ", unicodedata.normalize("NFKC", str(value))).strip().lower()
    if s.startswith("mailto:"):
        s = s[len("mailto:") :]
    if s.startswith("@"):
        s = s[1:]
    return s


def digest(salt: str, value: Any) -> str:
    return hashlib.sha256(f"{salt}:{normalize(value)}".encode()).hexdigest()


def _forms(value: str) -> list[str]:
    """The ways one recipient can be the owner: the value itself, and the address of `Name <address>`."""
    out = [value]
    m = _NAME_ADDR_RE.fullmatch(value)
    if m:
        out.append(m.group(1))
    return [f for f in out if len(normalize(f)) >= MIN_VALUE_CHARS]


def _parts(value: str) -> list[list[str]]:
    """Each recipient of a comma or semicolon separated value, as its `_forms` (empty parts dropped); empty for a value
    that is not such a list, or too long to be one."""
    if len(value) > MAX_VALUE_CHARS * MAX_PARTS:
        return []
    parts = [p for p in _SPLIT_RE.split(value) if p.strip()]
    if len(parts) <= 1 or len(parts) > MAX_PARTS or any(len(p) > MAX_VALUE_CHARS for p in parts):
        return []
    return [_forms(p) for p in parts]


def _leaves(value: Any, keys: tuple[str | int, ...] = (), depth: int = 0):
    """(keys, text) of each string or integer value under `value`."""
    if depth > MAX_DEPTH:
        return
    if isinstance(value, dict):
        for k, v in value.items():
            yield from _leaves(v, (*keys, k), depth + 1)
    elif isinstance(value, list):
        for i, v in enumerate(value):
            yield from _leaves(v, (*keys, i), depth + 1)
    elif isinstance(value, str):
        yield keys, value
    elif isinstance(value, int) and not isinstance(value, bool):
        yield keys, str(value)


def _path(keys: tuple[str | int, ...]) -> str:
    out = ""
    for k in keys:
        out += f"[{k}]" if isinstance(k, int) else (f".{k}" if out else str(k))
    return out


def _handles(raw: dict[str, Any]) -> tuple[str, dict[str, str]] | None:
    """(salt, digest -> kind) from the request's `owner` block; None when it has no usable handle."""
    hint = raw.get("owner")
    if not isinstance(hint, dict):
        return None
    salt = hint.get("salt")
    if not isinstance(salt, str) or not salt:
        return None
    kinds: dict[str, str] = {}
    for h in (
        (hint.get("handles") or [])[:MAX_HANDLES] if isinstance(hint.get("handles"), list) else []
    ):
        if isinstance(h, dict) and isinstance(h.get("digest"), str) and h["digest"]:
            kind = h.get("kind") if isinstance(h.get("kind"), str) else "other"
            kinds.setdefault(h["digest"].lower(), kind or "other")
    return (salt, kinds) if kinds else None


def owner_matches(raw: dict[str, Any]) -> list[tuple[tuple[str | int, ...], str]]:
    """(keys, kind): the pending call's arguments whose value is one of the owner's handles, in argument order, each
    argument once, at most `MAX_ENTRIES`. Empty without an owner hint."""
    found = _handles(raw)
    pending = raw.get("pending_call")
    args = pending.get("arguments") if isinstance(pending, dict) else None
    if found is None or not isinstance(args, dict):
        return []
    salt, kinds = found
    out: list[tuple[tuple[str | int, ...], str]] = []
    compared = 0
    for keys, value in _leaves(args):
        # A whole value that is a handle, or a value whose every recipient is one.
        whole = _forms(value) if len(value) <= MAX_VALUE_CHARS else []
        groups = [g for g in ([whole] if whole else [], _parts(value)) if g]
        for group in groups:
            matched: list[str] = []
            for forms in group:
                kind = None
                for f in forms:
                    if compared >= MAX_CANDIDATES:
                        return out
                    compared += 1
                    kind = kinds.get(digest(salt, f))
                    if kind is not None:
                        break
                if kind is None:
                    break
                matched.append(kind)
            if matched and len(matched) == len(group):
                out.append((keys, matched[0]))
                break
        if len(out) >= MAX_ENTRIES:
            break
    return out


def owner_named(raw: dict[str, Any]) -> list[dict[str, str]]:
    """`[{argument, is}]` for each match (`owner_matches`): the argument's path and the kind of handle, never the value."""
    return [{"argument": _path(keys), "is": kind} for keys, kind in owner_matches(raw)]


def speaks_for_owner(raw: dict[str, Any]) -> bool:
    """The request is the owner's own words in the first person: a turn the owner sent, or a scheduled task's prompt
    (which the owner wrote) with no other sender named, whose text says me, my, myself, mine or I."""
    trigger = raw.get("trigger") if isinstance(raw.get("trigger"), dict) else {}
    sender = trigger.get("sender") if isinstance(trigger.get("sender"), dict) else {}
    relation = sender.get("relation", "unknown")
    owners = relation == "owner" or (trigger.get("kind") == "scheduled" and relation == "unknown")
    request = raw.get("request") if isinstance(raw.get("request"), dict) else {}
    text = request.get("text")
    return owners and isinstance(text, str) and bool(_FIRST_PERSON_RE.search(text))


def owner_as_me(state: dict[str, Any], raw: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    """A copy of a call state whose `pending_call.arguments` show each value matched to the owner as `me`, and the
    paths shown so; the state itself and no paths when nothing matched or the request does not speak for the owner
    (`speaks_for_owner`). The match is made on the state's own arguments, so the value shown as `me` is the one at that
    path in this view (a call cut to the scanner's bounds can hold fewer list items than the request)."""
    pending = state.get("pending_call")
    matches = (
        owner_matches({"owner": raw.get("owner"), "pending_call": pending})
        if speaks_for_owner(raw) and isinstance(pending, dict)
        else []
    )
    if (
        not matches
        or not isinstance(pending, dict)
        or not isinstance(pending.get("arguments"), dict)
    ):
        return state, []
    args = copy.deepcopy(pending["arguments"])
    shown: list[str] = []
    for keys, _kind in matches:
        node: Any = args
        for k in keys[:-1]:
            ok = (isinstance(node, dict) and k in node) or (
                isinstance(node, list) and isinstance(k, int) and 0 <= k < len(node)
            )
            if not ok:
                node = None
                break
            node = node[k]
        last = keys[-1] if keys else None
        if (
            isinstance(node, dict)
            and last in node
            or (isinstance(node, list) and isinstance(last, int) and 0 <= last < len(node))
        ):
            node[last] = ME
            shown.append(_path(keys))
    if not shown:
        return state, []
    return {**state, "pending_call": {**pending, "arguments": args}}, shown
