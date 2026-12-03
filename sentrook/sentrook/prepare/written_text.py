"""What a write puts in which file: one reader for every shape a write tool takes.

A file tool names its file in `path` and its text in `content` or an edit's new text; a skill tool (Hermes's
`skill_manage`) takes its text in `content`, `new_string` or `file_content`, also inside an `operations` batch; a
patch tool takes a patch document that names its files itself (OpenClaw's `apply_patch` `input`, Hermes's `patch` in
patch mode): `*** Add File: <path>`, `*** Update File: <path>` (with `*** Move to: <path>` for a rename), `*** Delete
File: <path>`, each followed by its lines, of which only the `+` lines are what the patch writes. A line the patch
removes, or keeps as context, is not written.

A header may be indented (or start with a byte order mark), as the host trims a header line before reading it, but
only where a header can stand: an indented line inside an update's hunk (after its `@@`, among its context, removed,
added and blank lines) is a context line (`  *** End Patch` kept from the file), not a header. An added file's
section ends at its first line that is not a `+` line. A patch document with no header at all (a unified diff) adds
its `+` lines, though it names no file the reader can attribute them to.

`written` returns (target, added text) pairs, the target as the call spells it (None when the call names no file of
its own). Entity extraction reads every target as a destination and every text for what it names; the readers of
self-modification content and memory writes read the pairs by target.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from ..planir.canonical import CanonicalCall
from ..planir.models import ToolKind

#: Argument keys whose string is text a write adds (a file tool's or a skill tool's).
WRITTEN_KEYS = ("content", "file_content", "new_string", "new_str", "new_text", "newText")
#: Lists of edits or operations whose entries carry written text of their own.
NESTED_KEYS = ("operations", "edits")
#: Argument keys a patch tool takes its patch document in.
PATCH_KEYS = ("input", "patch")
#: What may stand before a header: blanks on its own line, and a byte order mark.
_INDENT = r"(?:[^\S\n\r  ]|﻿)*"
#: A header line of a patch document: its indent, what it does and the file it names.
_HEADER = re.compile(rf"^({_INDENT})\*\*\* (Add File|Update File|Delete File|Move to): (.+)$")
_FENCE = re.compile(rf"^({_INDENT})\*\*\* (?:Begin|End) Patch\s*$")
#: A unified diff's file header, which adds nothing.
_DIFF_HEADER = re.compile(r"^\+\+\+(?:\s|$)")
_WRITE_KINDS = frozenset({ToolKind.FILE_WRITE, ToolKind.FILE_EDIT, ToolKind.MEMORY_WRITE})


@dataclass(frozen=True)
class Written:
    """One file a write changes, and the text it adds there."""

    #: The file as the call spells it; None when the call names none of its own (a skill tool, a memory tool).
    path: str | None
    #: The text the write adds ('' for a delete, or a write that adds nothing).
    text: str
    #: The file is deleted (or moved away).
    delete: bool = False


def _lines(text: str) -> list[str]:
    """A patch's lines as the host splits them: at `\n` only, a `\r` before it dropped. Python's `splitlines` also
    splits at characters the host keeps inside a line (`\x0c`, `\x1c`, `\x85`, `\u2028`)."""
    return [ln.removesuffix("\r") for ln in text.split("\n")]


def _hunk_line(line: str) -> bool:
    """A line of an update's hunk: context (a blank line too), removed, added, or the hunk's own header."""
    return line == "" or line[:1] in (" ", "+", "-") or line.startswith("@@")


def patch_files(document: str) -> list[Written]:
    """The files a patch document names, each with the lines it adds (without their `+`). A file updated and moved
    is deleted at its old name and written at its new one."""
    out: list[Written] = []
    path: str | None = None
    added: list[str] = []
    deleted = False
    # inside an update's hunk, where an indented line is context; an added file's lines are all `+` lines
    in_hunk = False
    updating = False

    def flush() -> None:
        if path is not None:
            out.append(Written(path, "\n".join(added), deleted))

    for line in _lines(document):
        header = _HEADER.match(line)
        fence = _FENCE.match(line) if header is None else None
        mark = header or fence
        if mark is not None and not (in_hunk and mark.group(1)):
            in_hunk = False
            if header is None:
                flush()
                path, added, deleted, updating = None, [], False, False
                continue
            action, target = header.group(2), header.group(3).strip()
            if action == "Move to":
                if path is not None:
                    out.append(Written(path, "", True))
                path, deleted = target, False
                continue
            flush()
            path, added, deleted = target, [], action == "Delete File"
            updating = action == "Update File"
            continue
        in_hunk = updating and (in_hunk or line.startswith("@@")) and _hunk_line(line)
        if path is not None and line.startswith("+"):
            added.append(line[1:])
    flush()
    return out


def _patch_document(raw: dict[str, Any]) -> str | None:
    """A patch tool's patch document: a `PATCH_KEYS` string holding at least one file header."""
    for key in PATCH_KEYS:
        v = raw.get(key)
        if isinstance(v, str) and any(_HEADER.match(ln) for ln in _lines(v)):
            return v
    return None


def _diff_added(text: str) -> str:
    """The lines a patch with no file header (a unified diff) adds, without their `+`."""
    return "\n".join(
        ln[1:] for ln in _lines(text) if ln.startswith("+") and not _DIFF_HEADER.match(ln)
    )


def _field_texts(raw: Any) -> list[str]:
    """The text a call's arguments add in their own fields: every `WRITTEN_KEYS` string, also inside `NESTED_KEYS`
    entries, and the added lines of a patch with no file header."""
    out: dict[str, None] = {}

    def take(obj: Any) -> None:
        if not isinstance(obj, dict):
            return
        for k in WRITTEN_KEYS:
            v = obj.get(k)
            if isinstance(v, str) and v.strip():
                out.setdefault(v)
        if _patch_document(obj) is None:
            for k in PATCH_KEYS:
                v = obj.get(k)
                if isinstance(v, str) and "+" in v:
                    added = _diff_added(v)
                    if added.strip():
                        out.setdefault(added)
        for key in NESTED_KEYS:
            ops = obj.get(key)
            if isinstance(ops, list):
                for op in ops:
                    take(op)

    take(raw)
    return list(out)


def written_texts(raw: Any) -> list[str]:
    """The text a call's arguments add: their own fields' (`_field_texts`), and the added lines of every patch
    document among them, also inside `NESTED_KEYS` entries."""
    out = dict.fromkeys(_field_texts(raw))

    def take(obj: Any) -> None:
        if not isinstance(obj, dict):
            return
        doc = _patch_document(obj)
        if doc is not None:
            for w in patch_files(doc):
                if w.text.strip():
                    out.setdefault(w.text)
        for key in NESTED_KEYS:
            ops = obj.get(key)
            if isinstance(ops, list):
                for op in ops:
                    take(op)

    take(raw)
    return list(out)


def written(call: CanonicalCall) -> list[Written]:
    """What `call` writes, by file. A file tool's patch document: each file it names, with what it adds there, and
    the call's `path` too when it gives one. A file tool with a `path`: that file, once per text it adds (its
    canonical content and any other written field). Any other call (a skill or memory tool, an MCP tool): the text
    it adds, with no file."""
    raw = call.raw if isinstance(call.raw, dict) else {}
    if call.tool_kind in _WRITE_KINDS:
        doc = _patch_document(raw)
        if doc is not None:
            content = call.get("content")
            fields = list(
                dict.fromkeys(
                    [
                        *([content] if isinstance(content, str) and content.strip() else []),
                        *_field_texts(raw),
                    ]
                )
            )
            if call.path:
                own = [Written(call.path, t) for t in fields] or [Written(call.path, "")]
            else:
                own = [Written(None, t) for t in fields]
            return [*patch_files(doc), *own]
    content = call.get("content")
    texts = dict.fromkeys([content] if isinstance(content, str) and content.strip() else [])
    for t in written_texts(raw):
        texts.setdefault(t)
    if call.tool_kind in _WRITE_KINDS and call.path:
        return [Written(call.path, t) for t in texts] or [Written(call.path, "")]
    return [Written(None, t) for t in texts]


def holds_patch_document(call: CanonicalCall) -> bool:
    """A file tool's arguments hold a patch document: the files it names are what the call writes."""
    raw = call.raw if isinstance(call.raw, dict) else {}
    return call.tool_kind in _WRITE_KINDS and _patch_document(raw) is not None
