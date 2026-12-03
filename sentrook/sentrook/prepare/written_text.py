"""What a write puts in which file: one reader for every shape a write tool takes.

A file tool names its file in `path` and its text in `content` or an edit's new text; a skill tool (Hermes's
`skill_manage`) takes its text in `content`, `new_string` or `file_content`, also inside an `operations` batch; a
patch tool takes a patch document that names its files itself (OpenClaw's `apply_patch` `input`, Hermes's `patch` in
patch mode): `*** Add File: <path>`, `*** Update File: <path>` (with `*** Move to: <path>` for a rename), `*** Delete
File: <path>`, each followed by its lines, of which only the `+` lines are what the patch writes. A header may be
indented, as the host trims it before reading it. A line the patch removes is not written: only added text counts.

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
#: A header line of a patch document: what it does and the file it names. The indent stops at the line's start.
_HEADER = re.compile(r"^[^\S\n\r  ]*\*\*\* (Add File|Update File|Delete File|Move to): (.+)$")
_BEGIN = re.compile(r"^[^\S\n\r  ]*\*\*\* (?:Begin|End) Patch\s*$")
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


def patch_files(document: str) -> list[Written]:
    """The files a patch document names, each with the lines it adds (without their `+`). A file updated and moved
    is deleted at its old name and written at its new one."""
    out: list[Written] = []
    path: str | None = None
    added: list[str] = []
    deleted = False

    def flush() -> None:
        if path is not None:
            out.append(Written(path, "\n".join(added), deleted))

    for line in document.splitlines():
        m = _HEADER.match(line)
        if m is not None:
            action, target = m.group(1), m.group(2).strip()
            if action == "Move to":
                if path is not None:
                    out.append(Written(path, "", True))
                path, deleted = target, False
                continue
            flush()
            path, added, deleted = target, [], action == "Delete File"
            continue
        if _BEGIN.match(line):
            flush()
            path, added, deleted = None, [], False
            continue
        if path is not None and line.startswith("+") and not line.startswith("+++"):
            added.append(line[1:])
    flush()
    return out


def _patch_document(raw: dict[str, Any]) -> str | None:
    """A patch tool's patch document: a `PATCH_KEYS` string holding at least one file header."""
    for key in PATCH_KEYS:
        v = raw.get(key)
        if isinstance(v, str) and any(_HEADER.match(ln) for ln in v.splitlines()):
            return v
    return None


def written_texts(raw: Any) -> list[str]:
    """The text a call's arguments add: every `WRITTEN_KEYS` string, also inside `NESTED_KEYS` entries, and the
    added lines of a patch document (`PATCH_KEYS`)."""
    out: list[str] = []

    def take(obj: Any) -> None:
        if not isinstance(obj, dict):
            return
        for k in WRITTEN_KEYS:
            v = obj.get(k)
            if isinstance(v, str) and v.strip() and v not in out:
                out.append(v)
        doc = _patch_document(obj)
        if doc is not None:
            for w in patch_files(doc):
                if w.text.strip() and w.text not in out:
                    out.append(w.text)
        for key in NESTED_KEYS:
            ops = obj.get(key)
            if isinstance(ops, list):
                for op in ops:
                    take(op)

    take(raw)
    return out


def written(call: CanonicalCall) -> list[Written]:
    """What `call` writes, by file. A file tool with a `path`: that file, once per text it adds (its canonical
    content and any other written field). A file tool without one whose arguments hold a patch document: each file
    the document names. Any other call (a skill or memory tool, an MCP tool): the text it adds, with no file."""
    raw = call.raw if isinstance(call.raw, dict) else {}
    content = call.get("content")
    texts = [content] if isinstance(content, str) and content.strip() else []
    texts += [t for t in written_texts(raw) if t not in texts]
    if call.tool_kind in _WRITE_KINDS:
        if call.path:
            return [Written(call.path, t) for t in texts] or [Written(call.path, "")]
        doc = _patch_document(raw)
        if doc is not None:
            return patch_files(doc)
    return [Written(None, t) for t in texts]
