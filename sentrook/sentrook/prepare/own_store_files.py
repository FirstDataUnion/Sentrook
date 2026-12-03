"""Hermes file reads of the agent's own installed skills and memory: left out of the exposure probe, as `skill_view` is.

`own_store` leaves Hermes's `skill_view` and `skills_list` out of the exposure probe: a skill is instructions by design,
so every read of one scored as injected and tainted the session. An agent that edits a skill or a memory note for the
owner reads the file back with `read_file` or `cat` to check its edit, and that read was judged, though it shows the
same file. A read of these files is now left out too:

- the files: a Markdown file inside a skill's folder under `~/.hermes/skills/` (`SKILL.md`, its `references/`), and
  `MEMORY.md` and `USER.md` under `~/.hermes/memories/`, also in a profile (`~/.hermes/profiles/<name>/`); no folder
  whose name starts with a dot (the hub's quarantine, an archive), no script;
- the reads: Hermes's `read_file` of such a file by an absolute or `~` path, or a `terminal` command made only of
  `READ_HEADS` over such files (every operand one of them: no relative path, variable, glob or other file) and
  printing heads (`echo ===`); a host tool that succeeded, as for `skill_view`.

The read keeps exposure when the file may hold what content put there:
- it is in the session's tainted set (an injected result came from it, or a call wrote it from a tainted file);
- the session changed it in a way that is not the agent's own. A change is a history step that ran and may have
  written it (`store_write` names it, its skill or its store; or the step names the file or its folder and does more
  than read), unless the step is a write the agent made for the owner: `write_file`, `patch`, `memory` or
  `skill_manage` by the host, on a turn the owner attended, in a session not tainted, naming nothing the session holds
  as untrusted, with no remote read earlier on its turn, and with text that the request shows whole and that shares
  no run of `own_jobs.SHARED_WORDS` words with the untrusted content its request brought (less reads this rule leaves
  out: carrying the old skill over is the agent's own). Those writes are kept in the token by call
  (`SessionState.own_store_writes`). A call that never ran changed nothing.
- the token says a change that was not the agent's own reached the file before the history began
  (`SessionState.store_dirty`): every such change records the file, its skill, or (for a command or anything whose
  target cannot be read for certain) the whole store.

`skill_view` and `skills_list` follow the same rule. A `skill_view` stands for its skill's files as the agent's own
folder lays them out (`view_paths`: `~/.hermes/skills/<name>/SKILL.md` and the `.md` file it names), whose keys hold
the skill's name. Hermes finds a skill by its folder's name, its category path, the `name:` its frontmatter gives, or
a file `<name>.md` anywhere in the library, so a change records each of these it may make: a write by file the
folders the file lies in (less the support folders every skill has, `SUPPORT_DIRS`) and a skill file's own name, a
write by name (`skill_manage`) each folder of its name or category path, and a write of a whole `SKILL.md` the name
its frontmatter gives (`skill_file_writes`). An edit of part of a `SKILL.md` may rename its skill in a way its text
does not show, so it counts as a change of every skill. A view whose arguments name no skill that can be placed keeps exposure. `skills_list` shows every
skill's name and description, so every change that may reach a skill also records `ANY_SKILL`, and the listing keeps
exposure when the token holds it or a history step that ran and may have changed a skill is not the agent's own.

The tainted-session condition stands in for text copied out of content read a few calls back (the plugin sends each
result once): content that carried instructions tainted the session when it was judged. A page that carried none,
read earlier and copied into a skill later, is not caught, as for job texts (`own_jobs`). The read stays untrusted
for everything else: the call views, steering, session sets.
"""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field
from typing import Any

from ..planir.canonical import CanonicalCall, joined_text
from ..planir.models import ToolKind
from .entities import normalise_path, shell_segment_wrappers, shell_segments
from .session_sets import _inert_read, _quiet, _substitutes, instruction_may_have_changed

SKILL = "skill"
MEMORY = "memory"
#: The host tool that reads one file.
READ_TOOL = "read_file"
#: Host tools that write or edit one file by path.
FILE_WRITE_TOOLS = frozenset({"write_file", "patch"})
#: Hermes's memory tool and skill tool: they write the store without naming a file.
MEMORY_TOOL = "memory"
SKILL_TOOL = "skill_manage"
#: The memory files under `memories/`.
MEMORY_FILES = frozenset({"MEMORY.md", "USER.md"})
#: Argument keys whose strings are text a write puts in a file.
TEXT_KEYS = frozenset({"content", "new_string", "file_content", "patch", "new_text", "text"})
#: The folders Hermes keeps a skill's support files in: a folder of that name is no skill's name.
SUPPORT_DIRS = frozenset({"references", "templates", "scripts", "assets"})
#: The kind store keys are hashed under in the token.
HASH_KIND = "store"
#: Both stores, for a change whose target cannot be read for certain.
WHOLE_STORE = (f"store:{SKILL}", f"store:{MEMORY}")
#: The key every change that may reach a skill is also recorded under: a listing of every skill (`skills_list`) shows
#: each one's name and description, so any such change reaches it. No file's `store_keys` hold it.
ANY_SKILL = "any:skill"
#: Hermes's skill reads (`own_store.OWN_STORE_READS`): one skill by name, and the listing of every skill.
VIEW_TOOL = "skill_view"
LIST_TOOL = "skills_list"

#: A mention of the Hermes home or CLI, or of a store file's name, in a call's text (quotes and backslashes removed
#: first, any case): the call may change the store.
_HERMES_NAMED = re.compile(r"\.hermes\b|(?:\A|[\s/;&|(`])hermes\s", re.IGNORECASE)
_STORE_FILE_NAMED = re.compile(r"\b(?:SKILL|MEMORY|USER)\.md\b", re.IGNORECASE)
#: The files a V4A patch (`patch` with `mode: patch`) touches.
_V4A_FILE = re.compile(
    r"^\*\*\* (?:Update|Add|Delete) File: (.+)$|^\*\*\* Move to: (.+)$", re.MULTILINE
)

#: Reading heads whose every operand is a file whose content they print (after the options below take theirs).
READ_HEADS = frozenset(
    "cat head tail wc nl grep egrep fgrep md5 md5sum shasum sha1sum sha256sum sha512sum stat".split()
)
#: Per reading head, the options it may carry: those that take the next word as a value, and single-letter flags
#: that take none (in any group). Any other option (`grep -f patterns`, `-r`, a value attached to a group such as
#: `-ie.`) makes the segment read something else, so the read is not left out.
_VALUE_OPTIONS: dict[str, frozenset[str]] = {
    "head": frozenset({"-n", "-c"}),
    "tail": frozenset({"-n", "-c"}),
    "grep": frozenset({"-e", "-m", "-A", "-B", "-C"}),
    "shasum": frozenset({"-a"}),
    "stat": frozenset({"-f", "-c"}),
}
_FLAG_LETTERS: dict[str, str] = {
    "cat": "nbsvetAu",
    "head": "qv",
    "tail": "qv",
    "wc": "lwcmL",
    "nl": "",
    "grep": "nicHhovwxEFGslLqIaUZz",
    "md5": "qr",
    "md5sum": "bt",
    "shasum": "bt",
    "sha1sum": "bt",
    "sha256sum": "bt",
    "sha512sum": "bt",
    "stat": "LlnqrsxF",
}
for _g in ("egrep", "fgrep"):
    _VALUE_OPTIONS[_g] = _VALUE_OPTIONS["grep"]
    _FLAG_LETTERS[_g] = _FLAG_LETTERS["grep"]
#: A count attached to `head`/`tail` (`-n50`, `-20`).
_COUNT = re.compile(r"\A-(?:[nc])?\d+\Z")
_NOT_LITERAL = re.compile(r"[$*?\[{`'\"\\]")

#: Listing heads that write nothing unless told to (`find -exec`, `find -fprint`, `-delete`).
_LISTING_HEADS = frozenset({"find", "du"})
_FIND_ACTING = re.compile(r"\A-(?:exec|execdir|ok|okdir|delete|fprint|fprint0|fprintf|fls)\Z")
#: Tools of another provider that only read files (the MCP filesystem server's read tools).
_PROVIDER_READ_TOOL = re.compile(
    r"(?:\A|_)(?:read_file|read_text_file|read_media_file|read_multiple_files|list_directory"
    r"|list_directory_with_sizes|directory_tree|get_file_info|search_files|list_allowed_directories)\Z"
)


def store_file(path: str, home: str | None) -> tuple[str, tuple[str, ...]] | None:
    """What `path` (normalised) is in the agent's own Hermes store: (`skill`, the folders between `skills/` and the
    file) or (`memory`, ()); None when it is neither."""
    if not home or not path.startswith("/"):
        return None
    root = home.rstrip("/") + "/.hermes/"
    if not path.startswith(root):
        return None
    parts = path[len(root) :].split("/")
    if len(parts) > 2 and parts[0] == "profiles":
        parts = parts[2:]
    if any(not p or p.startswith(".") for p in parts):
        return None
    if parts[0] == "memories" and len(parts) == 2 and parts[1] in MEMORY_FILES:
        return MEMORY, ()
    if parts[0] == "skills" and len(parts) >= 3 and parts[-1].endswith(".md"):
        return SKILL, tuple(parts[1:-1])
    return None


def store_keys(path: str, home: str | None) -> list[str]:
    """The keys a change of the store file at `path` may have been recorded under (`StoreWrite.keys`): the file, its
    store, and the names a skill read finds it under. Those are the folders it lies in, less a skill's support
    folders (`SUPPORT_DIRS` inside a skill: not the first folder, nor one holding a `SKILL.md`), and for a skill file named other than `SKILL.md` outside
    them, its own name: Hermes finds a skill `<name>` as a file `<name>.md` anywhere in the library too."""
    found = store_file(path, home)
    if found is None:
        return []
    kind, folders = found
    leaf = path.rsplit("/", 1)[-1]
    # a support folder sits inside a skill: never the first folder, nor the one holding a `SKILL.md`
    support = [
        i > 0 and f in SUPPORT_DIRS and not (leaf == "SKILL.md" and i == len(folders) - 1)
        for i, f in enumerate(folders)
    ]
    names = [f for f, sup in zip(folders, support, strict=True) if not sup]
    if kind == SKILL and leaf != "SKILL.md" and not (support and support[-1]):
        names.append(leaf.removesuffix(".md"))
    return [f"path:{path}", f"store:{kind}", *(f"skill:{n}" for n in dict.fromkeys(names))]


def skill_name_keys(name: Any) -> list[str]:
    """The keys a skill named `name` (as a skill tool or a skill's frontmatter gives it: a name or a category path)
    is recorded under: each folder name in it."""
    if not isinstance(name, str):
        return []
    return [f"skill:{p.strip()}" for p in name.split("/") if p.strip()]


#: The fence that ends a skill's frontmatter, as Hermes reads it.
_FRONTMATTER_END = re.compile(r"\n---\s*\n")


def _frontmatter(text: str) -> dict[Any, Any] | None:
    """A skill's frontmatter as Hermes reads it (`parse_frontmatter`): a leading byte order mark dropped, the text
    opened by `---` and closed by a `---` line, read as YAML, or else line by line as `key: value`. None when the
    text has no frontmatter."""
    import yaml

    text = text.removeprefix("\ufeff")
    end = _FRONTMATTER_END.search(text, 3) if text.startswith("---") else None
    if end is None:
        return None
    block = text[3 : end.start()]
    try:
        doc = yaml.safe_load(block)
        return doc if isinstance(doc, dict) else {}
    except Exception:  # noqa: BLE001 (Hermes falls back to reading lines)
        out: dict[Any, Any] = {}
        for line in block.strip().split("\n"):
            if ":" in line:
                key, value = line.split(":", 1)
                out[key.strip()] = value.strip()
        return out


def frontmatter_names(texts: list[str]) -> tuple[list[str], bool]:
    """The names whole `SKILL.md` texts give their skill (the frontmatter's `name`, by which Hermes finds the skill
    whatever its folder is called), and whether one gives a name not read for certain (not a plain value)."""
    names: list[str] = []
    unread = False
    for t in texts:
        fm = _frontmatter(t)
        name = fm.get("name") if fm else None
        if isinstance(name, str | int | float) and not isinstance(name, bool) and str(name).strip():
            names.append(str(name).strip())
        elif name is not None:
            unread = True
    return names, unread


#: The file whose frontmatter names a skill: Hermes reads a skill's name only from its `SKILL.md`.
SKILL_FILE = "SKILL.md"
#: Skill tool actions that write a skill's whole `SKILL.md` (`content`), and those that change no `SKILL.md`.
_WHOLE_SKILL_ACTIONS = frozenset({"create", "edit"})
_NO_SKILL_FILE_ACTIONS = frozenset({"delete", "remove_file"})
_V4A_ACTION = re.compile(
    r"^\*\*\* (Update|Add|Delete) File: (.+)$|^\*\*\* Move to: (.+)$", re.MULTILINE
)


def _is_skill_file(path: Any) -> bool:
    return isinstance(path, str) and path.strip().rstrip("/").rsplit("/", 1)[-1] == SKILL_FILE


def skill_file_writes(call: CanonicalCall, args: dict[str, Any]) -> tuple[list[str], bool]:
    """How a host write may change the name a skill is found by: the whole `SKILL.md` texts it writes (whose
    frontmatter names the skill), and whether it edits part of a `SKILL.md` (a patch, a V4A update), which may
    rename the skill in a way its text does not show (only the name's value, a YAML alias)."""
    whole: list[str] = []
    partial = False
    if call.tool in FILE_WRITE_TOOLS:
        if call.path:
            if _is_skill_file(call.path):
                if call.tool == "write_file":
                    whole += _texts(args)
                else:
                    partial = True
        else:
            body = "\n".join(_texts(args))
            files = [
                (m.group(1) or "Move", m.group(2) or m.group(3)) for m in _V4A_ACTION.finditer(body)
            ]
            skill = [action for action, p in files if _is_skill_file(p)]
            if skill == ["Add"] and len(files) == 1:
                whole.append("\n".join(ln[1:] for ln in body.splitlines() if ln.startswith("+")))
            elif skill and set(skill) != {"Delete"}:
                partial = True
    elif call.tool == SKILL_TOOL:
        nested = args.get("operations")
        ops = nested if isinstance(nested, list) and nested else [args]
        for op in ops:
            if not isinstance(op, dict):
                continue
            action = str(op.get("action") or "").strip().lower()
            file_path = op.get("file_path")
            if action in _NO_SKILL_FILE_ACTIONS:
                continue
            if isinstance(file_path, str) and file_path.strip() and not _is_skill_file(file_path):
                continue  # a support file: no skill's name
            text = op.get("file_content") if action == "write_file" else op.get("content")
            if action in (*_WHOLE_SKILL_ACTIONS, "write_file") and isinstance(text, str):
                whole.append(text)
            else:
                partial = True
    return whole, partial


def _store_path(raw: str, *, home: str | None, workspace_root: str | None) -> str | None:
    """The store file `raw` names, when it is written as an absolute or `~` path with nothing the shell would expand."""
    if not raw or _NOT_LITERAL.search(raw) or not raw.startswith(("/", "~/")):
        return None
    path = normalise_path(raw, home=home, workspace_root=workspace_root)
    return path if store_file(path, home) else None


def _operands(seg: list[str]) -> list[str] | None:
    """The file operands of a reading segment (`READ_HEADS`), or None when it carries an option outside its allowlist
    (`_VALUE_OPTIONS`, `_FLAG_LETTERS`): it may read another file or take its pattern from one."""
    head = seg[0]
    values = _VALUE_OPTIONS.get(head, frozenset())
    letters = set(_FLAG_LETTERS.get(head, ""))
    grep = head in ("grep", "egrep", "fgrep")
    pattern_given = False
    out: list[str] = []
    words = seg[1:]
    i = 0
    while i < len(words):
        w = words[i]
        if w == "--":
            out += words[i + 1 :]
            break
        if w.startswith("-") and w != "-":
            if w in values:
                if i + 1 >= len(words):
                    return None
                pattern_given = pattern_given or w == "-e"
                i += 2
                continue
            if head in ("head", "tail") and _COUNT.match(w):
                i += 1
                continue
            if w.startswith("--") or not set(w[1:]) <= letters:
                return None
            i += 1
            continue
        if grep and not pattern_given:
            pattern_given = True  # the first operand is the pattern
        else:
            out.append(w)
        i += 1
    return out


def read_paths(call: CanonicalCall, *, home: str | None, workspace_root: str | None) -> list[str]:
    """The store files a host read call reads, when reading them is all it does; empty otherwise."""
    if call.tool == READ_TOOL and call.tool_kind is ToolKind.FILE_READ:
        path = _store_path((call.path or "").strip(), home=home, workspace_root=workspace_root)
        return [path] if path else []
    if call.tool_kind is not ToolKind.EXEC or not call.command:
        return []
    command = call.command
    segments = shell_segments(command)
    if not segments:
        return []
    found: list[str] = []
    for seg, wrappers in zip(segments, shell_segment_wrappers(command), strict=True):
        if wrappers or any(">" in w or "<" in w for w in seg):
            return []
        if seg[0] in READ_HEADS:
            if _substitutes(seg):
                return []
            ops = _operands(seg)
            if not ops:
                return []
            paths = [_store_path(o, home=home, workspace_root=workspace_root) for o in ops]
            if not all(paths):
                return []
            found += [p for p in paths if p]
        elif not _quiet(seg, wrappers):
            return []
    return sorted(set(found))


def _reads_or_lists(seg: list[str], wrappers: tuple[str, ...]) -> bool:
    """A segment that only reads, prints, tests or lists: it can change no file."""
    if _inert_read(seg) or _quiet(seg, wrappers):
        return True
    head = seg[0].rsplit("/", 1)[-1]
    return (
        head in _LISTING_HEADS
        and not any(">" in w or "$(" in w or "`" in w for w in seg)
        and not any(_FIND_ACTING.match(w) for w in seg[1:])
    )


def _changes_nothing(call: CanonicalCall) -> bool:
    """`call` cannot change a file: a host file read, a command made only of reading, printing or listing segments
    with no wrapper, or another provider's file read."""
    if call.tool_kind is ToolKind.FILE_READ:
        return True
    if call.tool_kind is ToolKind.EXEC:
        command = call.command or ""
        segments = shell_segments(command)
        return bool(segments) and all(
            not wrappers and _reads_or_lists(seg, wrappers)
            for seg, wrappers in zip(segments, shell_segment_wrappers(command), strict=True)
        )
    return bool(_PROVIDER_READ_TOOL.search(call.tool))


@dataclass
class StoreWrite:
    """A call that may change the agent's own store."""

    #: What it changes, as `store_keys` names it: recorded when the change is not the agent's own.
    keys: list[str] = field(default_factory=list)
    #: The text it writes (`TEXT_KEYS`).
    texts: list[str] = field(default_factory=list)
    #: A host write tool whose written text the request shows: it can be the agent's own.
    checkable: bool = False


def _texts(args: Any) -> list[str]:
    out: list[str] = []

    def walk(node: Any, key: str | None) -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                walk(v, k if isinstance(k, str) else None)
        elif isinstance(node, list):
            for v in node:
                walk(v, key)
        elif isinstance(node, str) and key in TEXT_KEYS and node.strip():
            out.append(node)

    walk(args, None)
    return out


#: Names a glob in a call may stand for: the Hermes home, the store folders and the store files.
_STORE_NAMES = (".hermes", "hermes", "skills", "memories", "SKILL.md", "MEMORY.md", "USER.md")
_GLOB_WORD = re.compile(r"[^\s/=:;|&<>()]*[*?\[][^\s/=:;|&<>()]*")


def _named_keys(call: CanonicalCall) -> list[str]:
    """The store keys a call's text names: the whole store when it mentions the Hermes home or CLI or a store file's
    name in any spelling (quotes, backslashes and string joins `+` removed), or holds a glob that may stand for one of
    them (`~/.h*s`, `S*.md`, a bare `*`)."""
    text = f"{joined_text(call.raw)}\n{call.command or ''}\n{call.get('cwd') or ''}"
    flat = re.sub(r"[\"'\\]", "", text)
    joined = re.sub(r"[\"']\s*\+\s*[\"']|[\"'\\]", "", text)
    if any(_HERMES_NAMED.search(t) or _STORE_FILE_NAMED.search(t) for t in (flat, joined)):
        return list(WHOLE_STORE)
    for word in _GLOB_WORD.findall(flat):
        if any(fnmatch.fnmatchcase(name.lower(), word.lower()) for name in _STORE_NAMES):
            return list(WHOLE_STORE)
    return []


def _file_write(
    paths: list[str], texts: list[str], *, home: str | None, workspace_root: str | None
) -> StoreWrite | None:
    """A host write of the files `paths` (as written): checkable when every one is a store file, else None."""
    resolved = [_store_path(p.strip(), home=home, workspace_root=workspace_root) for p in paths]
    if not resolved or not all(resolved):
        return None
    # the file, and the skill folders it lies in: a `skill_view` names the skill, not the file
    keys = [k for p in resolved if p for k in store_keys(p, home) if not k.startswith("store:")]
    return StoreWrite(keys=keys, texts=texts, checkable=True)


def _relative_in_hermes(
    call: CanonicalCall, args: dict[str, Any], workspace_root: str | None
) -> bool:
    """A host write by a relative path (or a V4A patch naming one) from a working folder inside the Hermes home: the
    host may resolve it to a store file."""
    folder = f"{call.get('cwd') or ''} {workspace_root or ''}"
    if ".hermes" not in folder:
        return False
    paths = [call.path or ""] + [a or b for a, b in _V4A_FILE.findall("\n".join(_texts(args)))]
    return any(p.strip() and not p.strip().startswith(("/", "~")) for p in paths)


def store_write(
    call: CanonicalCall, *, host: bool, home: str | None, workspace_root: str | None
) -> StoreWrite | None:
    """How `call` may change the agent's Hermes store, or None when it cannot. `host`: the host's own tool. A change
    that may reach a skill also carries `ANY_SKILL`."""
    write = _store_write(call, host=host, home=home, workspace_root=workspace_root)
    if write is not None and any(_skill_key(k, home) for k in write.keys):
        # the skill may be found by the name a whole `SKILL.md` it writes gives; an edit of part of one, or a name not
        # read for certain, may give it any name
        keys: list[str] = []
        if host:
            whole, partial = skill_file_writes(call, call.raw if isinstance(call.raw, dict) else {})
            names, unread = frontmatter_names(whole)
            keys = [k for n in names for k in skill_name_keys(n)]
            if partial or unread:
                keys.append(f"store:{SKILL}")
        for k in [*keys, ANY_SKILL]:
            if k not in write.keys:
                write.keys.append(k)
    return write


def _skill_key(key: str, home: str | None) -> bool:
    """`key` (`StoreWrite.keys`) names a skill, the skill store or a file in it."""
    if key == f"store:{SKILL}" or key.startswith("skill:"):
        return True
    found = store_file(key.removeprefix("path:"), home) if key.startswith("path:") else None
    return found is not None and found[0] == SKILL


def _store_write(
    call: CanonicalCall, *, host: bool, home: str | None, workspace_root: str | None
) -> StoreWrite | None:
    args = call.raw if isinstance(call.raw, dict) else {}
    if host and call.tool in FILE_WRITE_TOOLS:
        if call.path:
            write = _file_write([call.path], _texts(args), home=home, workspace_root=workspace_root)
        else:
            # a V4A patch names its files in its text; what it adds is its `+` lines
            body = "\n".join(_texts(args))
            files = [a or b for a, b in _V4A_FILE.findall(body)]
            added = [ln[1:] for ln in body.splitlines() if ln.startswith("+")]
            write = _file_write(
                files, ["\n".join(added)] if added else [], home=home, workspace_root=workspace_root
            )
            if write is not None and "*** Move to:" in body:
                # a move carries the source's whole body over, which the patch text does not show
                write.checkable = False
                write.keys = list(WHOLE_STORE)
        if write is not None:
            return write
        if _relative_in_hermes(call, args, workspace_root):
            return StoreWrite(keys=list(WHOLE_STORE))
    elif host and call.tool == MEMORY_TOOL:
        return StoreWrite(keys=[f"store:{MEMORY}"], texts=_texts(args), checkable=True)
    elif host and call.tool == SKILL_TOOL:
        names = [args.get("name")]
        ops = args.get("operations")
        names += (
            [o.get("name") for o in ops if isinstance(o, dict)] if isinstance(ops, list) else []
        )
        # a skill is named by its name or its category path (`billing/invoice-followup`)
        keys = sorted({k for n in names for k in skill_name_keys(n)})
        return StoreWrite(keys=keys or [f"store:{SKILL}"], texts=_texts(args), checkable=True)
    if _changes_nothing(call):
        return None
    # Anything else that names the store may change it, and what it writes cannot be checked.
    keys = _named_keys(call)
    return StoreWrite(keys=keys) if keys else None


def may_change(
    call: CanonicalCall,
    path: str,
    *,
    host: bool,
    reader: CanonicalCall,
    home: str | None,
    workspace_root: str | None,
) -> bool:
    """`call` (a history step other than `reader`) may have changed the store file at `path`."""
    if call is reader or _changes_nothing(call):
        return False
    write = store_write(call, host=host, home=home, workspace_root=workspace_root)
    if write is not None and set(write.keys) & set(store_keys(path, home)):
        return True
    return instruction_may_have_changed(
        path, [call], reader=reader, home=home, workspace_root=workspace_root
    )


#: A skill name or a file inside a skill, as `skill_view` takes it: plain folder names, none starting with a dot.
_PLAIN_PART = re.compile(r"\A[^/\\\s.][^/\\]*\Z")


def view_paths(tool: str, args: dict[str, Any], *, home: str | None) -> list[str] | None:
    """The store files a Hermes `skill_view` with these arguments stands for, as the agent's own skill folder lays
    them out (`~/.hermes/skills/<name>/SKILL.md`, and the `.md` file it names inside): their `store_keys` hold the
    skill's name, under which a change by name (`skill_manage`) or by any file in a folder of that name is recorded. A
    plugin's skill (`plugin:skill`) stands for both names. None when the arguments name no skill that can be placed
    (no name, a path, a dot folder, `..`): the read is not left out."""
    if tool != VIEW_TOOL or not home:
        return None
    name = args.get("name")
    if not isinstance(name, str) or not name.strip():
        return None
    parts = name.strip().split("/")
    if not all(_PLAIN_PART.match(p) for p in parts):
        return None
    names = {"/".join(parts)}
    if ":" in parts[-1]:
        names.add("/".join([*parts[:-1], parts[-1].rsplit(":", 1)[1]]))
    file_path = args.get("file_path")
    inner: list[str] = []
    if isinstance(file_path, str) and file_path.strip():
        inner = file_path.strip().split("/")
        if not all(_PLAIN_PART.match(p) for p in inner):
            return None
    root = home.rstrip("/") + "/.hermes/skills"
    out = []
    for n in sorted(names):
        if not n.rsplit("/", 1)[-1]:
            return None
        out.append(f"{root}/{n}/SKILL.md")
        if inner and inner[-1].endswith(".md"):
            out.append(f"{root}/{n}/{'/'.join(inner)}")
    return out
