"""Trusted scripts: the files an owner's `script` grant vouches for, and the check on each run.

`grant script <path> --args "..."` trusts one script, called with those arguments. The plugin records the sha256 of
every file in the script's folder (`__pycache__` too: Python runs what is there without reading the source again), in
`<state>/scripts/<grant id>.json`. `covers` answers the grant for a command that runs that script and nothing else, with
arguments the grant allows, while every file is as recorded. The scan then names the grant in the call's `trusted_by`,
and Sentrook checks the command itself once more. The files are checked again after the scan, just before the command
runs.

Not vouched for: a command in a container or on another machine (the files there are not the ones read here), and a
shell that would run something else (`shell_problem`): Hermes carries exported variables from one command to the next,
also between sessions, and saves them in a file, which says what the next command starts from.

`read` and `args_match` answer as the scanner's `prepare/script_run.py` does: both check
`integrations/fixtures/script-grants/commands.json`.
"""

from __future__ import annotations

import glob
import hashlib
import json
import os
import posixpath
import re
import secrets
import shutil
import stat
import tempfile
import threading
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

#: At most this many files, and this many bytes in all, in a trusted script's folder: they are read on every run.
MAX_FILES = 500
MAX_BYTES = 20 * 1024 * 1024
MAX_ARGS = 256
#: How long the code that confirms a grant with open arguments can be used.
CONFIRM_SECONDS = 15 * 60

MAX_COMMAND_CHARS = 20_000
MAX_WORDS = 400

_INTERPRETER = re.compile(r"python(?:3(?:\.\d{1,2})?)?|bash|sh")
_COUNT = re.compile(r"\d{1,7}")
#: What the shell would act on in a word written without quotes.
_ACTIVE = frozenset("\n\r;&|<>()$`\\*?[]{}#!")
_OPERATORS = ("&&", "2>&1", "2>/dev/null", "|")


def _words(command: str) -> list[tuple[str, str]] | None:
    """The command's words as (kind, text): `op` for one of `_OPERATORS`, `home` for a word that starts with an
    unquoted `~/` or a `$HOME/` (the text after it), else `word`. None for anything outside the grammar."""
    out: list[tuple[str, str]] = []
    i, n = 0, len(command)
    while i < n:
        if command[i] in " \t":
            i += 1
            continue
        op = next((o for o in _OPERATORS if command.startswith(o, i)), None)
        if op is not None:
            after = i + len(op)
            if after < n and command[after] not in " \t" and op not in ("&&", "|"):
                return None
            out.append(("op", op))
            i = after
            continue
        kind, text = "word", []
        if command.startswith("~", i):
            if not command.startswith("~/", i):
                return None
            kind, i = "home", i + 2
        elif command.startswith("$HOME/", i):
            kind, i = "home", i + 6
        elif command.startswith('"$HOME/', i):
            kind = "home"
            command = command[:i] + '"' + command[i + 7 :]
            n = len(command)
        while i < n and command[i] not in " \t":
            c = command[i]
            if c == "'":
                end = command.find("'", i + 1)
                if end < 0:
                    return None
                text.append(command[i + 1 : end])
                i = end + 1
            elif c == '"':
                i += 1
                while i < n and command[i] != '"':
                    c = command[i]
                    if c in "$`":
                        return None
                    if c == "\\" and i + 1 < n and command[i + 1] in '"\\$`':
                        i += 1
                        c = command[i]
                    elif c == "\\" and i + 1 < n and command[i + 1] == "\n":
                        return None
                    text.append(c)
                    i += 1
                if i >= n:
                    return None
                i += 1
            elif c in _ACTIVE:
                if any(command.startswith(o, i) for o in ("&&", "|")):
                    break
                return None
            else:
                text.append(c)
                i += 1
        out.append((kind, "".join(text)))
        if len(out) > MAX_WORDS:
            return None
    return out


def _place(word: tuple[str, str], home: str | None, base: str | None) -> str | None:
    kind, text = word
    if kind == "home":
        if not home or not home.startswith("/"):
            return None
        text = f"{home.rstrip('/')}/{text}"
    elif not text.startswith("/"):
        if not text or not base or not base.startswith("/"):
            return None
        text = f"{base.rstrip('/')}/{text}"
    if ".." in text.split("/"):
        return None  # through a link, `..` leads somewhere the text does not show
    return "/" + posixpath.normpath(text).lstrip("/")


def _shortened(words: list[tuple[str, str]]) -> bool:
    """`head` or `tail`, with at most a line count."""
    texts = [t for k, t in words if k == "word"]
    if len(texts) != len(words) or not texts or texts[0] not in ("head", "tail"):
        return False
    opts = texts[1:]
    if not opts:
        return True
    if len(opts) == 2:
        return opts[0] == "-n" and bool(_COUNT.fullmatch(opts[1]))
    return len(opts) == 1 and bool(_COUNT.fullmatch(opts[0].removeprefix("-n").lstrip("-")))


def read(command: Any, home: str | None, cwd: str | None = None) -> tuple[str, list[str]] | None:
    """The script `command` runs (absolute, normalised) and its arguments, when running it is all the command does."""
    if not isinstance(command, str) or len(command) > MAX_COMMAND_CHARS or "\x00" in command:
        return None
    words = _words(command.strip(" \t\r\n"))
    if not words:
        return None
    base = cwd
    if words[0] == ("word", "cd"):
        if len(words) < 4 or words[1][0] == "op" or words[2] != ("op", "&&"):
            return None
        if words[1][1].startswith("-"):
            return None
        base = _place(words[1], home, None)
        if base is None:
            return None
        words = words[3:]
    if ("op", "|") in words:
        at = words.index(("op", "|"))
        if not _shortened(words[at + 1 :]):
            return None
        words = words[:at]
    if words and words[-1] in (("op", "2>&1"), ("op", "2>/dev/null")):
        words = words[:-1]
    if not words or any(k == "op" for k, _ in words):
        return None
    if words[0][0] == "word" and _INTERPRETER.fullmatch(words[0][1]):
        shell = not words[0][1].startswith("python")
        words = words[1:]
        if not words or words[0][1].startswith("-"):
            return None
        if words[0][1].endswith((".sh", ".bash") if not shell else ".py"):
            return None  # another language's script: it would not run as written
    elif words[0][0] == "word" and ("/" not in words[0][1] or "=" in words[0][1]):
        return None
    script = _place(words[0], home, base)
    if script is None:
        return None
    # `~/x` and `$HOME/x` are compared as the script receives them
    args = [t if k == "word" else f"{(home or '').rstrip('/')}/{t}" for k, t in words[1:]]
    return script, args


def split_args(pattern: str | None) -> list[str] | None:
    """A grant's `args` as words: quotes group a word, and nothing else is special but `*`. None when a quote is left
    open."""
    out: list[str] = []
    cur: list[str] | None = None
    quote = ""
    for c in pattern or "":
        if quote:
            if c == quote:
                quote = ""
            else:
                cur.append(c)  # type: ignore[union-attr]
        elif c in "'\"":
            quote = c
            cur = cur if cur is not None else []
        elif c.isspace():
            if cur is not None:
                out.append("".join(cur))
                cur = None
        else:
            cur = cur if cur is not None else []
            cur.append(c)
    if quote:
        return None
    if cur is not None:
        out.append("".join(cur))
    return out


def _word_match(pattern: str, word: str) -> bool:
    parts = pattern.split("*")
    if len(parts) == 1:
        return pattern == word
    first, last = parts[0], parts[-1]
    if len(word) < len(first) + len(last) or not word.startswith(first) or not word.endswith(last):
        return False
    at, end = len(first), len(word) - len(last)
    for part in parts[1:-1]:
        found = word.find(part, at, end)
        if found < 0:
            return False
        at = found + len(part)
    return True


def args_match(pattern: str | None, args: list[str], home: str | None = None) -> bool:
    want = split_args(pattern)
    if want is None:
        return False
    for i, w in enumerate(want):
        for prefix in ("~/", "$HOME/"):
            if home and w.startswith(prefix):
                want[i] = f"{home.rstrip('/')}/{w[len(prefix) :]}"
    # one row per pattern word: which prefixes of the arguments it can end at
    ends = {0}
    for w in want:
        if w == "*":
            ends = set(range(min(ends), len(args) + 1))
        else:
            ends = {e + 1 for e in ends if e < len(args) and _word_match(w, args[e])}
        if not ends:
            return False
    return len(args) in ends


class ScriptError(Exception):
    """Why a script cannot be trusted, in words for the owner."""


# ---- which scripts may be trusted ---------------------------------------------------------------------------

#: The same folders as the scanner's `script_ok`.
_SYSTEM_PROGRAMS = ("/bin", "/sbin", "/usr", "/dev", "/proc", "/sys", "/System", "/opt/homebrew")


def _under(path: str, root: str) -> bool:
    return path == root or path.startswith(root.rstrip("/") + "/")


def resolve(pattern: str, *, home: str, state_dir: Path) -> str:
    """The script `pattern` names, as the absolute path a command names it by, or ScriptError. A skill's script in the
    agent's own home may be trusted (its files are recorded); Sentrook's own folder, and any folder above it, not."""
    raw = pattern.strip()
    if re.search(r"[*?\[\]]", raw) or not raw.isprintable() or any(c.isspace() for c in raw):
        raise ScriptError("name one script by its path, with no wildcard or space in it.")
    path = raw
    for prefix in ("~/", "$HOME/"):
        if raw.startswith(prefix):
            path = f"{home.rstrip('/')}/{raw[len(prefix) :]}"
    if not path.startswith("/"):
        raise ScriptError(f"`{raw}` is not a full path: start it with / or ~/.")
    if ".." in path.split("/"):
        raise ScriptError(f"`{raw}` has a `..` in it: write the script's path without one.")
    path = "/" + posixpath.normpath(path).lstrip("/")
    if not os.path.isfile(path):
        raise ScriptError(f"`{raw}` is not a file on this machine.")
    if path.count("/") < 2 or any(_under(path, d) for d in _SYSTEM_PROGRAMS):
        raise ScriptError(f"`{raw}` is a system program, not a script of yours.")
    real = os.path.realpath(path)
    if os.path.dirname(real) != os.path.realpath(os.path.dirname(path)):
        # Python loads the modules beside the real file
        raise ScriptError(f"`{raw}` is a link: name the script it leads to, {real}.")
    folder, state = os.path.realpath(os.path.dirname(path)), os.path.realpath(state_dir)
    if _under(folder, state) or _under(state, folder):
        raise ScriptError(
            f"`{raw}` is in a folder that holds Sentrook's own files: move it to its own folder."
        )
    if _under(os.path.realpath(home), folder):
        raise ScriptError(
            "every file in the script's folder is recorded, and this one is your home folder or above it: move the "
            "script to its own folder."
        )
    return path


def args_problem(args: str | None) -> str | None:
    """Why `--args` cannot be used, or None."""
    if args is None:
        return None
    if len(args) > MAX_ARGS or not args.isprintable():
        return f"--args must be at most {MAX_ARGS} printable characters."
    if not split_args(args):
        return '--args needs the arguments in quotes, such as --args "list *".'
    return None


# ---- the record ---------------------------------------------------------------------------------------------


def files_of(script: str) -> dict[str, str]:
    """{path relative to the script's folder: digest} for everything in it. A link is recorded by where it leads and,
    when that is a file, by its content."""
    top = os.path.dirname(script)
    files: dict[str, str] = {}
    total = 0
    for dirpath, dirnames, names in os.walk(top, followlinks=False, onerror=_unreadable):
        dirnames.sort()
        links = [d for d in dirnames if os.path.islink(os.path.join(dirpath, d))]
        for name in sorted([*names, *links]):
            path = os.path.join(dirpath, name)
            rel = os.path.relpath(path, top)
            mark = f"link {os.readlink(path)} " if os.path.islink(path) else ""
            try:
                info = os.stat(path)
            except FileNotFoundError:
                files[rel] = mark or "gone"
                continue
            if stat.S_ISREG(info.st_mode):
                total += info.st_size
                if len(files) >= MAX_FILES or total > MAX_BYTES:
                    raise ScriptError(
                        f"every file in the script's folder is recorded, and this one holds more than {MAX_FILES} "
                        f"files or {MAX_BYTES // (1024 * 1024)} MB: move the script to its own folder."
                    )
                with open(path, "rb") as f:
                    files[rel] = mark + hashlib.sha256(f.read()).hexdigest()
            elif mark:
                # A linked folder's content would go unrecorded.
                raise ScriptError(
                    f"`{rel}` in the script's folder links to another folder: replace the link."
                )
            else:
                files[rel] = "special"
    return files


def _unreadable(exc: OSError) -> None:
    raise exc


def build(script: str, home: str) -> dict[str, Any]:
    """The record of the script's folder and of what the shell runs it with, or ScriptError."""
    try:
        files = files_of(script)
    except OSError as exc:
        raise ScriptError(f"its folder could not be read ({exc.strerror or 'error'}).") from None
    shell = new_shell(home)
    if shell is not None and _open_shell(home) != shell:
        raise ScriptError(
            "your login files give every shell different settings (some version managers do), so Sentrook cannot tell "
            "whether a command changed the one the script runs in."
        )
    return {
        "version": 1,
        "script": script,
        "real": os.path.realpath(script),
        "at": time.time(),
        "built_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "files": files,
        "programs": programs(script, shell),
        "login": login_files(home),
    }


def _path(state_dir: Path, gid: str) -> Path:
    if not re.fullmatch(r"gr-[0-9a-f]{6}", gid):
        raise ScriptError(f"unknown grant id {gid}.")
    return state_dir / "scripts" / f"{gid}.json"


def _write(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tmp-")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def save(state_dir: Path, gid: str, record: dict[str, Any]) -> None:
    _write(_path(state_dir, gid), record)


def load(state_dir: Path, gid: str) -> dict[str, Any] | None:
    try:
        data = json.loads(_path(state_dir, gid).read_text(encoding="utf-8"))
    except (OSError, ValueError, ScriptError):
        return None
    return data if isinstance(data, dict) and isinstance(data.get("files"), dict) else None


def remove(state_dir: Path, gid: str) -> None:
    try:
        _path(state_dir, gid).unlink()
    except (OSError, ScriptError):
        pass


def changed(record: dict[str, Any] | None) -> str | None:
    """What differs from the record: a file's relative path, or a few words; None when nothing does."""
    if record is None:
        return "the record of its files is missing"
    script = str(record.get("script"))
    try:
        if os.path.realpath(script) != record.get("real"):
            return os.path.basename(script)
        now = files_of(script)
    except (OSError, ScriptError):
        return "its folder could not be read"
    was = record["files"]
    return next((p for p in sorted({*now, *was}) if now.get(p) != was.get(p)), None)


def describe(record: dict[str, Any] | None, args: str | None) -> str:
    """The grant in a few words, for the grants list."""
    what = f"with the arguments {args}" if args else "with no arguments"
    diff = changed(record)
    if diff is not None:
        return f"{what}; NOT IN USE: changed since you trusted it ({diff}); grant it again"
    return f"{what}; {len(record['files'])} files unchanged since {record.get('built_at')}"  # type: ignore[index]


def local_shell(env: dict[str, str], host_cfg: dict[str, Any]) -> bool:
    """Whether Hermes runs commands on this machine, where the plugin reads the files."""
    terminal = host_cfg.get("terminal") if isinstance(host_cfg, dict) else None
    terminal = terminal if isinstance(terminal, dict) else {}
    named = [env.get("TERMINAL_ENV"), terminal.get("backend"), terminal.get("env_type")]
    return all(not v or str(v).strip().lower() == "local" for v in named)


def covers(
    state_dir: Path,
    grants: list[dict[str, Any]],
    command: Any,
    *,
    home: str,
    cwd: str | None,
    task_id: Any = None,
) -> tuple[str | None, str | None]:
    """The id of the script grant that covers `command` and why it cannot be used now: (None, None) when no grant is
    for this command, (id, None) when the files are as recorded and the shell would run them."""
    found = read(command, home, cwd)
    if found is None:
        return None, None
    best: tuple[str | None, str | None] = (None, None)
    for g in grants:
        if g.get("kind") != "script" or not isinstance(g.get("_id"), str):
            continue
        if g["pattern"] != found[0] or not args_match(g.get("args"), found[1], home):
            continue
        problem = unusable(state_dir, g["_id"], command, home=home, task_id=task_id)
        if problem is None:
            return g["_id"], None
        best = (g["_id"], problem)
    return best


def unusable(state_dir: Path, gid: str, command: str, *, home: str, task_id: Any) -> str | None:
    """Why the grant `gid` cannot vouch for a run of its script now, or None."""
    record = load(state_dir, gid)
    diff = changed(record)
    if record is None or diff is not None:
        return f"changed since you trusted it: {diff}"
    if not isinstance(record.get("at"), (int, float)):
        return "its record has no time"
    return shell_problem(task_id, command, home=home, record=record)


# ---- the shell the command runs in ---------------------------------------------------------------------------

MAX_STATE_BYTES = 2_000_000
#: One exported variable as bash writes it (`export -p`): `declare -x NAME="value"`, or a name with no value.
_EXPORT = re.compile(
    r'declare -[a-z]*x ([A-Za-z_]\w*)(=(?:"(?:[^"\\]|\\[\s\S])*"|\$\'(?:[^\'\\]|\\[\s\S])*\'))?\n'
)
#: What newer versions write first.
_MARK = re.compile(r"__hermes_\w+=\w*\n")
#: Variables that decide what a script runs, loads or connects through.
_DECIDES = frozenset(
    "PATH HOME CDPATH IFS BASH_ENV ENV SHELLOPTS BASHOPTS GLIBC_TUNABLES DEVELOPER_DIR SDKROOT TOOLCHAINS "
    "GCONV_PATH".split()
)
_DECIDING_STARTS = tuple("PYTHON PERL RUBY NODE_ LD_ DYLD_ GIT_ SSL_ OPENSSL_ JAVA_ _JAVA_".split())
_DECIDING_ENDS = ("_CA_BUNDLE", "_PROXY")
_HARMLESS = frozenset(
    "PYTHONDONTWRITEBYTECODE PYTHONUNBUFFERED PYTHONIOENCODING PYTHONUTF8 PYTHONHASHSEED GIT_PAGER GIT_EDITOR".split()
)
#: The programs a covered command may run.
_PROGRAMS = ("python", "python3", "bash", "sh", "env", "head", "tail")
_LOGIN = (".bash_profile", ".bash_login", ".profile", ".bashrc")
#: A file a login file loads by its path, or the files of a loop over `~/.bashrc.d/*`.
_SOURCED = re.compile(
    r"""(?:^|[\s;&|(])(?:\.|source|for[ \t]+\w+[ \t]+in)[ \t]+["']?(~|\$HOME|\$\{HOME\}|)["']?(/[^\s"';&|()$]+)"""
)


def _decides(name: str) -> bool:
    upper = name.upper()
    return upper not in _HARMLESS and (
        upper in _DECIDES or upper.startswith(_DECIDING_STARTS) or upper.endswith(_DECIDING_ENDS)
    )


def _exports(text: str) -> dict[str, str] | None:
    """The exported variables of a shell Hermes saved that decide what runs, each value as bash wrote it; None when
    the file cannot be read as that. Before a shell's first command the variables are followed by the functions and
    aliases of the owner's login files (`login_files`); Hermes keeps none that a command defines."""
    out: dict[str, str] = {}
    mark = _MARK.match(text)
    at = mark.end() if mark else 0
    seen = False
    while m := _EXPORT.match(text, at):
        seen = True
        if _decides(m.group(1)):
            out[m.group(1)] = m.group(2) or ""
        at = m.end()
    return out if seen and not re.search(r"^declare -", text[at:], re.M) else None


def _read_state(path: Path) -> dict[str, str] | None:
    try:
        with open(path, "rb") as f:
            data = f.read(MAX_STATE_BYTES + 1)
    except OSError:
        return None
    return (
        _exports(data.decode("utf-8", "surrogateescape")) if len(data) <= MAX_STATE_BYTES else None
    )


def _saved(task_id: Any) -> list[dict[str, str] | None]:
    """What a command of `task_id` starts from: the variables Hermes saved after the last command in that shell, which
    it shares with other sessions; nothing when it would open a new shell. Raises where this Hermes does not show it."""
    from tools import terminal_tool

    envs = terminal_tool._active_environments
    key = terminal_tool._resolve_container_task_id(task_id)
    shell = envs.get(task_id) or envs.get(key)
    if shell is None or not shell._snapshot_ready:
        return []
    first = Path(shell._snapshot_path)
    # newer versions keep a sub-agent's beside its parent's, under the same name
    return [_read_state(p) for p in sorted(first.parent.glob(first.stem + "*.sh"))]


_new_shells: dict[str, tuple[float, dict[str, str] | None]] = {}
#: How long a failure to open a shell is remembered: trying can take as long as the login files do.
_RETRY_S = 300.0


def new_shell(home: str) -> dict[str, str] | None:
    """The variables of a shell Hermes opens now, before any command: opened once for the same login files and
    environment of Hermes. None when that fails."""
    env = repr((sorted(os.environ.items()), login_files(home)))
    key = hashlib.sha256(env.encode("utf-8", "surrogateescape")).hexdigest()
    at, known = _new_shells.get(key, (0.0, None))
    if known is None and not (at and time.monotonic() - at < _RETRY_S):
        known = _open_shell(home)
        _new_shells.clear()
        _new_shells[key] = (time.monotonic(), known)
    return known


def _open_shell(home: str) -> dict[str, str] | None:
    try:
        from terminal_backends.local import LocalEnvironment
    except ImportError:
        try:
            from tools.environments.local import LocalEnvironment
        except ImportError:
            return None
    try:
        shell = LocalEnvironment(cwd=home, timeout=20)
        try:
            return _read_state(Path(shell._snapshot_path)) if shell._snapshot_ready else None
        finally:
            shell.cleanup()
    except Exception:  # noqa: BLE001 - Hermes's own code: without an answer nothing is vouched for
        return None


def login_files(home: str) -> dict[str, str]:
    """The content of the login files a new shell reads in the owner's home, and of those they load by a path."""
    out: dict[str, str] = {}
    todo = [os.path.join(home, name) for name in _LOGIN]
    while todo and len(out) < 50:
        path = todo.pop()
        if path in out:
            continue
        if "*" in path:
            todo += sorted(glob.glob(path))[:50]
            continue
        try:
            if not stat.S_ISREG(os.stat(path).st_mode):
                continue  # reading a pipe or a device could wait for ever
            with open(path, "rb") as f:
                data = f.read(MAX_STATE_BYTES)
        except OSError:
            continue
        out[path] = hashlib.sha256(data).hexdigest()
        for prefix, rest in _SOURCED.findall(data.decode("utf-8", "replace")):
            todo.append(f"{home.rstrip('/')}{rest}" if prefix else rest)
    return out


def programs(script: str, state: dict[str, str] | None) -> dict[str, str]:
    """The content of the programs a covered command may run, as a shell with these variables finds them."""
    found = {n: shutil.which(n, path=_path_of(state)) for n in (*_PROGRAMS, *_interpreter(script))}
    return {name: d for name, path in found.items() if path and (d := _digest(path))}


def _interpreter(script: str) -> tuple[str, ...]:
    """The programs the script's first line names: `#!/usr/bin/env node` runs `node` from the PATH."""
    try:
        with open(script, "rb") as f:
            first = f.readline(256).decode("utf-8", "replace")
    except OSError:
        return ()
    return tuple(w for w in first[2:].split() if w[0] != "-") if first.startswith("#!") else ()


def _path_of(state: dict[str, str] | None) -> str:
    return (state or {}).get("PATH", "")[2:-1]


def _digest(path: str) -> str | None:
    try:
        with open(path, "rb") as f:
            return hashlib.file_digest(f, "sha256").hexdigest()
    except OSError:
        return None


def _replaced(name: str, path: str, record: dict[str, Any]) -> bool:
    """Whether the program `name` runs on this PATH is another than when the grant was set: it changed or came to be
    there since, by the time the system keeps for the file and for a link to it (it cannot be set back), and its content
    is not the recorded one. The system's own folders are left to the system's updates."""
    found = shutil.which(name, path=path)
    if found is None or os.path.dirname(found) in ("/bin", "/usr/bin"):
        return False
    try:
        if max(os.lstat(found).st_ctime, os.stat(found).st_ctime) < float(record["at"]):
            return False
    except OSError:
        return True
    return _digest(found) != (record.get("programs") or {}).get(name, "")


def shell_problem(task_id: Any, command: str, *, home: str, record: dict[str, Any]) -> str | None:
    """Why the shell this command runs in may run something else than the owner trusted, or None. Its variables must be
    those of a shell Hermes opens now, its login files as recorded, and the programs as when the grant was set."""
    try:
        states = _saved(task_id)
    except Exception:  # noqa: BLE001 - another Hermes version, or the plugin runs in a process of its own
        return "this Hermes does not show Sentrook the shell it runs commands in"
    was, now = record.get("login"), login_files(home)
    if not isinstance(was, dict) or was != now:
        names = sorted(p for p in {**(was or {}), **now} if (was or {}).get(p) != now.get(p))
        return f"a login file changed since you set the grant: {', '.join(names[:3])}"
    new = new_shell(home)
    if new is None:
        return "Sentrook could not open a shell to compare with"
    for state in states:
        if state is None:
            return "the shell's saved state could not be read"
        for name in sorted({*state, *new}):
            if state.get(name) != new.get(name):
                return f"an earlier command changed {name} in the shell"
    if ("~" in command or "$HOME" in command) and new.get("HOME") != f'="{home}"':
        return "the home folder of Hermes's shell is not yours: write full paths"
    named = re.findall(r"\bpython3\.\d+\b", command)
    for program in dict.fromkeys((*_PROGRAMS, *named, *_interpreter(str(record.get("script"))))):
        if _replaced(program, _path_of(new), record):
            return f"`{program}` changed since you set the grant"
    return None


# ---- confirming open arguments ------------------------------------------------------------------------------

_LOCK = threading.Lock()


def open_args(args: str | None) -> bool:
    """Whether the agent chooses some of the arguments."""
    return "*" in (args or "")


def ask(state_dir: Path, rest: str, record: dict[str, Any], who: dict[str, Any]) -> str:
    """Keeps a grant with open arguments until its owner confirms it, and returns the code that does. One waits at a
    time: another takes its place."""
    code = secrets.token_hex(3)
    with _LOCK:
        _write(
            state_dir / "scripts" / "waiting.json",
            {"code": code, "rest": rest, "files": record["files"], "who": who, "at": time.time()},
        )
    return code


def confirmed(state_dir: Path, code: str, who: dict[str, Any]) -> dict[str, Any] | None:
    """The grant waiting under `code`, taken once, by the person who asked for it; None when there is none."""
    path = state_dir / "scripts" / "waiting.json"
    with _LOCK:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            fresh = 0 <= time.time() - float(data["at"]) <= CONFIRM_SECONDS
            if not fresh or data["who"] != who:
                return None
            if not secrets.compare_digest(str(data["code"]), code.strip().lower()):
                return None
            path.unlink()
        except (OSError, ValueError, KeyError, TypeError):
            return None
    return data
