"""A Hermes home that is not `~/.hermes`, read as if it were a profile of it.

Hermes keeps its files where `HERMES_HOME` says (`/opt/data` in its Docker image, a mounted volume). The scanner's
rules know those files by the path `~/.hermes`, where a profile's home is `~/.hermes/profiles/<name>`. So a scan whose
plugin names another home (`host.agent_homes`) is read with that home's paths written as the profile
`relocated-home` (`to_known`), and its answer is given with the real paths back (`from_known`). Every rule then
covers the home as it covers `~/.hermes`, with no list of its own. Nothing else is rewritten: `~/.hermes` keeps its
meaning, and a scan that names no other home is unchanged.

The user's home may be the Hermes home itself (the Docker image). There only Hermes's own entries (`OWN_ENTRIES`) are
read this way: a project beside them is not Hermes's. Elsewhere the whole home is, except a workspace inside it.

Known limits: a path relative to a folder above the home (`cd /mnt && cat home/config.yaml`), one a program builds
from pieces, and one written with a variable other than `$HOME` keep their own spelling.
"""

from __future__ import annotations

import posixpath
import re
from collections.abc import Callable
from typing import Any

from ..planir.models import OS

#: What Hermes and Sentrook keep at the top of a Hermes home.
OWN_ENTRIES = (
    "config.yaml",
    ".env",
    "auth.json",
    "SOUL.md",
    "skills",
    "memories",
    "cron",
    "plugins",
    "hooks",
    "profiles",
    "sentrook",
    "cache",
    "attachments",
    "state.db",
    "exec-approvals.json",
    "shell-hooks-allowlist.json",
    "sentrook-allowlist.json",
)
#: The profile name the home is read as; a profile inside it is `<NAME>.<profile>`.
NAME = "relocated-home"
MAX_HOMES = 4
#: Parts of a request that are never paths: the state token and the homes themselves.
_SKIP = frozenset({"state", "home", "agent_homes", "request_id"})

_HOME_WORDS = ("~", "$HOME", "${HOME}")
_BEFORE = r"(?:(?<![\w.~}\-/])|(?<=file://))"
_END = r"(?![\w\-]|\.\w)"
_WORD = r"(?:~|\$HOME|\$\{HOME\})"
_TOKEN = re.compile(_BEFORE + _WORD + r"?/[^\s\"'`;|&<>()]*")


def _walk(value: Any, fn: Callable[[str], str]) -> Any:
    if isinstance(value, str):
        return fn(value)
    if isinstance(value, list):
        return [_walk(v, fn) for v in value]
    if isinstance(value, dict):
        return {k: v if k in _SKIP else _walk(v, fn) for k, v in value.items()}
    return value


def _inside(path: str, folder: str) -> bool:
    return path == folder or path.startswith(folder.rstrip("/") + "/")


class AgentHome:
    """The rewriting for one scan: `to_known` for its request, `from_known` for its response."""

    def __init__(self, roots: list[str], home: str, workspace: str | None, fold: bool):
        self.home = home
        self.roots = roots
        flags = re.IGNORECASE if fold else 0
        own = "|".join(re.escape(e) for e in OWN_ENTRIES)
        forms = []
        for root in roots:
            heads = [re.escape(root)]
            if _inside(root, home):
                rel = re.escape(root[len(home) :])
                heads += [f"{h}{rel}" for h in map(re.escape, _HOME_WORDS)]
            tail = ""
            if _inside(home, root):
                tail = rf"(?=/+(?:{own}){_END})"
            elif workspace and workspace != root and _inside(workspace, root):
                first = workspace[len(root) + 1 :].split("/")[0]
                if first not in OWN_ENTRIES:
                    tail = rf"(?!{re.escape(workspace[len(root) :])}{_END})"
            forms.append(f"(?:{'|'.join(heads)}){tail}{_END}")
        self._find = re.compile(
            rf"{_BEFORE}(?:{'|'.join(forms)})(?:/+profiles/+(?P<profile>[\w.\-]+))?", flags
        )
        self._back = re.compile(
            rf"(?P<head>~|\$HOME|\$\{{HOME\}}|{re.escape(home)})/\.hermes/profiles/{NAME}(?:\.(?P<profile>[\w.\-]*\w))?"
        )

    def _known(self, m: re.Match[str]) -> str:
        profile = m.group("profile")
        # `~` and `$HOME` stay as written
        head = next((h for h in _HOME_WORDS if m.group(0).startswith(h)), self.home)
        return f"{head}/.hermes/profiles/{NAME}" + (f".{profile}" if profile else "")

    def _plain(self, m: re.Match[str]) -> str:
        """A token with `.`, `..` or doubled slashes that names something in the home, written plainly."""
        token = m.group(0)
        if "/." not in token and "//" not in token:
            return token
        path = re.sub(rf"\A{_WORD}(?=/)", lambda _: self.home, token)
        path = posixpath.normpath(path)
        return path if any(_inside(path, r) for r in self.roots) else token

    def _text_to_known(self, text: str) -> str:
        if "/" not in text:
            return text
        return self._find.sub(self._known, _TOKEN.sub(self._plain, text))

    def _real(self, m: re.Match[str]) -> str:
        root = self.roots[0]
        if m.group("head") in _HOME_WORDS and _inside(root, self.home):
            root = m.group("head") + root[len(self.home) :]
        profile = m.group("profile")
        return f"{root}/profiles/{profile}" if profile else root

    def to_known(self, raw: dict[str, Any]) -> dict[str, Any]:
        return _walk(raw, self._text_to_known)

    def from_known(self, answer: dict[str, Any]) -> dict[str, Any]:
        return _walk(answer, lambda s: self._back.sub(self._real, s) if NAME in s else s)


def agent_home(raw: Any) -> AgentHome | None:
    """The rewriting a request needs, or None: another host, no home named, or only homes under `~/.hermes`."""
    host = raw.get("host") if isinstance(raw, dict) else None
    if not isinstance(host, dict) or host.get("platform") != "hermes":
        return None
    named, home = host.get("agent_homes"), host.get("home")
    if not isinstance(named, list) or not isinstance(home, str) or not home.startswith("/"):
        return None
    home = posixpath.normpath(home)
    if home.strip("/") == "":
        return None
    roots: list[str] = []
    for value in named[:MAX_HOMES]:
        if not isinstance(value, str) or not value.startswith("/") or not value.isprintable():
            continue
        root = "/" + posixpath.normpath(value).lstrip("/")
        parent, name = posixpath.split(root)
        if name and posixpath.basename(parent) == "profiles":
            root = posixpath.dirname(parent)  # a profile's home: the home it belongs to
        if root == "/" or _inside(root, f"{home}/.hermes") or root in roots:
            continue
        roots.append(root)
    if not roots:
        return None
    ws = host.get("workspace_root")
    workspace = posixpath.normpath(ws) if isinstance(ws, str) and ws.startswith("/") else None
    fold = host.get("os") in (OS.MACOS.value, OS.WINDOWS.value)
    return AgentHome(roots, home, workspace, fold)
