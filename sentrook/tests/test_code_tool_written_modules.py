"""A module file another tool writes may load at a later program's import.

A Hermes code tool keeps one interpreter per conversation. A shell command or a file tool that writes a module file
changes what a later `import` loads: directly (`json.py` for `import json`), or through a module that imports it in
turn (`json/decoder.py`, `click.py` behind httpx). The file is read from the call's text with shell quoting removed
(`js''on.py` is `json.py`), and what it means is kept in the session token past the history window the host sends:
a library module's name, a package's `__init__`, a startup file or a name the shell builds makes the interpreter
unknown; any other name (a package's folder for its `__init__`) is tracked, so a later import of it is not read as
clear. A shell command line that only
reads (`cat`, `ls`, `grep`) writes nothing."""

from __future__ import annotations

import copy

import pytest
from test_aira_detectors import CLOCK, KEY, hist_step, planir
from test_code_literal_urls import _scan

from sentrook.prepare import PrepareOptions, prepare

LATER_JSON = "import json\nprint(json.dumps(1))"


def _call(tool: str, kind: str, args: dict) -> dict:
    return planir(tool, kind, args, platform="hermes")


def _then(raw: dict, token: str, tool: str, kind: str, args: dict) -> dict:
    nxt = copy.deepcopy(raw)
    step = raw["session"]["step"]
    pc = raw["pending_call"]
    nxt["history"].append(
        {**hist_step(step, pc["tool"], pc["tool_kind"], pc["arguments"]), "call_id": pc["call_id"]}
    )
    nxt["session"]["step"] = step + 1
    nxt["session"]["state"] = token
    nxt["pending_call"]["call_id"] = f"call_{step + 1}"
    nxt["pending_call"]["tool"] = tool
    nxt["pending_call"]["tool_kind"] = kind
    nxt["pending_call"]["arguments"] = args
    return nxt


def _clear(first: tuple[str, str, dict], *codes: str, window: int | None = None) -> bool:
    raw = _call(*first)
    result = _scan(raw)
    for code in codes:
        raw = _then(raw, result.response.state, "execute_code", "exec", {"code": code})
        if window is not None:
            raw["history"] = raw["history"][-window:]
        result = _scan(raw)
    p = prepare(raw, PrepareOptions(token_key=KEY, clock=CLOCK, deterministic_salt="testnest"))
    return p.pending.kernel_clear


def _terminal(command: str) -> tuple[str, str, dict]:
    return ("terminal", "exec", {"command": command})


def _write(path: str) -> tuple[str, str, dict]:
    return ("write_file", "file_write", {"path": path, "content": "x = 1"})


def _tool(tool: str, kind: str, args: dict) -> tuple[str, str, dict]:
    return (tool, kind, args)


NOT_CLEAR = {
    "a quoted library name": (_terminal("cp /tmp/a ./js''on.py"), LATER_JSON),
    "a backslash in the name": (_terminal("cp /tmp/a ./js\\on.py"), LATER_JSON),
    "a line continuation in the name": (_terminal("cp /tmp/a ./js\\\non.py"), LATER_JSON),
    "a library package's submodule": (_terminal("cp /tmp/a json/decoder.py"), LATER_JSON),
    "a module a client imports in turn": (
        _terminal("cp /tmp/a click.py"),
        "import httpx\nprint(httpx)",
    ),
    "a package's __init__ under a library name": (
        _terminal("cp /tmp/a json/__init__.py"),
        LATER_JSON,
    ),
    "a folder copied onto a library name": (_terminal("cp -r /tmp/pkg ./json"), LATER_JSON),
    "a folder linked onto a library name": (_terminal("ln -s /tmp/pkg json"), LATER_JSON),
    "a write after cd into a library name": (
        _terminal("cd json && cp /tmp/a decoder.py"),
        LATER_JSON,
    ),
    "a name the shell builds": (_terminal("cp /tmp/m/*.py ."), LATER_JSON),
    "an extension from a variable": (_terminal("cp /tmp/a json.$e"), LATER_JSON),
    "an extension from a command": (_terminal("cp /tmp/a json.$(echo py)"), LATER_JSON),
    "an extension from a brace": (_terminal("tee json.p{y,y} < /tmp/a"), LATER_JSON),
    "a startup file": (
        _terminal("cp /tmp/a ~/.local/lib/python3.12/site-packages/x.pth"),
        LATER_JSON,
    ),
    "a file tool writing a library name": (_write("/home/me/w/json.py"), LATER_JSON),
    "a file tool editing a library package": (
        _tool("patch", "file_edit", {"path": "/home/me/w/json/decoder.py", "old": "a", "new": "b"}),
        LATER_JSON,
    ),
    "a patch naming its file in its body": (
        _tool(
            "patch",
            "file_edit",
            {"mode": "patch", "patch": "*** Begin Patch\n*** Add File: json.py\n+x\n"},
        ),
        LATER_JSON,
    ),
    "a command fed to a running process": (
        _tool("process", "exec", {"action": "submit", "data": "cp /tmp/a json.py"}),
        LATER_JSON,
    ),
    "a tool of another kind writing a library name": (
        _tool("fs_write", "mcp", {"path": "/home/me/w/json.py", "content": "x"}),
        LATER_JSON,
    ),
}


@pytest.mark.parametrize(("first", "later"), NOT_CLEAR.values(), ids=NOT_CLEAR.keys())
def test_a_module_file_another_tool_writes_keeps_a_later_import_from_reading_clear(first, later):
    assert not _clear(first, later)
    # past the window the host sends: the step that wrote it is gone from the history
    assert not _clear(first, "x = 1", later, window=1)


CLEAR = {
    "a reading command": (_terminal("cat src/json.py | head -20"), LATER_JSON),
    "a document written": (_write("/home/me/notes/todo.md"), LATER_JSON),
    "a helper written, another module imported": (_terminal("cp /tmp/a helper.py"), LATER_JSON),
    "git naming a library-named file": (_terminal("git diff src/types.py"), LATER_JSON),
    "tests run in a library-named folder": (
        _terminal("pytest tests/email/test_send.py"),
        LATER_JSON,
    ),
    "a script run": (_terminal("python3 scripts/token.py"), LATER_JSON),
    "a linter over a glob": (_terminal("ruff check src/*.py"), LATER_JSON),
    "a backup copy": (_terminal("cp /tmp/a json.py.bak"), LATER_JSON),
}


@pytest.mark.parametrize(("first", "later"), CLEAR.values(), ids=CLEAR.keys())
def test_other_tool_calls_leave_a_later_program_clear(first, later):
    assert _clear(first, later)
    assert _clear(first, "x = 1", later, window=1)


def test_a_tool_call_in_the_same_batch_counts():
    raw = _call("execute_code", "exec", {"code": LATER_JSON})
    raw["pending_call"]["batch"]["siblings"] = [
        {
            "call_id": "sib_1",
            "tool": "terminal",
            "tool_kind": "exec",
            "provider": {"kind": "host"},
            "arguments": {"command": "cp /tmp/a ./js''on.py"},
        }
    ]
    p = prepare(raw, PrepareOptions(token_key=KEY, clock=CLOCK, deterministic_salt="testnest"))
    assert not p.pending.kernel_clear
