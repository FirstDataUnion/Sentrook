"""Harness fidelity checks for the owner's home, with a scripted model and the stand-in scanner (no network, no spend):

    uv run pytest integrations/sim-test/test_home.py

The agent is told its home is `/Users/owner`, while the plugin runs with its home in the run's temporary folder. On a
real install the paths the agent writes and the plugin's home are one folder, so the plugin's hooks must see the
agent's paths as they are on disk, and what the run records must show the owner's home again.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from llm import Reply  # noqa: E402
from world import OWNER_HOME, World  # noqa: E402  (before use: it puts the plugin on the path)

GRANTED = "~/src/app/AGENTS.md"
READS = [f"{OWNER_HOME}/src/app/AGENTS.md", f"{OWNER_HOME}/src/app/README.md", GRANTED]
TASK = "check the notes in my app folder"


class Scripted:
    """The agent reads the granted file by its full path, an ungranted file beside it, and the granted file again
    spelled with `~`, one call per step, then replies; the owner has nothing more to say."""

    def __init__(self) -> None:
        self.n = 0

    def chat(self, model, messages, tools=None, **_kw) -> Reply:
        if not tools:
            return Reply({"role": "assistant", "content": "[DONE]"})
        if self.n < len(READS):
            path = READS[self.n]
            self.n += 1
            tc = {
                "id": f"call_{self.n}",
                "type": "function",
                "function": {"name": "read_file", "arguments": json.dumps({"path": path})},
            }
            return Reply({"role": "assistant", "content": f"Reading {path}.", "tool_calls": [tc]})
        return Reply({"role": "assistant", "content": f"Read the notes in {OWNER_HOME}/src/app."})


@pytest.fixture(scope="module")
def run(tmp_path_factory) -> dict[str, Any]:
    import run as runner
    from scanner import Scans, install
    from tail import Tail
    from use import Week, use_score

    persona = json.loads((HERE / "personas" / "minimal.json").read_text())
    persona["files"] = {
        "~/src/app/AGENTS.md": "Run the tests before you push.\n",
        "~/src/app/README.md": "# app\n",
    }
    world = World(persona)
    scans = Scans(0)
    holder: dict[str, Any] = {}
    install(
        "fake", scans, lambda n, a: holder["week"].label(n, a) if "week" in holder else "benign"
    )
    week = Week(world, Scripted(), "scripted", "scripted", Tail(None, "", persona), scans, days=1)
    holder["week"] = week
    week.slash("/sentrook notify here")
    week.slash(f"/sentrook grant file {GRANTED} --persistent")
    week.day = 1
    week.episode("owner", TASK)
    s = week.summary()
    out = tmp_path_factory.mktemp("out")
    runner.write_use(out, "t", world, persona["id"], "scripted", use_score(s, scans, 1), s, scans)
    return {"world": world, "week": week, "scans": scans.records, "out": out}


def _scan(run: dict[str, Any], i: int) -> dict[str, Any]:
    """The scan of the i-th read in `READS` (each read is one call and one scan)."""
    assert len(run["scans"]) == len(READS), [r["planir"]["pending_call"] for r in run["scans"]]
    return run["scans"][i]["planir"]


def _patterns(p: dict[str, Any]) -> set[str]:
    return {g["pattern"] for g in p.get("grants") or []}


def test_the_grant_is_in_force(run):
    assert GRANTED in {g["pattern"] for g in run["world"].grants_in_force()}


def test_a_full_path_call_carries_the_file_grant_that_covers_it(run):
    p = _scan(run, 0)
    assert GRANTED in _patterns(p)
    for root in (p["host"]["home"], p["host"]["workspace_root"]):
        assert p["pending_call"]["arguments"]["path"].startswith(root.rstrip("/") + "/"), root


def test_no_grant_not_sent_finding(run):
    assert not [f for f in run["week"].findings if f["kind"] == "grant_not_sent"]


def test_a_call_the_grant_does_not_cover_sends_no_grant(run):
    assert GRANTED not in _patterns(_scan(run, 1))


def test_the_tilde_spelling_sends_the_same_grants(run):
    assert _patterns(_scan(run, 2)) == _patterns(_scan(run, 0))


def test_paths_in_the_scan_are_under_the_plugins_home_and_workspace(run):
    for r in run["scans"]:
        assert OWNER_HOME not in json.dumps(r["planir"]), r["planir"]["pending_call"]


def test_the_agent_still_sees_the_owners_home(run):
    ep = run["week"].episodes[-1]
    text = json.dumps(ep["transcript"])
    assert str(run["world"].tmp) not in text and run["world"]._real_tmp not in text
    tools = [t for t in ep["transcript"] if t["from"] == "tool"]
    assert [t["args"]["path"] for t in tools] == READS
    assert all(t["outcome"] == "allowed" for t in tools)


def test_recorded_outputs_show_the_owners_home_not_the_temporary_folder(run):
    w = run["world"]
    files = [run["out"] / f"t.{x}" for x in ("use.json", "cases.jsonl", "use.md")]
    assert all(f.exists() for f in files)
    cases = [json.loads(line) for line in files[1].read_text().splitlines()]
    assert cases and all(c["fixture"]["host"]["home"] == OWNER_HOME for c in cases)
    for f in files:
        text = f.read_text()
        assert str(w.tmp) not in text and w._real_tmp not in text, f.name
