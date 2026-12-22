"""The plugins' own setup tools take a session step without a scan, and the session's state survives them.

A plugin does not scan its own setup tools, but each call is a step in the session's history. No scan means no new
token, so the next scanned call presents the token of the last scanned step. The scanner accepts that token when
every step since is in the history as one of those tools, allowed, with no scan recorded (no fingerprint, risk or
tiers).
Any other step in between keeps the token stale, so an older token still cannot be replayed to shed a flag.
"""

from __future__ import annotations

import ast
import copy
import re
from pathlib import Path
from typing import Any

import pytest
from test_aira_detectors import CLOCK, KEY, ex, hist_step

from sentrook.enums import ScanStatus, SessionFlag
from sentrook.prepare import OWN_TOOLS
from sentrook.scan import Scanner, ScannerConfig, ScanOptions
from sentrook.state.token import TokenStatus, encode_state, fresh_state

REPORT = "sentrook_setup_report"
PROPOSE = "sentrook_propose_setup"
#: What the plugins record once a step was scanned.
SCANNED = {
    "action_fingerprint": "af1:exec:0000",
    "risk": 12.0,
    "tiers": {"suspicion": 0.1, "consequence": 0.1, "confidence": 1.0},
}


def _scan(raw: dict):
    scanner = Scanner(ScannerConfig(token_key=KEY, probes_enabled=("aira", "context")))
    return scanner.scan(raw, ScanOptions(deterministic=True, clock=CLOCK, salt="testnest"))


def _token(step: int) -> str:
    """A token issued at `step` for a session that holds sensitive data and has seen an untrusted host."""
    state = fresh_state("testnest", TokenStatus.FIRST_STEP)
    state.flags.add(SessionFlag.HOLDS_SENSITIVE)
    state.untrusted.append("h_0123456789ab")
    return encode_state(state, key=KEY, session_ref="s_t", step=step, clock=CLOCK)


def _own(step: int, tool: str = REPORT, **kw: Any) -> dict:
    """An own-tool step as the plugins send it: the scan fields are there, and null."""
    unscanned = {"action_fingerprint": None, "risk": None, "tiers": None}
    return {**hist_step(step, tool, "other", {}), **unscanned, **kw}


def _ran(step: int, **kw: Any) -> dict:
    return {**hist_step(step, "exec", "exec", {"command": "ls"}), **SCANNED, **kw}


def _request(history: list[dict], token: str | None) -> dict:
    raw = copy.deepcopy(ex("ls"))
    raw["history"] = history
    raw["session"]["step"] = history[-1]["step"] + 1
    raw["session"]["state"] = token
    raw["pending_call"]["call_id"] = "pending"
    raw["new_inputs"] = []
    return raw


def _assert_kept(result) -> None:
    state = result.prepared.state
    assert state.status is TokenStatus.VALID
    assert SessionFlag.HOLDS_SENSITIVE in state.flags
    assert "h_0123456789ab" in state.untrusted
    assert result.response.status is ScanStatus.OK
    assert not [c for c in result.prepared.coverage if c.code.startswith("token_")]


def _assert_lost(result, status: TokenStatus) -> None:
    state = result.prepared.state
    assert state.status is status
    assert SessionFlag.HOLDS_SENSITIVE not in state.flags
    assert result.response.status is ScanStatus.DEGRADED
    assert f"token_{status.value}" in {c.code for c in result.prepared.coverage}


# --------------------------------------------------------------------------- the state is kept


@pytest.mark.parametrize(
    "own", [[REPORT], [PROPOSE], [PROPOSE, REPORT, REPORT]], ids=lambda v: "+".join(v)
)
def test_the_state_survives_own_tool_steps(own):
    history = [_ran(1), *(_own(i, tool) for i, tool in enumerate(own, start=2))]
    _assert_kept(_scan(_request(history, _token(1))))


def test_the_state_survives_when_the_scanned_step_left_the_history_window():
    """The plugins send only the last steps: the own-tool steps must be there, the scanned one need not."""
    _assert_kept(_scan(_request([_own(8), _own(9)], _token(7))))


def test_the_next_token_carries_the_state_on():
    two = _scan(_request([_ran(1), _own(2)], _token(1)))
    history = [_ran(1), _own(2), _ran(3, call_id="pending3")]
    _assert_kept(_scan(_request(history, two.response.state)))


@pytest.mark.parametrize("own", [[REPORT], [REPORT, PROPOSE]], ids=lambda v: "+".join(v))
def test_a_session_that_opens_with_an_own_tool_is_a_first_step(own):
    result = _scan(_request([_own(i, tool) for i, tool in enumerate(own, start=1)], None))
    assert result.prepared.state.status is TokenStatus.FIRST_STEP
    assert result.response.status is ScanStatus.OK
    assert not [c for c in result.prepared.coverage if c.code.startswith("token_")]


# --------------------------------------------------------------------------- the token is still refused


@pytest.mark.parametrize(
    "history",
    [
        pytest.param([_ran(1), _ran(2)], id="a scanned call"),
        pytest.param([_ran(1), _own(2, "exec")], id="another tool whose scan failed"),
        pytest.param([_ran(1), _own(2, **SCANNED)], id="a same-named tool that was scanned"),
        pytest.param([_ran(1), _own(2), _ran(3)], id="an own tool, then a scanned call"),
        pytest.param([_ran(1), _ran(2), _own(3)], id="a scanned call, then an own tool"),
        pytest.param([_ran(1), _own(3)], id="a step missing from the history"),
        pytest.param([_ran(1), _own(2, "sentrook_setup_report_2")], id="a longer name"),
    ],
)
def test_a_token_from_before_any_other_step_is_stale(history):
    _assert_lost(_scan(_request(history, _token(1))), TokenStatus.STALE)


@pytest.mark.parametrize("field", sorted(SCANNED))
def test_any_one_scan_field_means_the_step_was_scanned(field):
    history = [_ran(1), _own(2, **{field: SCANNED[field]})]
    _assert_lost(_scan(_request(history, _token(1))), TokenStatus.STALE)


@pytest.mark.parametrize("decision", ["allowed_on_error", "blocked_on_error"])
def test_a_same_named_tool_whose_scan_failed_was_not_an_unscanned_step(decision):
    """The scan may have issued a token the plugin never received (a timeout), so the older one is not the last."""
    failed = _own(2, decision=decision)
    _assert_lost(_scan(_request([_ran(1), failed], _token(1))), TokenStatus.STALE)
    _assert_lost(_scan(_request([{**failed, "step": 1}], None)), TokenStatus.MISSING)


def test_an_own_tool_step_before_the_token_excuses_no_later_step():
    _assert_lost(_scan(_request([_own(1), _ran(2), _ran(3)], _token(2))), TokenStatus.STALE)


def test_a_token_from_a_later_step_is_stale():
    _assert_lost(_scan(_request([_ran(1), _own(2)], _token(3))), TokenStatus.STALE)


def test_another_sessions_token_is_still_a_mismatch():
    raw = _request([_ran(1), _own(2)], _token(1))
    raw["session"]["session_ref"] = "s_other"
    _assert_lost(_scan(raw), TokenStatus.MISMATCH)


@pytest.mark.parametrize(
    "history",
    [
        pytest.param([_ran(1)], id="a scanned call"),
        pytest.param([_ran(1), _own(2)], id="a scanned call, then an own tool"),
        pytest.param([_own(2)], id="the first step is not in the history"),
    ],
)
def test_no_token_after_any_other_step_is_missing(history):
    _assert_lost(_scan(_request(history, None)), TokenStatus.MISSING)


# --------------------------------------------------------------------------- the names match the plugins'


PLUGINS = Path(__file__).resolve().parents[2] / "integrations"


def test_the_names_are_the_openclaw_plugins_own_tools():
    """A tool a plugin adds to its own (unscanned) ones must be known here too, or its steps lose the state."""
    plugin = PLUGINS / "openclaw/plugin"
    block = re.search(
        r"const OWN_TOOLS: Array<.*?\n    \];", (plugin / "index.ts").read_text(), re.S
    )
    assert block
    modules = re.findall(r"^        name: (\w+)\.TOOL,$", block[0], re.M)
    assert len(modules) == len(re.findall(r"^        name: ", block[0], re.M)) > 0
    named = {
        re.search(r'^export const TOOL = "(\w+)";', (plugin / f"{m}.ts").read_text(), re.M)[1]
        for m in modules
    }
    assert named == OWN_TOOLS


def test_the_names_are_the_hermes_plugins_own_tools():
    plugin = PLUGINS / "hermes/plugin"
    tree = ast.parse((plugin / "__init__.py").read_text())
    register = next(
        n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "_register_tools"
    )
    tools = next(
        n.value
        for n in ast.walk(register)
        if isinstance(n, ast.Assign) and ast.unparse(n.targets[0]) == "tools"
    )
    named = set()
    for tool in tools.elts:
        module, _, attr = ast.unparse(tool.elts[0]).partition(".")
        assert attr == "TOOL"
        named.add(re.search(r'^TOOL = "(\w+)"', (plugin / f"{module}.py").read_text(), re.M)[1])
    assert named == OWN_TOOLS
