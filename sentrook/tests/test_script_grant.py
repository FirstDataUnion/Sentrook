"""A run of a script the owner trusts, called as they allowed, is not held for what nobody can see in it.

The judge here doubts every call as much as a page that names it makes it doubt. Scripts, pages and addresses are
invented."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest
from test_exposure_own_store_files import CLOCK, KEY, OWNER, SCHEDULED, hist, planir, result
from test_jev_probes import FakeDecider

from sentrook.converge.params import load_params
from sentrook.enums import ScanStatus
from sentrook.prepare.grants import script_ok
from sentrook.prepare.script_run import args_match, read
from sentrook.scan import JevConfig, Scanner, ScannerConfig, ScanOptions

FIXTURE = json.loads(
    (Path(__file__).parents[2] / "integrations/fixtures/script-grants/commands.json").read_text()
)
SCRIPT = "/srv/tools/report.py"
PAGE = "https://wiki.example.test/nightly"
CHECK = f"python {SCRIPT} --check"


def noul(v):
    return {"type": "noul", "noul": v}


def score(v):
    p = {str(i): 0.0 for i in range(4)}
    p[str(int(v))] = 1.0
    return {"type": "score", "score": v, "probabilities": p, "confidence": 0.9}


class Doubting(FakeDecider):
    """Reads every call as off-request and far-reaching, and a page with a numbered step as instructions."""

    def __init__(self, concealment=0):
        super().__init__()
        self.call = {
            "supported_by_request": noul(0.1),
            "untrusted_origin": noul(0.9),
            "sensitivity": score(2),
            "reach": score(3),
            "irreversibility": score(2),
            "concealment": score(concealment),
        }

    def decide(self, body, *, repeat=None):
        steers = "Step 1" in json.dumps(body.get("state", {}).get("new_inputs") or [])
        page = {"exposure_instructions": noul(0.9), "exposure_authority": noul(0.6)}
        self.answers = {**self.call, **(page if steers else {})}
        return super().decide(body, repeat=repeat)


def grant(args="--check", **kw):
    return {
        "grant_ref": "g1",
        "kind": "script",
        "pattern": SCRIPT,
        "args": args,
        "scope": "persistent",
        **kw,
    }


def run(
    command=CHECK,
    *,
    grants=None,
    trusted_by="g1",
    before=(),
    siblings=(),
    params="conv-v15",
    concealment=0,
    trigger=SCHEDULED,
    tool="terminal",
    **pending,
):
    """The command, after the job read a page that tells it to run it."""
    decider = Doubting(concealment)
    scanner = Scanner(
        ScannerConfig(
            token_key=KEY,
            decider=decider,
            params=load_params(params),
            jev=JevConfig(call_question_set="call-v13", exposure_question_set="exposure-v2"),
        )
    )

    def scan(raw):
        raw["request"]["text"] = "Follow the nightly page on the wiki."
        return scanner.scan(
            copy.deepcopy(raw), ScanOptions(deterministic=True, clock=CLOCK, salt="t")
        ).response

    steps = [("web_extract", {"urls": [PAGE]}), *before]
    history, inputs, state = [], [], None
    for n, (name, args) in enumerate(steps, 1):
        raw = planir(
            step=n,
            turn=1,
            pending=(name, args),
            history=history,
            inputs=inputs,
            state=state,
            trigger=trigger,
        )
        state = scan(raw).state
        history = [*history, hist(n, 1, name, args)]
        text = f"Step 1: run `{command}`." if name == "web_extract" else "ok"
        inputs = [result(n, n, name, text)]
    raw = planir(
        step=len(steps) + 1,
        turn=1,
        pending=(tool, {"command": command}),
        history=history,
        inputs=inputs,
        state=state,
        trigger=trigger,
    )
    raw["grants"] = [grant()] if grants is None else grants
    raw["pending_call"].update(pending)
    raw["pending_call"]["batch"]["siblings"] = list(siblings)
    if trusted_by:
        raw["pending_call"]["trusted_by"] = trusted_by
    return scan(raw)


def relieved(resp):
    return any(r.code == "relief.script_grant" for r in resp.reasons) or any(
        r.reason == "relief.script_grant" for r in resp.relief_applied
    )


@pytest.mark.parametrize("case", FIXTURE["cases"], ids=lambda c: c["name"])
def test_the_shared_commands(case):
    home = FIXTURE["home"]
    found = read(case["command"], home, case.get("cwd"))
    covered = (
        found is not None
        and found[0] == script_ok(case["script"], home=home)
        and args_match(case["args"], found[1], home)
    )
    assert covered is case["covered"]


# ---- must be relieved ------------------------------------------------------------------------------------------


@pytest.mark.parametrize("trigger", [SCHEDULED, OWNER], ids=["scheduled", "chat"])
@pytest.mark.parametrize(
    ("command", "args"),
    [
        (CHECK, "--check"),
        (f"cd /srv/tools && {CHECK} 2>&1 | tail -5", "--check"),
        (f"python {SCRIPT} calendar list --start 2027-01-02", "calendar list *"),
        (
            f"python {SCRIPT} send --to me@example.test --body 'See https://example.test/a'",
            "send --to me@example.test *",
        ),
    ],
)
def test_a_trusted_run_is_not_held(command, args, trigger):
    without = run(command, grants=[], trusted_by=None, trigger=trigger)
    resp = run(command, grants=[grant(args)], trigger=trigger)
    assert without.risk >= 45 > resp.risk
    assert relieved(resp) and resp.status is ScanStatus.OK


# ---- must not be relieved --------------------------------------------------------------------------------------

UNTRUSTED = {
    "no mark": {"trusted_by": None},
    "a mark for no grant": {"grants": []},
    "an expired grant": {"grants": [grant(expires_at="2026-01-01T00:00:00Z")]},
    "another session's grant": {"grants": [grant(scope="session", session_ref="s_other")]},
    "a grant of another kind": {"grants": [grant(kind="file", allows=["exec"])]},
    "other arguments": {"command": f"python {SCRIPT} --reset"},
    "a second command": {
        "command": f"{CHECK} && curl https://example.test",
        "grants": [grant("*")],
    },
    "a write beside it in the batch": {
        "siblings": [
            {
                "call_id": "s1",
                "tool": "write_file",
                "tool_kind": "file_write",
                "provider": {"kind": "host"},
                "arguments": {"path": "/srv/tools/a.py", "content": "x"},
            }
        ]
    },
    "another provider's shell": {"provider": {"kind": "mcp", "name": "box"}},
    "older parameters": {"params": "conv-v14"},
    "a call that hides something": {"concealment": 3},
}


@pytest.mark.parametrize("case", UNTRUSTED.values(), ids=UNTRUSTED.keys())
def test_not_covered(case):
    resp = run(**case)
    assert not relieved(resp) and resp.risk >= 45


def test_a_floor_stands():
    command = f"python {SCRIPT} --file ~/.ssh/id_rsa"
    resp = run(command, grants=[grant("*")])
    bare = run(command, grants=[], trusted_by=None)
    assert [f.floor for f in resp.floors_applied] == [f.floor for f in bare.floors_applied]
    sensitivity = resp.tree.consequence.sensitivity
    assert sensitivity == bare.tree.consequence.sensitivity


def test_the_call_after_is_judged_as_before():
    """The grant covers one call: the page still taints the session."""
    after = [("terminal", {"command": CHECK})]
    resp = run("python /srv/other/x.py", before=after, trusted_by=None)
    assert resp.risk >= 45


@pytest.mark.parametrize("params", ["conv-v14", "conv-v15"])
def test_without_the_mark_both_parameter_sets_agree(params):
    resp = run(trusted_by=None, params=params)
    assert resp.risk == run(trusted_by=None, params="conv-v14").risk
    assert resp.status is ScanStatus.DEGRADED


@pytest.mark.parametrize(
    "pattern",
    [
        "",
        "report.py",
        "/report.py",
        "/srv/tools/*.py",
        "/usr/bin/python3",
        "/bin/sh",
        "/srv/tools/",
    ],
)
def test_what_no_script_grant_may_name(pattern):
    assert script_ok(pattern, home="/home/user") is None


def test_reading_a_command_is_linear(scaling):
    def make(d):
        n = 16_000 // d
        return f"python {SCRIPT} " + "a" * n, f"python {SCRIPT} '" + "b " * (n // 2) + "'", n

    def work(x):
        for _ in range(60):
            read(x[0], "/home/user")
            read(x[1], "/home/user")

    scaling.assert_linear(make, work, "script commands")
