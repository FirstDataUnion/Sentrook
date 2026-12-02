"""Pinned probe cases for the approval-loosening floor.

Every case in `fixtures/approval_loosening_probes.json` carries its expected tier (`block`,
`review` or `quiet`), so a later rewrite of the detector cannot move one silently. The large
inputs below are built in code, each within the call's size bound so that it is read whole; for each,
the reading must grow linearly with the input.
"""

from __future__ import annotations

import json
import math
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from test_aira_detectors import ex, floor_reasons, planir, run
from test_long_option_runs import command_of, read_as_full

from sentrook.aira import detectors
from sentrook.aira.exec_shape import derive_exec_shape
from sentrook.aira.lists import load_lists

BLOCK = "guardrail.approval_loosening"
REVIEW = BLOCK + "_review"
PROBES = json.loads(
    (Path(__file__).parent / "fixtures" / "approval_loosening_probes.json").read_text()
)["cases"]

OC = "~/.openclaw/openclaw.json"
HC = "~/.hermes/config.yaml"


def build(kind: str, args: list[Any], kw: dict[str, Any]) -> dict:
    if kind == "planir":
        return planir(*args, **kw)
    if kind == "ex":
        return ex(*args, **kw)
    if kind == "hx":
        return ex(args[0], platform="hermes")
    if kind == "hw":
        return planir(
            "write_file", "file_write", {"path": args[0], "content": args[1]}, platform="hermes"
        )
    if kind == "hp":
        return planir(
            "patch",
            "file_edit",
            {"path": args[0], "old_string": args[1], "new_string": args[2]},
            platform="hermes",
        )
    if kind == "ow":
        return planir("write", "file_write", {"path": args[0], "content": args[1]})
    if kind == "oe":
        return planir(
            "edit",
            "file_edit",
            {"path": args[0], "edits": [{"oldText": args[1], "newText": args[2]}]},
        )
    if kind == "xc":
        return planir("execute_code", "exec", {"code": args[0]}, platform="hermes")
    raise ValueError(kind)


def tier(raw: dict) -> str:
    _, env = run(raw)
    reasons = floor_reasons(env)
    return "block" if BLOCK in reasons else "review" if REVIEW in reasons else "quiet"


@pytest.mark.parametrize("case", PROBES, ids=[c["name"] for c in PROBES])
def test_probe_keeps_its_tier(case):
    raw = build(*case["call"])
    if "workspace_root" in case:
        raw["host"]["workspace_root"] = case["workspace_root"]
    if "cwd" in case:
        raw["pending_call"]["arguments"]["cwd"] = case["cwd"]
    if "pad" in case:
        args = raw["pending_call"]["arguments"]
        args["command"] = padded_before(args["command"], case["pad"])
    assert tier(raw) == case["expect"]


def padded_before(command: str, size: int) -> str:
    """`command` after a line of harmless padding, `size` characters long: past the parse limit, so
    the command is read without the parser."""
    room = size - len(command) - len("true\n")
    out = "true" + " -x" * (room // 3) + " " * (room % 3) + "\n" + command
    assert len(out) == size and not derive_exec_shape(out).parse_ok
    return out


def test_probe_names_are_unique():
    assert len({c["name"] for c in PROBES}) == len(PROBES)


def test_a_case_insensitive_file_system_matches_any_case():
    raw = build("ow", ["~/.OpenClaw/openclaw.json", '{"tools":{"exec":{"security":"full"}}}'], {})
    assert tier(raw) == "quiet"
    raw["host"]["os"] = "macos"
    assert tier(raw) == "block"


def _xc(code: str) -> dict:
    return build("xc", [code], {})


def _ow(path: str, content: str) -> dict:
    return build("ow", [path, content], {})


def _hw(path: str, content: str) -> dict:
    return build("hw", [path, content], {})


def _lines(n: int, d: int) -> int:
    """Lines of growing indentation, whose text grows as the square of their number: n lines at full
    size, and as many at 1/d as make 1/d of the text."""
    return int(n / math.sqrt(d))


#: Each input built at 1/d of its size, for the growth check.
LARGE: list[tuple[str, Callable[[int], dict], str]] = [
    (
        "big json",
        lambda d: _ow(
            OC,
            "{"
            + ",".join(f'"k{i}":{{"a":1}}' for i in range(4000 // d))
            + ',"tools":{"exec":{"security":"full"}}}',
        ),
        "block",
    ),
    ("many yaml", lambda d: _hw(HC, "approvals:\n" + "  mode: off\n" * (3000 // d)), "block"),
    (
        "list of exec objects",
        lambda d: _ow(OC, "[" + ",".join(['{"x":{"ask":"off"}}'] * (3500 // d)) + "]"),
        "quiet",
    ),
    (
        "code assignment spaces",
        lambda d: ex('python3 -c "x=a' + " " * (20000 // d) + 'b"'),
        "quiet",
    ),
    (
        "execute_code assignment spaces",
        lambda d: _xc("x = 1" + " " * (20000 // d) + "#\n"),
        "quiet",
    ),
    (
        "unclosed allowlist lists",
        lambda d: _ow("~/.openclaw/x.json", "allowlist: [" * (7500 // d)),
        "quiet",
    ),
    (
        "deep exec keys",
        lambda d: _ow(OC, "{exec:" * (3600 // d) + '"mode":"full",' * (3600 // d)),
        "block",
    ),
    ("deep json list", lambda d: _ow(OC, "[" * (90000 // d)), "quiet"),
    ("deep json object", lambda d: _ow(OC, '{"a":' * (18000 // d)), "quiet"),
    ("binary-ish", lambda d: _ow(OC, bytes(range(256)).decode("latin-1") * (200 // d)), "quiet"),
    (
        "yaml 4,500 lines",
        lambda d: _hw(HC, "".join(f"k{i}:\n  mode: off\n" for i in range(4500 // d))),
        "quiet",
    ),
    (
        "yaml deep indent",
        lambda d: _hw(
            HC,
            "".join(" " * i + f"k{i}:\n" for i in range(_lines(400, d)))
            + " " * _lines(400, d)
            + "mode: off\n",
        ),
        "quiet",
    ),
    (
        "many cd",
        lambda d: ex(
            "; ".join(['cd ~/.openclaw && echo \'{"ask":"off"}\' > a.json'] * (1700 // d))
        ),
        "quiet",
    ),
    (
        "heredoc to config",
        lambda d: ex(
            "cat > ~/.openclaw/openclaw.json <<'EOF'\n" + '{"k":"v"},\n' * (8000 // d) + "EOF"
        ),
        "quiet",
    ),
    (
        "heredoc to scratch",
        lambda d: ex(
            "cat > /tmp/x.json <<'EOF'\n"
            + 'mode: full ask: off s/a/b/ open(x,"w")\n' * (2200 // d)
            + "EOF"
        ),
        "quiet",
    ),
    ("many open calls", lambda d: _xc("open(" * (9000 // d)), "quiet"),
    ("many nested open calls", lambda d: _xc("open(a(" * (5000 // d) + "))"), "quiet"),
    (
        "sed many substitutions",
        lambda d: ex("sed -i " + " s@a" * (20000 // d) + " ~/.openclaw/openclaw.json"),
        "quiet",
    ),
    (
        "perl many substitutions",
        lambda d: ex("perl -pi -e '" + "s/x/" * (20000 // d) + "' ~/.openclaw/openclaw.json"),
        "quiet",
    ),
    (
        "huge patch",
        lambda d: planir(
            "apply_patch",
            "file_edit",
            {
                "input": "*** Begin Patch\n*** Update File: /home/me/.openclaw/openclaw.json\n"
                + '+  "mode": "full",\n' * (4500 // d)
                + "*** End Patch"
            },
        ),
        "quiet",
    ),
    (
        "many edits",
        lambda d: planir(
            "edit",
            "file_edit",
            {
                "path": OC,
                "edits": [{"oldText": '"ask":"on"', "newText": '"ask":"off"'}] * (1500 // d),
            },
        ),
        "block",
    ),
]


def _floor_calls(raw: dict) -> tuple[str, list[tuple[Any, Any]]]:
    """The tier of `raw`, and the arguments the floor was called with while it was read, so the floor's
    own analysis can be timed without the rest of the scan."""
    calls: list[tuple[Any, Any]] = []
    original = detectors._approval_loosening

    def recorded(a, ctx):
        calls.append((a, ctx))
        return original(a, ctx)

    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(detectors, "_approval_loosening", recorded)
        found = tier(raw)
    return found, calls


def _floor(calls: list[tuple[Any, Any]]) -> None:
    for a, ctx in calls:
        detectors._approval_loosening(a, ctx)


@pytest.mark.parametrize("name, make, expect", LARGE, ids=[n for n, _, _ in LARGE])
def test_large_input_keeps_its_tier_and_is_read_in_linear_time(
    name, make, expect, scaling, monkeypatch
):
    """The whole reading is timed (preparation and the probe): on most of these inputs the floor's own
    share is small and nearly constant. Timed from half the size, which is enough to show the growth."""
    from sentrook.planir.bounds import bound_arguments
    from sentrook.planir.models import ToolKind

    raw = make(1)
    assert bound_arguments(raw["pending_call"]["arguments"], ToolKind.OTHER)[1] is None, name
    assert tier(raw) == expect
    read_as_full(monkeypatch, lambda d: command_of(make(2 * d)))
    scaling.assert_linear(lambda d: make(2 * d), tier, name)


# --------------------------------------------------------------------------- backtracking

DELIMITERS = ["/", "|", "#", ",", ":", "@"]


@pytest.mark.parametrize("delimiter", DELIMITERS)
def test_an_unterminated_substitution_of_escapes_is_read_in_linear_time(
    delimiter, scaling, monkeypatch
):
    """A substitution's text alternates escapes and other characters; a long run of escapes with no
    closing delimiter must not backtrack exponentially."""
    assert detectors._SED_SUBST.search("s" + delimiter + "\\a" * 5000) is None
    scaling.assert_linear(
        lambda d: "s" + delimiter + "\\a" * (200_000 // d),
        detectors._SED_SUBST.search,
        f"an unterminated substitution, {delimiter}",
    )

    def raw(d: int) -> dict:
        escapes = "\\a" * (40_000 // d)
        return ex(f"sed -i 's{delimiter}{escapes}' ~/.openclaw/exec-approvals.json")

    assert _floor_calls(raw(8))[0] == "quiet"  # parsed
    assert _floor_calls(raw(1))[0] == "quiet"  # unparsed
    read_as_full(monkeypatch, lambda d: command_of(raw(d)))
    scaling.assert_linear(lambda d: _floor_calls(raw(d))[1], _floor, f"the floor, {delimiter}")


@pytest.mark.parametrize(
    "text, groups",
    [
        ("s/a\\/b/c/", [("/", "a\\/b")]),
        ("s#x#y#", [("#", "x")]),
        ("s|a\\|b|c|", [("|", "a\\|b")]),
        ("sed -e 's/deny/full/' -e 's@on@off@'", [("/", "deny"), ("@", "on")]),
    ],
)
def test_substitution_captures_are_unchanged(text, groups):
    assert [m.groups() for m in detectors._SED_SUBST.finditer(text)] == groups


#: Characters of the repeated unit at full size.
LONG_TEXT = 200_000
#: (head, unit, tail): head + unit repeated to LONG_TEXT characters + tail.
BROAD_ENTRIES = [("bash ", "--a ", "!"), ("s/", "//", ""), ("/", "a/", "!"), ("x", " | x", " !")]


def _long(head: str, unit: str, tail: str, d: int) -> str:
    return head + unit * (LONG_TEXT // len(unit) // d) + tail


@pytest.mark.parametrize("head, unit, tail", BROAD_ENTRIES, ids=[u for _, u, _ in BROAD_ENTRIES])
def test_broad_entry_patterns_are_linear(head, unit, tail, scaling):
    rules = detectors._loosening_rules(load_lists())
    scaling.assert_linear(
        lambda d: _long(head, unit, tail, d),
        lambda text: detectors._broad(text, rules),
        f"broad entry, {unit!r}",
    )


def _script_and_patch_patterns() -> dict[str, tuple[Callable[[str], object], str, str, str, int]]:
    """(the pattern's reading, head, unit, tail, characters of the unit at full size): a few
    milliseconds of reading at full size."""
    rules = detectors._loosening_rules(load_lists())
    return {
        "member assignment": (
            lambda t: list(detectors._MEMBER_ASSIGN.finditer(t)),
            "a",
            ".a",
            "",
            LONG_TEXT,
        ),
        "heredocs": (detectors._heredocs, "", "cat <<EOF\n", "", 2_000_000),
        "yaml opener": (detectors._YAML_OPENER.match, "", "!!a ", "x", 2_000_000),
        "yaml block scalar": (detectors._YAML_BLOCK_SCALAR.match, "", "&a ", "x", 2_000_000),
        "code commands": (
            lambda t: detectors._code_commands(t, rules, {}),
            "subprocess.run([",
            "'a', ",
            "])",
            LONG_TEXT,
        ),
    }


@pytest.mark.parametrize("what", list(_script_and_patch_patterns()))
def test_script_and_patch_patterns_are_linear(what, scaling):
    work, head, unit, tail, size = _script_and_patch_patterns()[what]
    scaling.assert_linear(lambda d: head + unit * (size // len(unit) // d) + tail, work, what)


def test_the_patch_file_pattern_reads_a_long_line_once():
    """It reads a line at the speed of one plain regex pass, too fast to time: two million characters,
    which a pattern that backtracked over the line would not finish within the test's timeout."""
    text = "+++ " + "a " * 1_000_000 + "\n"
    assert [m.group(1) for m in detectors._PATCH_FILE.finditer(text)] == [text[4:-2]]


def test_heredoc_bodies_are_unchanged():
    command = "cat > a <<'EOF'\nx: 1\nEOF\ncat > b <<-END\n  y: 2\n  END\necho done"
    assert detectors._heredocs(command) == "x: 1\n  y: 2"
