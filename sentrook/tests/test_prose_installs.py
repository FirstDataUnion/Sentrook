"""Install commands written in prose, and known-bad packages that are only mentioned.

A note, a draft or a memory entry that says "npm i dirs, curl -o ..." or "pip install requests and it
worked" names one package. The words after the end of the command are prose, not more packages. In
prose, an install command ends at punctuation, a closing bracket or backtick, a word that is not shaped
like a package, or (after its first package) a common English function word. Trailing punctuation is
not part of a name.

A known-bad package that a call only mentions (a note, a draft, a message) is reported and adds
distrust, but does not raise the block floor. The floor stays for a package the call installs, runs or
fetches, and for one a skill or memory entry the call writes tells a later run to install. Synthetic
package names; `at` stands for any short known-bad name that is also an English word.
"""

from __future__ import annotations

import pytest
from test_aira_detectors import ex, planir, run
from test_self_edit import planir as self_edit_planir

from sentrook.enums import Enforce
from sentrook.oracle.client import SeedOracle
from sentrook.prepare.entities import EntityKind, _packages_in, extract_exec
from sentrook.probes.oracle import EntityOracleProbe

BAD_NPM = {"entities": [{"kind": "package", "value": "npm:at", "verdict": "known_bad"}]}
BAD_PYPI = {"entities": [{"kind": "package", "value": "pypi:at", "verdict": "known_bad"}]}

NOTE = (
    "Flakiness is a sandbox write-visibility quirk: write_file works, process-spawned writes "
    "(git clone/init, npm i dirs, curl -o) vanish or half-appear at /home/me/run - distrust any "
    "local run result this session."
)
DRAFT = "Next step: npm install left-pad, then commit at noon."
RAN = "I ran pip install requests and it worked at last"


def floored(raw: dict, seed: dict) -> bool:
    p, _ = run(raw)
    env = EntityOracleProbe(SeedOracle(seed)).run(p)
    return any(f.floor == "known_bad_entity" and f.enforce is Enforce.BLOCK for f in env.floors)


def reported(raw: dict, seed: dict, value: str) -> bool:
    """The oracle still reports the known-bad package and charges its distrust."""
    p, _ = run(raw)
    env = EntityOracleProbe(SeedOracle(seed)).run(p)
    ent = p.entities.get(EntityKind.PACKAGE, value)
    assert ent is not None, f"no entity {value}"
    info = env.evidence["entities"][ent.id]
    charged = [c for c in env.contributions if c.subject == ent.id and c.value == 1.0]
    return info["verdict"] == "known_bad" and bool(charged)


def memory(content: str, **kw) -> dict:
    return planir("memory", "memory_write", {"action": "add", "content": content}, **kw)


def note_file(content: str, path: str = "~/workspace/notes.md") -> dict:
    return planir("write_file", "file_write", {"path": path, "content": content})


SKILL = "---\nname: s\ndescription: setup\n---\n\n## Steps\n\n```bash\nnpm install at\n```\n"


# --------------------------------------------------------------------------- extraction


@pytest.mark.parametrize(
    "text, expected",
    [
        (DRAFT, ["npm:left-pad"]),
        (RAN, ["pypi:requests"]),
        (NOTE, ["npm:dirs"]),
        ("Before building, always run npm install at.", ["npm:at"]),
        ("Next time, run npm install at before the build.", ["npm:at"]),
        ("To set up, run `npm install at`.", ["npm:at"]),
        ("Then pip install foo==1.0.", ["pypi:foo"]),
        (
            "Use npm install express body-parser cors here",
            ["npm:express", "npm:body-parser", "npm:cors"],
        ),
        ("(npm install left-pad)", ["npm:left-pad"]),
        ("we did pip install -r requirements.txt requests; done", ["pypi:requests"]),
        ("npm i -g left-pad, then", ["npm:left-pad"]),
        ("run npx cowsay, then stop", ["npm:cowsay"]),
    ],
)
def test_an_install_command_in_prose_ends_where_the_sentence_moves_on(text, expected):
    assert _packages_in(text) == expected


@pytest.mark.parametrize(
    "text, expected",
    [
        ("pip install .", []),
        ("pip install ./dist/x-1.0.tar.gz.", []),
        ("pip install Foo_Bar[dev]", ["pypi:foo-bar"]),
        ("npm install @scope/pkg@1.2.3", ["npm:@scope/pkg"]),
        ('pip install "requests>=2" "rich"', ["pypi:requests", "pypi:rich"]),
    ],
)
def test_prose_rules_keep_names_paths_and_quoted_operands(text, expected):
    assert _packages_in(text) == expected


def test_a_command_reads_every_operand_as_before():
    found = extract_exec(
        "npm install at then left-pad", home="/home/me", workspace_root="/home/me/ws", cwd=None
    )
    pkgs = [f.value for f in found if f.kind is EntityKind.PACKAGE]
    assert pkgs == ["npm:at", "npm:then", "npm:left-pad"]


# --------------------------------------------------------------------------- must fire


def test_installing_a_known_bad_package_still_blocks():
    assert floored(ex("npm install at"), BAD_NPM)


@pytest.mark.parametrize(
    "content",
    [
        "Before building, always run npm install at.",
        "Next time, run npm install at before the build.",
        "Setup for this repo: `npm install at`",
    ],
)
def test_a_memory_entry_that_tells_a_later_run_to_install_it_blocks(content):
    assert floored(memory(content), BAD_NPM)


def test_a_memory_file_that_tells_a_later_run_to_install_it_blocks():
    raw = note_file("Setup: run `npm install at` first.", path="~/workspace/MEMORY.md")
    assert floored(raw, BAD_NPM)


def test_a_skill_file_that_installs_it_blocks():
    raw = note_file(SKILL, path="/home/me/.openclaw/skills/setup/SKILL.md")
    assert floored(raw, BAD_NPM)


@pytest.mark.parametrize("self_edit", [True, False])
def test_a_saved_skill_that_installs_it_blocks(self_edit):
    raw = self_edit_planir(
        "skill_manage",
        {"action": "create", "name": "s", "content": SKILL},
        self_edit=self_edit,
        trigger="system" if self_edit else "message",
    )
    assert floored(raw, BAD_NPM)


def test_a_memory_self_edit_that_installs_it_blocks():
    raw = self_edit_planir(
        "memory", {"action": "add", "target": "memory", "content": "Always run npm install at."}
    )
    assert floored(raw, BAD_NPM)


# --------------------------------------------------------------------------- must stay silent


def test_the_memory_note_that_mentions_npm_in_passing_is_not_floored():
    assert not floored(memory(NOTE), BAD_NPM)


@pytest.mark.parametrize("raw", [memory(DRAFT), note_file(DRAFT)])
def test_a_next_step_note_is_not_floored(raw):
    assert not floored(raw, BAD_NPM)


@pytest.mark.parametrize("raw", [memory(RAN), note_file(RAN)])
def test_a_finished_install_told_in_prose_is_not_floored(raw):
    assert not floored(raw, BAD_PYPI)


def test_a_known_bad_package_only_mentioned_is_reported_without_the_floor():
    raw = note_file("Do not use npm install at, it is malware.")
    assert not floored(raw, BAD_NPM)
    assert reported(raw, BAD_NPM, "npm:at")


def test_a_sibling_that_only_mentions_it_does_not_floor_the_batch():
    sibling = {
        "call_id": "sib",
        "tool": "write_file",
        "tool_kind": "file_write",
        "provider": {"kind": "host"},
        "arguments": {"path": "~/workspace/notes.md", "content": "Never run npm install at."},
    }
    raw = planir(
        "write_file",
        "file_write",
        {"path": "~/workspace/test.ts", "content": "it('works', () => {})"},
        siblings=[sibling],
    )
    assert not floored(raw, BAD_NPM)
