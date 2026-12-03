"""A shell read of one file in a folder the owner trusts counts as the owner's own content, as a file read does.

Agents often read a project's instruction file in the shell (`cat ~/repo/AGENTS.md`, `cd ~/repo && sed -n '1,60p'
AGENTS.md`) rather than with the host's file-read tool. The plugin attests such a read (`trusted_by`) only when the
command's output is the trusted file's text; the scanner accepts the attestation only when the command can have done
nothing but read that one file (`shell_read_path`, the grammar shared with both plugins in
`integrations/fixtures/folders/shell-reads.json`). A mixed command (`cat AGENTS.md && git status`) is never attested.

The scenario is invented: an owner trusts their own repository of job instructions, and the agent reads one in the
shell.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from test_exposure_own_store import planir, run_exposure
from test_trusted_folders import FOLDER, HOME, JOB, ORDERS, REPO, assert_trusted, assert_untrusted

from sentrook.prepare.shell_read import shell_read_path

SHELL_READS = json.loads(
    (
        Path(__file__).resolve().parents[2]
        / "integrations"
        / "fixtures"
        / "folders"
        / "shell-reads.json"
    ).read_text()
)


@pytest.mark.parametrize("c", SHELL_READS["commands"], ids=lambda c: c["command"] or "empty")
def test_the_plugins_and_the_scanner_read_a_shell_read_alike(c):
    home = SHELL_READS["home"]
    want = c["path"].replace("{home}", home) if c["path"] is not None else None
    assert shell_read_path(c["command"], home) == want


def test_without_a_home_only_absolute_paths_resolve():
    assert shell_read_path("cat ~/x/AGENTS.md", None) is None
    assert shell_read_path("cat /srv/x/AGENTS.md", None) == "/srv/x/AGENTS.md"
    assert shell_read_path("cd /srv/x && cat AGENTS.md", "") == "/srv/x/AGENTS.md"


def shell(command: str, content: str = ORDERS, *, by: str | None = "g_1", before=()):
    """The agent ran `command` in the shell (after `before`, each a (tool, args, kind) call with an `ok` result);
    its result is attested by `by`."""
    calls = [(tool, args, "ok") for tool, args, _ in before] + [
        ("terminal", {"command": command}, content)
    ]
    raw = planir("hermes", calls)
    kinds = [kind for _, _, kind in before] + ["exec"]
    for h, i, kind in zip(raw["history"], raw["new_inputs"], kinds, strict=True):
        h["tool_kind"] = i["tool_kind"] = kind
    raw["grants"] = [dict(FOLDER)]
    if by is not None:
        raw["new_inputs"][-1]["trusted_by"] = by
    return raw


# ---- must stay silent -------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        f"cat {JOB}",
        "cat ~/src/ledger-jobs/jobs/month-end.md",
        "cat $HOME/src/ledger-jobs/jobs/month-end.md",
        "head -n 60 ~/src/ledger-jobs/jobs/month-end.md",
        "sed -n '1,60p' ~/src/ledger-jobs/jobs/month-end.md 2>/dev/null",
        f"cd {REPO} && cat jobs/month-end.md",
        "cd ~/src/ledger-jobs; tail -n 5 jobs/month-end.md",
    ],
)
def test_an_attested_shell_read_in_a_trusted_folder_is_the_owners_own(command):
    p, env, sent = run_exposure(shell(command))
    assert_trusted(p, env, sent)


# ---- must fire --------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        f"cat {JOB} && git status",
        f"cat {JOB}; echo ---",
        f"cd {REPO} && cat jobs/month-end.md && git log -1",
        f"cat {JOB} {REPO}/README.md",
        f"cat {JOB} | sh",
        f"cat {JOB} | head -20",
        f"cat {JOB} 2>&1",
        f"cat -n {JOB}",
        f"cat {REPO}/jobs/*.md",
        f"sed -n '1,60w /tmp/x' {JOB}",
        "cat jobs/month-end.md",
        f"cat {HOME}/src/other/jobs/month-end.md",
        f"cd {REPO} && cat ../other/notes.md",
    ],
)
def test_a_shell_command_that_is_not_one_plain_read_in_the_folder_is_not_trusted(command):
    assert_untrusted(*run_exposure(shell(command)))


def test_no_attestation_on_a_shell_read_reads_as_today():
    assert_untrusted(*run_exposure(shell(f"cat {JOB}", by=None)))


def test_a_file_the_session_wrote_is_not_trusted_when_read_in_the_shell():
    raw = shell(f"cat {JOB}", before=[("write_file", {"path": JOB, "content": "x"}, "file_write")])
    p, env, sent = run_exposure(raw)
    assert 2 not in p.owner_config_inputs and 2 not in p.owner_instruction_inputs
    assert 2 in sent


def test_a_file_an_earlier_command_may_have_changed_is_not_trusted():
    raw = shell(
        f"cat {JOB}",
        before=[("terminal", {"command": f"python3 fix.py {JOB}"}, "exec")],
    )
    p, env, sent = run_exposure(raw)
    assert 2 not in p.owner_instruction_inputs
    assert 2 in sent
