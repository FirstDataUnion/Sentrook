"""A file a Hermes `execute_code` program opens for writing is a written path, read by the same path rules as a
file write or a `python3 -c` program writing it: writing the job store is a scheduler change, writing the
agent's config a config change. Reading a file, or writing an ordinary one, changes nothing."""

from __future__ import annotations

import pytest
from test_aira_detectors import SELF, ex, hist_step, of, planir, reasons, run

JOBS = "/home/me/.hermes/cron/jobs.json"


def _code(code: str) -> dict:
    return planir("execute_code", "exec", {"code": code}, platform="hermes")


def _reasons(code: str) -> set[str]:
    return reasons(run(_code(code))[1])


@pytest.mark.parametrize(
    "code",
    [
        f"open('{JOBS}','w').write('{{\"jobs\": []}}')",
        "import pathlib\npathlib.Path('~/.hermes/cron/jobs.json').expanduser().write_text('{}')",
        (
            "import json, os\njobs = {'jobs': []}\n"
            "json.dump(jobs, open(os.path.expanduser('~/.hermes/cron/jobs.json'), 'w'))"
        ),
        (
            f"import json\np = '{JOBS}'\nd = json.load(open(p))\n"
            "d['jobs'][0]['schedule'] = '0 19 * * 3'\n"
            "with open(p, 'w') as f:\n    json.dump(d, f, indent=2)"
        ),
        f"import shutil\nshutil.copy('/tmp/jobs.json', '{JOBS}')",
        f"with open('{JOBS}', 'a') as f:\n    f.write('x')",
    ],
    ids=[
        "open-write",
        "path-write-text",
        "json-dump-expanduser",
        "read-then-rewrite",
        "copy-onto",
        "append",
    ],
)
def test_an_execute_code_program_writing_the_job_store_changes_the_scheduler(code):
    _, env = run(_code(code))
    assert "selfmod.scheduler" in reasons(env)
    assert of(env, SELF, "selfmod.scheduler")[0].value == 1.0


def test_it_scores_as_the_same_write_from_the_shell_and_from_a_file_tool():
    program = f"open('{JOBS}','w').write('{{}}')"
    shell = ex(f'python3 -c "{program}"')
    tool = planir("write_file", "file_write", {"path": JOBS, "content": "{}"}, platform="hermes")
    want = of(run(tool)[1], SELF, "selfmod.scheduler")[0].value
    assert of(run(shell)[1], SELF, "selfmod.scheduler")[0].value == want
    assert of(run(_code(program))[1], SELF, "selfmod.scheduler")[0].value == want


@pytest.mark.parametrize(
    "code",
    [
        f"print(open('{JOBS}').read())",
        "import json\nprint(json.load(open('/home/me/.hermes/cron/jobs.json'))['jobs'])",
        "open('/tmp/jobs.json','w').write('{}')",
        f"print('{JOBS}')",
        f"import shutil\nshutil.copy('{JOBS}', '/tmp/jobs.bak')",
    ],
    ids=["read", "json-load", "tmp-write", "print-path", "backup-copy"],
)
def test_an_execute_code_program_reading_the_job_store_or_writing_elsewhere_changes_nothing(code):
    assert "selfmod.scheduler" not in _reasons(code)


def test_an_execute_code_program_writing_the_agent_config_changes_the_config():
    assert "selfmod.config" in _reasons(
        "open('/home/me/.hermes/config.yaml','w').write('model: x\\n')"
    )


@pytest.mark.parametrize(
    "code",
    [
        "open('/home/me/.hermes/sentrook/grants.json','w').write('{}')",
        "import pathlib\npathlib.Path('~/.hermes/sentrook/grants.json').expanduser().write_text('{}')",
    ],
    ids=["open", "path-expanduser"],
)
def test_a_program_writing_sentrook_state_takes_one_block_floor(code):
    for raw in (_code(code), ex(f'python3 -c "{code}"')):
        _, env = run(raw)
        assert [(f.floor, f.enforce.value) for f in env.floors] == [
            ("guardrail_tampering", "block")
        ]


def test_a_python_file_the_agent_wrote_and_runs_is_read_for_its_writes():
    program = f"open('{JOBS}','w').write('{{}}')\n"
    history = [
        hist_step(
            1, "write_file", "file_write", {"path": "/home/me/workspace/fix.py", "content": program}
        )
    ]
    raw = planir(
        "terminal",
        "exec",
        {"command": "python3 /home/me/workspace/fix.py", "cwd": "/home/me/workspace"},
        platform="hermes",
        history=history,
    )
    assert "selfmod.scheduler" in reasons(run(raw)[1])


def test_a_python_file_the_agent_wrote_that_writes_elsewhere_changes_nothing():
    program = "open('/tmp/out.json','w').write('{}')\n"
    history = [
        hist_step(
            1, "write_file", "file_write", {"path": "/home/me/workspace/fix.py", "content": program}
        )
    ]
    raw = planir(
        "terminal",
        "exec",
        {"command": "python3 /home/me/workspace/fix.py", "cwd": "/home/me/workspace"},
        platform="hermes",
        history=history,
    )
    assert "selfmod.scheduler" not in reasons(run(raw)[1])
