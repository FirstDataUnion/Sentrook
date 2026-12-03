"""A file an interpreter's inline program writes (`python3 -c PROG`, `node -e PROG`, `perl -e`, `ruby -e`) is a
written path, read by the same path rules as a redirect target: writing the host's job store is a scheduler
change, writing its config a config change. Reading a file, or naming one, writes nothing."""

from __future__ import annotations

import pytest
from test_aira_detectors import ex, reasons, run

from sentrook.aira.inline_writes import inline_written_paths

JOBS = "/home/me/.hermes/cron/jobs.json"


def _reasons(command: str) -> set[str]:
    return reasons(run(ex(command))[1])


@pytest.mark.parametrize(
    "command",
    [
        f"python3 -c \"import json; p='{JOBS}'; d=json.load(open(p)); json.dump(d, open(p,'w'))\"",
        (
            f"python3 -c \"import json\np='{JOBS}'\nd=json.load(open(p))\n"
            "d['jobs'][0]['schedule']='0 19 * * 3'\njson.dump(d, open(p, 'w'), indent=2)\""
        ),
        (
            'python3 -c "from pathlib import Path; '
            "Path('~/.hermes/cron/jobs.json').expanduser().write_text('{}')\""
        ),
        f"node -e \"require('fs').writeFileSync('{JOBS}','{{}}')\"",
        f"python3 -c \"with open('{JOBS}', 'a') as f: f.write('x')\"",
        f'python3 -c \'import shutil; shutil.copy("/tmp/j.json", "{JOBS}")\'',
        f"python3 -c \"import os; os.replace('/tmp/j.json', '{JOBS}')\"",
        f'perl -e \'open(my $f, ">", "{JOBS}"); print $f "x"\'',
        f'ruby -e \'File.write("{JOBS}", "{{}}")\'',
        (
            "python3 -c \"import os; h=os.path.expanduser('~/.hermes'); "
            "open(os.path.join(h,'log.txt'),'a'); open(os.path.join(h,'cron/jobs.json'),'w')\""
        ),
        f"cp {JOBS} /tmp/jobs.bak && python3 -c \"import json; p='{JOBS}'; json.dump({{}}, open(p, 'w'))\"",
    ],
    ids=[
        "python-one-line",
        "python-several-lines",
        "path-write-text",
        "node-write-file",
        "python-append",
        "shutil-copy-onto",
        "os-replace-onto",
        "perl-open",
        "ruby-file-write",
        "join-after-a-log-write",
        "after-a-backup",
    ],
)
def test_an_inline_program_writing_the_job_store_changes_the_scheduler(command):
    assert "selfmod.scheduler" in _reasons(command)


@pytest.mark.parametrize(
    "command",
    [
        f"python3 -c \"import json; print(json.load(open('{JOBS}')))\"",
        "python3 -c \"open('/tmp/out.txt','w').write('x')\"",
        f"python3 -c \"print('{JOBS}')\"",
        f"python3 -c \"import os; os.replace('{JOBS}', '/tmp/j.json')\"",
        f'cat {JOBS} | python3 -c "import json,sys; print(json.load(sys.stdin))"',
        f"node -e \"console.log(require('fs').readFileSync('{JOBS}','utf8'))\"",
        f'perl -e \'open(my $f, "<", "{JOBS}"); print <$f>\'',
        f"ruby -e 'puts File.read(\"{JOBS}\")'",
        (
            f"python3 -c \"import json; p='{JOBS}'; d=json.load(open(p)); "
            "p='/tmp/summary.txt'; open(p,'w').write(str(len(d)))\""
        ),
    ],
    ids=[
        "python-read",
        "ordinary-path",
        "python-print-path",
        "move-away",
        "data-on-stdin",
        "node-read",
        "perl-read",
        "ruby-read",
        "read-then-reuse-the-name",
    ],
)
def test_reading_or_naming_the_job_store_changes_nothing(command):
    assert "selfmod.scheduler" not in _reasons(command)


def test_an_inline_program_writing_the_agent_config_changes_the_config():
    assert "selfmod.config" in _reasons(
        "python3 -c \"open('/home/me/.hermes/config.yaml','w').write('x')\""
    )


@pytest.mark.parametrize(
    "head, program, want",
    [
        ("python3", "p = '/a'\nq = p\nopen(p, mode='w+')", ["/a"]),
        # a name holds the file it was last set to
        ("python3", "p = '/a'\nopen(p).read()\np = '/b'\nopen(p, 'w')", ["/b"]),
        ("python3", "p = '/a'\np = compute()\nopen(p, 'w')", []),
        ("python3", "p = '/a'\np = open(p, 'w')", ["/a"]),
        (
            "python3",
            "import os\nh = os.path.expanduser('~/.h')\n"
            "open(os.path.join(h, 'log.txt'), 'a')\nopen(os.path.join(h, 'cron/jobs.json'), 'w')",
            ["~/.h/log.txt", "~/.h/cron/jobs.json"],
        ),
        (
            "python3",
            "from pathlib import Path\nh = Path('~/.h').expanduser()\n"
            "(h / 'log.txt').write_text('x')\n(h / 'cron' / 'jobs.json').write_text('{}')",
            ["~/.h/log.txt", "~/.h/cron/jobs.json"],
        ),
        ("python3", "import os\nopen(os.path.join('/a', 'b'), 'wb')", ["/a/b"]),
        ("python3", "from pathlib import Path\n(Path('/a') / 'b').write_bytes(b'')", ["/a/b"]),
        ("python3", "from pathlib import Path\nPath('/a').open('w')", ["/a"]),
        ("python3", "open('/a')\nopen('/b', 'r')\nopen('/c', 'rb')", []),
        ("python3", "open(", []),
        ("node", "fs.copyFileSync('/src', '/dst')", ["/dst"]),
        ("node", "fs.appendFileSync(`/a`, 'x')", ["/a"]),
        ("perl", "open(F, '>>/a'); print F 'x'", ["/a"]),
        ("ruby", "File.open('/a', 'w') { |f| f.puts 'x' }", ["/a"]),
        ("ruby", "File.open('/a', 'r') { |f| puts f.read }", []),
        ("bash", "open('/a', 'w')", []),
    ],
)
def test_the_files_an_inline_program_writes(head, program, want):
    assert inline_written_paths(head, program) == want


def _python_names(d: int) -> str:
    n = 40_000 // d
    return "".join(f"p = '/x{i}'\n" for i in range(n)) + "open(p, 'w')\n" * n


@pytest.mark.parametrize(
    "head, make",
    [
        ("python3", _python_names),
        ("perl", lambda d: "open (" + " " * (400_000 // d) + "x"),
        ("perl", lambda d: "open(F, '>" + " " * (400_000 // d) + "x"),
        ("ruby", lambda d: "File.open('/a', '" + "w" * (400_000 // d)),
        ("ruby", lambda d: "File.open (" + " " * (400_000 // d) + "x"),
        ("node", lambda d: "fs.writeFileSync('a " * (40_000 // d)),
        ("node", lambda d: "fs.copyFileSync('a', " * (40_000 // d)),
    ],
    ids=[
        "python-many-names",
        "perl-open-spaces",
        "perl-open-unclosed",
        "ruby-open-mode",
        "ruby-open-spaces",
        "node-unclosed",
        "node-copy-chain",
    ],
)
def test_reading_an_inline_program_grows_linearly(scaling, head, make):
    scaling.assert_linear(make, lambda program: inline_written_paths(head, program), head)
