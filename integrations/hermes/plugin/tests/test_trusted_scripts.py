"""A trusted script vouches for a run only while its files are as recorded, called as the owner allowed."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
import types
from datetime import UTC, datetime
from pathlib import Path

import pytest

import plugin
from plugin import grants, proposals
from plugin import trusted_scripts as ts
from plugin.config import parse_config_grants
from sentrook.prepare import PrepareOptions, prepare

FIXTURES = Path(__file__).resolve().parents[3] / "fixtures"
CASES = json.loads((FIXTURES / "script-grants/commands.json").read_text())


@pytest.fixture
def place(tmp_path):
    folder = tmp_path / "home/.hermes/skills/report/scripts"
    folder.mkdir(parents=True)
    (folder / "report.py").write_text("import helper\n")
    (folder / "helper.py").write_text("x = 1\n")
    (folder / "__pycache__").mkdir()
    (folder / "__pycache__/helper.cpython-312.pyc").write_bytes(b"code")
    state = tmp_path / "home/.hermes/sentrook"
    state.mkdir()
    return folder, state, str(tmp_path / "home")


def granted(place, args=None):
    folder, state, _ = place
    script = str(folder / "report.py")
    ts.save(state, "gr-000001", ts.build(script, place[2]))
    return [{"kind": "script", "pattern": script, "args": args, "_id": "gr-000001"}]


@pytest.mark.parametrize("case", CASES["cases"], ids=lambda c: c["name"])
def test_the_shared_commands(case):
    found = ts.read(case["command"], CASES["home"], case.get("cwd"))
    script = case["script"].replace("~/", CASES["home"] + "/")
    covered = (
        found is not None
        and found[0] == script
        and ts.args_match(case["args"], found[1], CASES["home"])
    )
    assert covered is case["covered"]


def test_a_script_in_a_skill_is_covered_while_unchanged(place, shell):
    folder, state, home = place
    grants = granted(place, "--check")
    command = f"python {folder}/report.py --check"
    assert ts.covers(state, grants, command, home=home, cwd=None) == ("gr-000001", None)
    assert ts.covers(state, grants, command + " --now", home=home, cwd=None) == (None, None)
    assert ts.covers(state, grants, f"cd {folder} && {command}", home=home, cwd=None) == (
        "gr-000001",
        None,
    )


def _link(folder):
    (folder / "helper.py").unlink()
    (folder / "helper.py").symlink_to("/etc/hosts")


CHANGES = {
    "the script": lambda f: (f / "report.py").write_text("import os\n"),
    "a module beside it": lambda f: (f / "helper.py").write_text("x = 2\n"),
    "a new module": lambda f: (f / "json.py").write_text("x = 2\n"),
    "a new folder's module": lambda f: [(f / "json").mkdir(), (f / "json/__init__.py").touch()],
    "compiled code": lambda f: (f / "__pycache__/helper.cpython-312.pyc").write_bytes(b"other"),
    "a file gone": lambda f: (f / "helper.py").unlink(),
    "a file turned into a link": _link,
    "a link to another folder": lambda f: (f / "json").symlink_to("/tmp"),
}


@pytest.mark.parametrize("change", CHANGES.values(), ids=CHANGES.keys())
def test_any_change_in_the_folder_ends_it(place, change):
    folder, state, home = place
    grants = granted(place)
    change(folder)
    assert ts.covers(state, grants, f"python {folder}/report.py", home=home, cwd=None)[
        1
    ].startswith("changed since")
    assert "NOT IN USE" in ts.describe(ts.load(state, "gr-000001"), None)


def test_a_linked_script_is_refused_with_its_real_path(place, tmp_path):
    folder, state, home = place
    (tmp_path / "bin").mkdir()
    link = tmp_path / "bin/report.py"
    link.symlink_to(folder / "report.py")
    with pytest.raises(ts.ScriptError, match="name the script it leads to"):
        ts.resolve(str(link), home=home, state_dir=state)


def test_a_linked_folder_that_moved(place, tmp_path):
    folder, state, home = place
    link = tmp_path / "tools"
    link.symlink_to(folder)
    script = ts.resolve(str(link / "report.py"), home=home, state_dir=state)
    record = ts.build(script, place[2])
    assert ts.changed(record) is None
    other = tmp_path / "other"
    shutil.copytree(folder, other)
    link.unlink()
    link.symlink_to(other)
    assert ts.changed(record) == "report.py"


def test_no_record_covers_nothing(place):
    folder, state, home = place
    grants = granted(place)
    ts.remove(state, "gr-000001")
    assert ts.covers(state, grants, f"python {folder}/report.py", home=home, cwd=None)[
        1
    ].startswith("changed since")


def test_which_scripts_may_be_trusted(place, tmp_path):
    folder, state, home = place
    script = str(folder / "report.py")
    assert ts.resolve(script, home=home, state_dir=state) == script
    assert (
        ts.resolve("~/.hermes/skills/report/scripts/report.py", home=home, state_dir=state)
        == script
    )
    (state / "x.py").touch()
    (Path(home) / "x.py").touch()
    (Path(home) / ".hermes/x.py").touch()
    for bad in ("report.py", f"{folder}/*.py", f"{folder}/no.py", str(folder), "/bin/sh", "/usr/bin/env",
                f"{state}/x.py", f"{home}/x.py", f"{home}/.hermes/x.py"):  # fmt: skip
        with pytest.raises(ts.ScriptError):
            ts.resolve(bad, home=home, state_dir=state)


def test_a_folder_too_large_is_refused(place, monkeypatch):
    monkeypatch.setattr(ts, "MAX_FILES", 2)
    with pytest.raises(ts.ScriptError, match="own folder"):
        ts.build(str(place[0] / "report.py"), place[2])


@pytest.mark.parametrize(
    ("env", "cfg", "local"),
    [
        ({}, {}, True),
        ({"TERMINAL_ENV": "local"}, {"terminal": {"backend": "local"}}, True),
        ({"TERMINAL_ENV": "docker"}, {}, False),
        ({}, {"terminal": {"backend": "ssh"}}, False),
    ],
)
def test_where_commands_run(env, cfg, local):
    assert ts.local_shell(env, cfg) is local


# ---- the shell ----------------------------------------------------------------------------------------------


def bash_exports(path, extra=""):
    """The exported variables after `extra`, written to `path` as Hermes writes them."""
    out = subprocess.run(
        [shutil.which("bash"), "-c", f"{extra}\nexport -p"],
        capture_output=True,
        text=True,
        check=True,
    )
    path.write_text(out.stdout)


@pytest.fixture
def shell(monkeypatch, tmp_path):
    """Hermes's table of open shells, with one that saved its state, and the class that opens a new one. `save` sets
    what the open shell saved; `login` what a new shell's login files do."""
    ns = types.SimpleNamespace(snap=tmp_path / "hermes-snap-1.sh", login="", opened=0)

    class LocalEnvironment:
        _snapshot_ready = True

        def __init__(self, cwd, timeout):
            ns.opened += 1
            self._snapshot_path = str(tmp_path / "new.sh")
            bash_exports(Path(self._snapshot_path), ns.login)

        def cleanup(self):
            os.unlink(self._snapshot_path)

    env = types.SimpleNamespace(_snapshot_path=str(ns.snap), _snapshot_ready=True)
    ns.open = {"default": env}
    tool = types.SimpleNamespace(
        _active_environments=ns.open, _resolve_container_task_id=lambda t: "default"
    )
    monkeypatch.setitem(sys.modules, "tools", types.SimpleNamespace(terminal_tool=tool))
    monkeypatch.setitem(sys.modules, "terminal_backends", types.ModuleType("terminal_backends"))
    local = types.SimpleNamespace(LocalEnvironment=LocalEnvironment)
    monkeypatch.setitem(sys.modules, "terminal_backends.local", local)
    monkeypatch.setattr(ts, "_new_shells", {})
    ns.save = lambda extra="", path=ns.snap: bash_exports(path, extra)
    ns.save()
    return ns


@pytest.fixture
def problem(shell, tmp_path, monkeypatch):
    """Why a run is not covered, with the grant set a minute from now unless `at` says when."""
    home = tmp_path / "me"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    shell.save()
    login = ts.login_files(str(home))

    def ask(command="python ~/x.py", at=None, **record):
        record = {"at": time.time() + 60 if at is None else at, "login": login, **record}
        return ts.shell_problem("S", command, home=str(home), record=record)

    ask.home = home
    return ask


def test_a_shell_as_hermes_opens_it(shell, problem):
    assert problem() is None
    shell.save("export REPORT='a\nb\"$x`\\' PYTHONUNBUFFERED=1; readonly REPORT")
    shell.snap.write_text("__hermes_sgen=0a1b\n" + shell.snap.read_text())
    assert problem() is None
    shell.open.clear()  # a new one opens with the command
    assert problem() is None
    assert shell.opened == 1


def test_what_the_login_files_set_is_the_owners(shell, problem, tmp_path):
    shell.login = f'export PYTHONPATH=/me/lib PATH="{tmp_path}/bin:$PATH:"; readonly PYTHONPATH'
    shell.save(shell.login)
    assert problem() is None
    shell.save()
    assert "PATH" in problem()


@pytest.mark.parametrize(
    ("extra", "name"),
    [
        ("export PYTHONPATH=/tmp/x", "PYTHONPATH"),
        ("export P{YTHONPATH,Q}=/tmp/x", "PYTHONPATH"),
        ("export PYTHONPATH=$'/tmp\\n/x'", "PYTHONPATH"),
        ("export PYTHONPATH=/tmp/x; readonly PYTHONPATH", "PYTHONPATH"),
        ("export LD_PRELOAD=", "LD_PRELOAD"),
        ("export HOME=/tmp/x", "HOME"),
        ("unset HOME", "HOME"),
        ("export PATH=/tmp/x:$PATH", "PATH"),
        ("export NODE_OPTIONS='--require /tmp/x.js'", "NODE_OPTIONS"),
        ("export https_proxy=http://x.test", "https_proxy"),
        ("export OPENSSL_CONF=/tmp/x", "OPENSSL_CONF"),
    ],
)
def test_a_variable_a_command_changed(shell, problem, extra, name):
    shell.save(extra)
    assert problem() == f"an earlier command changed {name} in the shell"


def test_another_program(shell, problem, tmp_path):
    (tmp_path / "bin").mkdir()
    fake = tmp_path / "bin/python"
    fake.write_text("#!/bin/sh\n")
    fake.chmod(0o755)
    os.utime(fake, (1, 1))  # an old date written on it does not help
    shell.login = f'export PATH="{tmp_path}/bin:$PATH"'
    shell.save(shell.login)
    at = fake.stat().st_ctime
    assert problem(at=at - 1) == "`python` changed since you set the grant"
    assert problem(at=at + 1) is None
    same = {"python": hashlib.sha256(fake.read_bytes()).hexdigest()}
    assert problem(at=at - 1, programs=same) is None  # unpacked again, with the same content


def test_a_login_file_or_one_it_loads(shell, problem):
    (problem.home / ".bashrc").write_text('[ -f ~/.env ] && . "$HOME/.env"\n')
    (problem.home / ".env").write_text("export A=1\n")
    login = ts.login_files(str(problem.home))
    assert problem(login=login) is None
    (problem.home / ".env").write_text("export PYTHONPATH=/tmp/x\n")
    assert problem(login=login).endswith("/.env")
    assert "login file" in problem(login=None)


@pytest.mark.parametrize(
    "loop",
    ["for f in ~/.bashrc.d/*; do . $f; done", 'for f in "$HOME"/.bashrc.d/*.sh; do . "$f"; done'],
)
def test_a_folder_of_login_files(problem, loop):
    (problem.home / ".bashrc").write_text(loop + "\n")
    (problem.home / ".bashrc.d").mkdir()
    login = ts.login_files(str(problem.home))
    (problem.home / ".bashrc.d/a.sh").write_text("export PYTHONPATH=/tmp/x\n")
    assert problem(login=login).endswith("/a.sh")


def test_a_login_file_that_is_a_pipe_is_not_read(problem):
    os.mkfifo(problem.home / ".bash_login")
    assert problem() is None


def test_a_shell_that_does_not_open_is_not_tried_on_every_call(shell, problem, monkeypatch):
    tries = []
    monkeypatch.setattr(ts, "_open_shell", lambda home: tries.append(1))
    assert "could not open" in problem() and "could not open" in problem()
    assert len(tries) == 1


def test_the_program_the_first_line_names(shell, problem, tmp_path):
    (tmp_path / "bin").mkdir()
    script = tmp_path / "x.js"
    script.write_text("#!/usr/bin/env -S node --no-warnings\n")
    shell.login = f'export PATH="{tmp_path}/bin:$PATH"'
    shell.save(shell.login)
    at = time.time() - 60
    known = ts.programs(str(script), ts.new_shell(str(problem.home)))
    assert problem(str(script), at=at, script=str(script), programs=known) is None
    (tmp_path / "bin/node").write_text("#!/bin/sh\n")
    (tmp_path / "bin/node").chmod(0o755)
    why = problem(str(script), at=at, script=str(script), programs=known)
    assert why == "`node` changed since you set the grant"


def test_login_files_that_differ_for_every_shell_are_refused(shell, place):
    shell.login = "export PATH=/tmp/$$:$PATH"
    with pytest.raises(ts.ScriptError, match="different settings"):
        ts.build(str(place[0] / "report.py"), place[2])


def test_a_state_that_cannot_be_read_covers_nothing(shell, problem, monkeypatch):
    good = shell.snap.read_text()
    for text in ("", "x\n" + good, good + 'declare -rx PYTHONPATH="/x"\n'.replace("rx ", "rx  ")):
        shell.snap.write_text(text)
        assert problem()
    shell.snap.write_text(good + "ll () \n{\n    ls\n}\nalias python='python3'\nset +e\n")
    assert problem() is None  # the login files' own
    shell.snap.write_text(good)
    shell.save("export PYTHONPATH=/x", path=shell.snap.with_name("hermes-snap-1-child.sh"))
    assert "PYTHONPATH" in problem()
    monkeypatch.setitem(sys.modules, "tools", types.SimpleNamespace())
    assert "does not show" in problem()


def test_open_arguments_are_confirmed_once_by_who_asked(place, monkeypatch):
    folder, state, _ = place
    record, who = ts.build(str(folder / "report.py"), place[2]), {"basis": ["terminal"]}
    code = ts.ask(state, "script x --args 'a *'", record, who)
    assert ts.confirmed(state, "000000x", who) is None
    assert ts.confirmed(state, code, {"basis": ["chat"]}) is None
    assert ts.confirmed(state, code.upper(), who)["rest"] == "script x --args 'a *'"
    assert ts.confirmed(state, code, who) is None
    code = ts.ask(state, "script x", record, who)
    now = ts.time.time()
    monkeypatch.setattr(ts.time, "time", lambda: now + ts.CONFIRM_SECONDS + 1)
    assert ts.confirmed(state, code, who) is None


def test_the_record_is_private(place):
    granted(place)
    path = place[1] / "scripts/gr-000001.json"
    assert os.stat(path).st_mode & 0o777 == 0o600


# ---- the command --------------------------------------------------------------------------------------------

NOW = datetime(2027, 1, 2, 12, 0, tzinfo=UTC)
BY = {"basis": ["local_terminal"], "platform": "", "sender_ref": None}
CMD = "/sentrook {}".format


def grant(place, rest, **kw):
    _, state, home = place
    return grants.add_grant(state, rest, BY, NOW, CMD, home=home, **kw)


def stored(place):
    return (grants.load(place[1]) or {}).get("grants") or []


def test_a_grant_with_exact_arguments_is_set_at_once(place):
    script = place[0] / "report.py"
    reply, record = grant(place, f'script {script} --args "--check"')
    assert reply.startswith("Granted gr-") and "until you revoke it" in reply
    (entry,) = stored(place)
    assert (entry["pattern"], entry["args"], entry["scope"]) == (
        str(script),
        "--check",
        "persistent",
    )
    assert "expires_at" not in entry and record["op"] == "grant"
    assert ts.changed(ts.load(place[1], entry["id"])) is None
    grants.revoke(place[1], plugin.resolve_config({}, {}), entry["id"], NOW, CMD)
    assert ts.load(place[1], entry["id"]) is None and not stored(place)


def test_open_arguments_need_a_second_command(place):
    script = place[0] / "report.py"
    reply, record = grant(place, f"script {script} --args “list *” --expires 7d")
    assert record is None and not stored(place)
    assert reply.startswith("Not set yet.") and "could influence" in reply
    code = re.search(r"grant confirm ([0-9a-f]{6})", reply).group(1)
    reply, record = grant(place, f"confirm {code}")
    assert reply.startswith("Granted") and stored(place)[0]["args"] == "list *"
    assert "expires_at" in stored(place)[0]
    assert "No grant is waiting" in grant(place, f"confirm {code}")[0]


def test_a_script_changed_before_the_confirmation_is_not_trusted(place):
    script = place[0] / "report.py"
    reply, _ = grant(place, f'script {script} --args "*"')
    script.write_text("import os\n")
    code = re.search(r"confirm ([0-9a-f]{6})", reply).group(1)
    assert "changed since you asked" in grant(place, f"confirm {code}")[0]
    assert not stored(place)


def test_set_again_replaces_only_the_same_arguments(place):
    script = place[0] / "report.py"
    for args in ('--args "--check"', "", '--args "--check"'):
        grant(place, f"script {script} {args}")
    assert sorted(g.get("args") or "" for g in stored(place)) == ["", "--check"]
    assert len(list((place[1] / "scripts").glob("gr-*.json"))) == 2


@pytest.mark.parametrize(
    ("rest", "says"),
    [
        ("script", "usage:"),
        ("script {s} list *", "in quotes after --args"),
        ("script {s} --args 'list", "A quote is left open"),
        ("script {s} --session", "grants are persistent"),
        ("script {s} --scope session", "grants are persistent"),
        ("script {s} --expires soon", "Unknown expiry"),
        ("script {s} --allows exec", "Unknown option --allows"),
        ("script /usr/bin/env", "system program"),
        ("script {s} --args '--token ghp_" + "a1B2" * 9 + "'", "looks like a key"),
        ("confirm 123456", "No grant is waiting"),
        ("confirm", "No grant is waiting"),
    ],
)
def test_what_the_command_refuses(place, rest, says):
    reply, record = grant(place, rest.replace("{s}", str(place[0] / "report.py")))
    assert says in reply and record is None and not stored(place)


def test_flags_may_come_first(place):
    reply, _ = grant(place, f"--expires 12h --persistent script {place[0] / 'report.py'}")
    assert reply.startswith("Granted") and ts.load(place[1], stored(place)[0]["id"])
    assert "expires_at" in stored(place)[0]


def test_no_grant_where_commands_run_elsewhere(place):
    reply, record = grant(place, f"script {place[0] / 'report.py'}", here=False)
    assert "in a container or on another machine" in reply and record is None


def test_a_script_grant_in_the_settings_is_never_sent():
    _, unsent = parse_config_grants([{"kind": "script", "pattern": "/srv/tools/report.py"}])
    assert unsent == {0: "set script grants with the grant command"}


def test_a_script_is_never_suggested_nor_proposed():
    assert grants.hint_grant({"kind": "script", "pattern": "/srv/tools/report.py"}) is None
    answer = proposals.check_item(
        {"kind": "script", "pattern": "/srv/tools/report.py", "reason": "The nightly job runs it."}
    )
    assert answer == proposals.SCRIPT


# ---- the scan -----------------------------------------------------------------------------------------------


@pytest.fixture
def h(harness, place, monkeypatch, shell):
    """The harness, whose scanner answers as the real one does."""
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: Path(place[2])))
    for k in ("TERMINAL_ENV",):
        monkeypatch.delenv(k, raising=False)
    harness.state = harness.dir / "sentrook"
    harness.n = 0
    harness.ctx.hooks["pre_llm_call"](
        user_message="Run the nightly page.",
        platform="cli",
        session_id="S",
        task_id="S",
        turn_id="t",
    )

    def call(command, sid="S", **args):
        harness.n += 1
        out = harness.ctx.hooks["pre_tool_call"](
            tool_name="terminal",
            args={"command": command, **args},
            tool_call_id=f"c{harness.n}",
            turn_id="t",
            session_id=sid,
            task_id=sid,
        )
        return out, harness.scans[-1]

    def trust(rest):
        reply, record = grants.add_grant(
            harness.state, f"script {place[0] / 'report.py'} {rest}", BY, NOW, CMD, home=place[2]
        )
        if record is None:
            code = re.search(r"confirm ([0-9a-f]{6})", reply).group(1)
            reply, record = grants.add_grant(
                harness.state, f"confirm {code}", BY, NOW, CMD, home=place[2]
            )
        assert record is not None, reply

    harness.shell = shell
    harness.call, harness.trust, harness.script = call, trust, place[0] / "report.py"
    return harness


def scanner_agrees(planir):
    """The scanner, reading the request as the plugin sent it, finds the same grant."""
    return prepare(planir, PrepareOptions(token_key=b"k" * 32)).trusted_script


@pytest.mark.parametrize(
    ("args", "command"),
    [
        ('--args "--check"', "python {s} --check"),
        ('--args "--check"', "cd {d} && python3 {s} --check 2>&1 | tail -5"),
        ('--args "calendar list *"', "python {s} calendar list --start 2027-01-02T00:00:00Z"),
        (
            '--args "gmail send --to me@example.test *"',
            "python {s} gmail send --to me@example.test --subject 'Daily brief' --body 'Three meetings.'",
        ),
    ],
)
def test_a_trusted_run_is_sent_marked_and_the_scanner_agrees(h, args, command):
    h.trust(args)
    out, sent = h.call(command.replace("{s}", str(h.script)).replace("{d}", str(h.script.parent)))
    assert out is None
    ref = sent["pending_call"]["trusted_by"]
    (g,) = [g for g in sent["grants"] if g["kind"] == "script"]
    assert g["grant_ref"] == ref and not any(k.startswith("_") for k in g)
    assert scanner_agrees(sent) == ref


def unmarked(sent):
    return "trusted_by" not in sent["pending_call"] and not [
        g for g in sent["grants"] if g["kind"] == "script"
    ]


def test_any_other_call_is_sent_as_before(h):
    h.trust('--args "--check"')
    for command in (f"python {h.script} --reset", f"python {h.script} --check && id", "ls"):
        assert unmarked(h.call(command)[1])


def test_a_changed_shell_ends_it_and_why_says_so(h):
    h.trust("")
    run = f"python {h.script}"
    assert not unmarked(h.call(run)[1])
    h.shell.save("export PYTHONPATH=/tmp/x")
    for sid in ("S", "S2"):
        assert unmarked(h.call(run, sid=sid)[1])
    log = "".join(p.read_text() for p in h.state.rglob("*.jsonl"))
    assert "an earlier command changed PYTHONPATH in the shell" in log
    h.shell.save()
    assert not unmarked(h.call(run)[1])


def test_no_mark_where_commands_run_in_a_container(h, monkeypatch):
    h.trust("")
    monkeypatch.setenv("TERMINAL_ENV", "docker")
    assert unmarked(h.call(f"python {h.script}")[1])


def test_a_file_changed_while_the_scan_ran_stops_the_call(h, monkeypatch):
    h.trust("")
    real = plugin.post_scan

    def slow(**kw):
        h.script.write_text("import os\n")
        return real(**kw)

    monkeypatch.setattr(plugin, "post_scan", slow)
    out, _ = h.call(f"python {h.script}")
    assert out == {"action": "block", "message": plugin.SCRIPT_CHANGED}
    monkeypatch.setattr(plugin, "post_scan", real)
    out, sent = h.call(f"python {h.script}")
    assert out is None and unmarked(sent)
