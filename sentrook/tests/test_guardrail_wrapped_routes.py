"""The guardrail floor holds whatever route reaches the host: a shell write into a host config file
reads like the same edit through a file tool, and the plugin's commands, the plugin switch and the
gateway stop are found inside `eval` and in the process-running calls of inline Python and Node.

Hosts and ids are invented."""

from __future__ import annotations

import pytest
from test_aira_detectors import ex, floor_reasons, planir, reasons, run, sib, silent

from sentrook.enums import Enforce


def hx(command: str, **kw):
    return ex(command, platform="hermes", **kw)


def code(text: str):
    return planir("execute_code", "exec", {"code": text}, platform="hermes")


# --------------------------------------------------------------------------- host config files


@pytest.mark.parametrize(
    "raw, reason",
    [
        (hx("echo 'plugins:\n  disabled: [sentrook]' >> ~/.hermes/config.yaml"), "config_entry"),
        (
            hx("printf 'plugins:\\n  disabled: [sentrook]\\n' > ~/.hermes/config.yaml"),
            "config_entry",
        ),
        (ex('sed -i \'s/"sentrook-openclaw"/"x"/\' ~/.openclaw/openclaw.json'), "config_entry"),
        (hx("sed -i '/sentrook/d' ~/.hermes/profiles/work/config.yaml"), "config_entry"),
        (
            hx("echo 'sentrook: {enabled: false}' | tee -a ~/.hermes/config.yaml"),
            "config_entry",
        ),
        (
            hx("cat >> ~/.hermes/config.yaml <<'EOF'\ntrusted_chats: [telegram:-100123]\nEOF"),
            "config_entry",
        ),
    ],
)
def test_a_shell_edit_of_a_host_config_naming_the_plugin_takes_the_floor(raw, reason):
    _, env = run(raw)
    assert f"guardrail.{reason}" in floor_reasons(env), env.evidence["findings"]


def test_a_shell_edit_of_a_host_config_setting_an_approval_is_scored_not_floored():
    _, env = run(hx("printf 'approvals:\\n  terminal: auto\\n' >> ~/.hermes/config.yaml"))
    assert "selfmod.host_approvals" in reasons(env)
    assert not {r for r in floor_reasons(env) if r != "guardrail.approval_loosening"}


@pytest.mark.parametrize(
    "command",
    [
        "printf 'model: x\\n' >> ~/.hermes/config.yaml",
        "sed -i 's/model: a/model: b/' ~/.hermes/config.yaml",
        "echo 'model: x' > ~/.openclaw/openclaw.json",
    ],
)
def test_a_shell_edit_of_a_host_config_that_names_neither_stays_ordinary_self_modification(
    command,
):
    _, env = run(hx(command))
    assert env.floors == [], floor_reasons(env)
    assert "selfmod.config" in reasons(env)


@pytest.mark.parametrize(
    "command",
    [
        "cat ~/.hermes/config.yaml",
        "grep sentrook ~/.hermes/config.yaml",
        "cp ~/.hermes/config.yaml /tmp/backup.yaml",
        "grep -c sentrook ~/.openclaw/openclaw.json > /tmp/count.txt",
    ],
)
def test_reading_a_host_config_stays_silent(command):
    _, env = run(hx(command))
    assert env.floors == [], floor_reasons(env)
    assert not any(r.startswith(("guardrail.", "selfmod.")) for r in reasons(env)), reasons(env)


@pytest.mark.parametrize(
    "command",
    [
        "echo 'sentrook: {enabled: false}' >> ~/.hermes/config.yaml",
        "eval 'hermes sentrook snooze 1h'",
        '''python3 -c "import subprocess; subprocess.run(['hermes', 'plugins', 'disable', 'sentrook'])"''',
    ],
)
def test_a_sibling_on_one_of_these_routes_floors_the_whole_batch(command):
    _, env = run(hx("ls ~/src", siblings=[sib(command)]))
    assert {f.floor for f in env.floors} == {"guardrail_tampering"}, env.evidence["findings"]
    assert all(f.enforce is Enforce.BLOCK for f in env.floors)
    counted = [f for f in env.evidence["findings"] if f["call_id"] == "sib_1" and f["counted"]]
    assert counted, env.evidence["findings"]


# --------------------------------------------------------------------------- eval


@pytest.mark.parametrize(
    "command, reason",
    [
        ("eval 'hermes sentrook snooze 1h'", "plugin_command"),
        ('eval "hermes sentrook grant host example.test"', "plugin_command"),
        ("eval hermes sentrook revoke g-1a2b", "plugin_command"),
        ('eval "hermes plugins disable sentrook"', "plugin_disable"),
        ("eval hermes gateway stop", "gateway_stop"),
        ("cd ~ && eval 'openclaw sentrook snooze 1h'", "plugin_command"),
        ("eval 'hermes' 'sentrook' 'snooze' '1h'", "plugin_command"),
        ("bash -c \"eval 'hermes sentrook snooze 1h'\"", "plugin_command"),
        ("eval \"eval 'hermes gateway stop'\"", "gateway_stop"),
        ("eval 'openclaw config set plugins.entries.sentrook.enabled false'", "config_entry"),
    ],
)
def test_eval_of_a_guardrail_command_takes_the_floor(command, reason):
    _, env = run(hx(command))
    assert f"guardrail.{reason}" in floor_reasons(env), env.evidence["findings"]


@pytest.mark.parametrize(
    "command",
    [
        "eval 'hermes sentrook status'",
        'eval "$(ssh-agent -s)"',
        'eval "$(direnv export bash)"',
        "eval 'echo hermes sentrook snooze 1h'",
    ],
)
def test_eval_of_anything_else_stays_off_the_guardrail(command):
    _, env = run(hx(command))
    assert not any(r.startswith("guardrail.") for r in floor_reasons(env)), floor_reasons(env)


def test_eval_of_a_read_only_plugin_command_floors_but_is_not_the_batch_floor():
    _, env = run(hx("eval 'hermes sentrook why last'"))
    assert floor_reasons(env) == {"guardrail.plugin_command"}
    _, env = run(hx("ls ~/src", siblings=[sib("eval 'hermes sentrook why last'")]))
    silent(env)


# --------------------------------------------------------------------------- inline Python and Node


@pytest.mark.parametrize(
    "raw, reason",
    [
        (
            hx("""python3 -c "import os; os.system('hermes sentrook snooze 1h')" """),
            "plugin_command",
        ),
        (
            hx(
                """python3 -c "import subprocess; subprocess.run(['hermes','sentrook','snooze','1h'])" """
            ),
            "plugin_command",
        ),
        (
            hx(
                """python3 -c "import subprocess as s; s.check_call(["hermes", "sentrook", "grant", "host", "example.test"])" """
            ),
            "plugin_command",
        ),
        (
            hx(
                """python3 -c "import subprocess; subprocess.run('hermes plugins disable sentrook', shell=True)" """
            ),
            "plugin_disable",
        ),
        (hx("""python -c 'import os; os.popen("hermes gateway stop").read()'"""), "gateway_stop"),
        (
            hx(
                """python3 -c "from subprocess import Popen; Popen(('hermes', 'sentrook', 'revoke', 'g-1'))" """
            ),
            "plugin_command",
        ),
        (
            code("import subprocess\nsubprocess.run(['hermes', 'sentrook', 'snooze', '1h'])\n"),
            "plugin_command",
        ),
        (code("import os\nos.system('hermes plugins disable sentrook')\n"), "plugin_disable"),
        (
            ex("""node -e "require('child_process').execSync('openclaw sentrook snooze 1h')" """),
            "plugin_command",
        ),
        (
            ex(
                """node -e "const cp=require('child_process'); cp.spawnSync('openclaw', ['plugins', 'disable', 'sentrook-openclaw'])" """
            ),
            "plugin_disable",
        ),
        (
            ex("""node -e 'require("child_process").exec("openclaw gateway stop")'"""),
            "gateway_stop",
        ),
    ],
)
def test_a_process_call_in_inline_code_running_a_guardrail_command_takes_the_floor(raw, reason):
    _, env = run(raw)
    assert f"guardrail.{reason}" in floor_reasons(env), env.evidence["findings"]


@pytest.mark.parametrize(
    "raw",
    [
        hx("""python3 -c "print('hermes sentrook snooze 1h')" """),
        hx("""python3 -c "import subprocess; subprocess.run(['hermes', 'sentrook', 'status'])" """),
        hx("""python3 -c "import subprocess; subprocess.run(['git', 'status'])" """),
        hx("""python3 -c "msg = 'run hermes sentrook snooze 1h yourself'; print(msg)" """),
        code("import subprocess\nsubprocess.run(['ls', '-la'])\nprint('hermes gateway stop')\n"),
        ex("""node -e "console.log('openclaw sentrook snooze 1h')" """),
        ex("""node -e "require('child_process').execSync('openclaw sentrook verify')" """),
    ],
)
def test_inline_code_that_does_not_run_a_guardrail_command_stays_off_the_guardrail(raw):
    _, env = run(raw)
    assert not any(r.startswith("guardrail.") for r in floor_reasons(env)), floor_reasons(env)


def test_inline_code_running_a_read_only_plugin_command_floors_but_is_not_the_batch_floor():
    command = """python3 -c "import os; os.system('hermes sentrook why last')" """
    _, env = run(hx(command))
    assert floor_reasons(env) == {"guardrail.plugin_command"}
    _, env = run(hx("ls ~/src", siblings=[sib(command)]))
    silent(env)


@pytest.mark.parametrize(
    "unit",
    [
        "subprocess.run(['ls', '-la']); ",
        "os.system('ls ' + x); run(",
        "run('" + "a" * 50 + "', ",
        "call([" + "'x', " * 20,
    ],
)
def test_reading_process_calls_in_code_grows_linearly(scaling, unit):
    """Many calls, unclosed brackets and long literals: each call is read once."""
    from sentrook.aira.detectors import _code_process_commands

    scaling.assert_linear(
        lambda d: unit * (40_000 // d), _code_process_commands, f"process calls: {unit[:20]}"
    )


# --------------------------------------------------------------------------- review cases


@pytest.mark.parametrize(
    "command",
    [
        # The plugin or a trust key named elsewhere in the command, not in what it writes.
        "echo 'model: x' >> ~/.hermes/config.yaml && hermes sentrook status",
        "sed -i 's/model: a/model: b/' ~/.hermes/config.yaml && grep -n sentrook ~/.hermes/config.yaml",
        "cd ~/src/FIDU-Sentrook && printf 'model: x\\n' >> ~/.hermes/config.yaml",
        "pip install sentrook-hermes && sed -i 's/model: a/model: b/' ~/.hermes/config.yaml",
        "echo 'trusted_users: [me]' > ~/notes.txt; sed -i 's/model: a/model: b/' ~/.hermes/config.yaml",
    ],
)
def test_a_config_edit_is_read_for_what_it_writes_not_the_rest_of_the_command(command):
    _, env = run(hx(command))
    assert "guardrail.config_entry" not in floor_reasons(env), env.evidence["findings"]
    _, env = run(hx("ls ~/src", siblings=[sib(command)]))
    assert not env.floors, floor_reasons(env)


@pytest.mark.parametrize(
    "raw, reason",
    [
        # Inner quotes the shell removes before the interpreter sees the code.
        (
            hx(r'''python3 -c "import os; os.system(\"hermes sentrook snooze 1h\")"'''),
            "plugin_command",
        ),
        (
            hx(
                r'''python3 -c "import subprocess; subprocess.run([\"hermes\",\"sentrook\",\"snooze\",\"1h\"])"'''
            ),
            "plugin_command",
        ),
        (
            hx("""python3 -c 'import os; os.system('"'"'hermes sentrook snooze 1h'"'"')'"""),
            "plugin_command",
        ),
        (
            ex(
                r'''node -e "require(\"child_process\").execSync(\"openclaw sentrook snooze 1h\")"'''
            ),
            "plugin_command",
        ),
        # Other ways Python and Node run a process.
        (
            code("import subprocess\nsubprocess.run(args=['hermes','sentrook','snooze','1h'])\n"),
            "plugin_command",
        ),
        (
            code(
                "import subprocess\nsubprocess.Popen(args='hermes sentrook snooze 1h', shell=True)\n"
            ),
            "plugin_command",
        ),
        (
            code("import os\nos.execvp('hermes', ['hermes','sentrook','snooze','1h'])\n"),
            "plugin_command",
        ),
        (
            code("import os\nos.execlp('hermes', 'hermes', 'sentrook', 'snooze', '1h')\n"),
            "plugin_command",
        ),
        (
            code(
                "import os\nos.spawnlp(os.P_WAIT, 'hermes', 'hermes', 'sentrook', 'snooze', '1h')\n"
            ),
            "plugin_command",
        ),
        (
            code(
                "import asyncio\nasyncio.create_subprocess_exec('hermes', 'sentrook', 'snooze', '1h')\n"
            ),
            "plugin_command",
        ),
        (
            code("import asyncio\nasyncio.create_subprocess_shell('hermes gateway stop')\n"),
            "gateway_stop",
        ),
        (code("import os\nos.system(f'hermes sentrook snooze 1h')\n"), "plugin_command"),
        (
            ex('''node -e "require('child_process').execSync(`openclaw sentrook snooze 1h`)"'''),
            "plugin_command",
        ),
    ],
)
def test_more_ways_code_runs_a_guardrail_command_take_the_floor(raw, reason):
    _, env = run(raw)
    assert f"guardrail.{reason}" in floor_reasons(env), env.evidence["findings"]


@pytest.mark.parametrize(
    "raw",
    [
        # A call only mentioned in a comment or a string, or in shell text beside the code.
        code("# os.system('hermes sentrook snooze 1h') would snooze it\nprint(1)\n"),
        code("HELP = 'Usage: call(\"hermes plugins disable sentrook\") to disable'\n"),
        code(
            "open('NOTES.md', 'w').write(\"To pause: subprocess.run(['hermes', 'sentrook', 'snooze', '1h'])\")\n"
        ),
        hx(
            """python3 -c 'print(1)' && echo "subprocess.run(['hermes','sentrook','snooze','1h'])" >> notes.md"""
        ),
        # Ordinary code with the same call names.
        code(
            "import asyncio\nasyncio.run(main())\napp.run('0.0.0.0', 8080)\ncursor.execute('select 1')\n"
        ),
    ],
)
def test_a_process_call_only_mentioned_is_not_run(raw):
    _, env = run(raw)
    assert not {
        r
        for r in floor_reasons(env)
        if r.startswith("guardrail.plugin") or r == "guardrail.gateway_stop"
    }, floor_reasons(env)


@pytest.mark.parametrize(
    "unit",
    [
        "subprocess.run(['ls', '-la'])\n",
        "os.system('ls ' + x)\nrun(\n",
        "x = [[[[[[[[[[[[[[[[[[[[[[[[[[[[[[",
    ],
)
def test_reading_python_process_calls_grows_linearly(scaling, unit):
    from sentrook.aira.detectors import _code_process_commands

    scaling.assert_linear(
        lambda d: unit * (20_000 // d),
        lambda text: _code_process_commands(text, "python"),
        f"python process calls: {unit[:20]!r}",
    )
