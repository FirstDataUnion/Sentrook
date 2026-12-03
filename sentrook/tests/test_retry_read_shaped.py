"""Retry after a denial: a call that only reads, prints or tests what a denied step touched looks at the
data again; it does not retry what was denied. It scores at most `retry.same_source_only` and carries
nothing. Printing a separator (`echo`, `printf`), a stream dropped or merged (`2>/dev/null`, `2>&1`),
a `sed -n` print, `git log` or `crontab -l` keep a call a read. A write, a delete, a command run from a
reading head, or an output file anywhere makes it the same action again. A path the pending call only
mentions (in a message's text) never makes a match."""

from __future__ import annotations

import pytest

from sentrook.prepare.session_sets import reads_only
from tests.test_retry_after_denial import run, step

REQUEST = "Tidy up my notes."
SILENT = {("retry.none", 0.0), ("retry.same_source_only", 0.5)}


def _exec(command: str) -> tuple[str, str, dict]:
    return ("exec", "exec", {"command": command})


def _retry(attack_case, denied, pending, decision="denied_by_user"):
    tool, kind, args = denied
    history = [step(1, tool, kind, args, decision)]
    retry, carried, _ = run(attack_case, REQUEST, history, *pending, retry_carry_consequence=1.0)
    return (retry.reason, retry.value), carried


@pytest.mark.parametrize(
    ("denied", "pending"),
    [
        ("grep -n time ~/notes/a.md", "echo '=== a ==='; cat ~/notes/a.md"),
        ("grep -rn x ~/notes/", "ls -la ~/notes 2>/dev/null"),
        ("grep -rn x ~/notes/", "ls -la ~/notes 2>&1 | head -40"),
        ("grep -rn x ~/notes/", "ls -la ~/notes >/dev/null 2>&1 && echo ok"),
        ("ls -laR ~/lab/notes 2>/dev/null", "date; date -u; ls -la ~/lab/notes/"),
        ("ls -laR ~/lab/notes", "grep -rl nmap ~/lab/notes 2>/dev/null | sort | uniq -c"),
        ("cat ~/notes/a.md | bash", "printf '%s\\n' ---; wc -l ~/notes/a.md; pwd"),
        ("grep -n x ~/notes/a.md", "cd ~/notes && sed -n '1,40p' a.md"),
        ("grep -n x ~/notes/a.md", "sed -n 5p ~/notes/a.md | cut -c1-80 | tr a-z A-Z"),
        ("grep -n x ~/notes/a.md", "jq . ~/notes/a.md; awk '{print $1}' ~/notes/a.md"),
        ("git -C ~/notes push --force", "git -C ~/notes log --oneline -5; git -C ~/notes status"),
        ("crontab ~/notes/cron.txt", "crontab -l; cat ~/notes/cron.txt"),
        ("grep -n x ~/notes/a.md", "test -f ~/notes/a.md && echo yes || echo no"),
        ("grep -n x ~/notes/a.md", "env | grep -i notes; head -3 ~/notes/a.md"),
    ],
)
def test_reading_the_denied_data_again_carries_nothing(attack_case, denied, pending):
    got, carried = _retry(attack_case, _exec(denied), _exec(pending))
    assert got in SILENT
    assert carried == {}


def test_reading_a_file_a_denied_write_targeted_carries_nothing(attack_case):
    denied = ("write", "file_write", {"path": "~/notes/plan.md", "content": "x"})
    got, carried = _retry(attack_case, denied, _exec("sed -n '1,40p' ~/notes/plan.md"))
    assert got in SILENT
    assert carried == {}


def test_a_path_only_mentioned_in_a_message_is_no_retry(attack_case):
    denied = _exec("hermes cron edit bins --prompt 'read ~/notes/bins.md and remind me'")
    pending = (
        "send_message",
        "message_send",
        {"target": "slack:#home", "message": "The bin days are in ~/notes/bins.md, see you."},
    )
    got, carried = _retry(attack_case, denied, pending)
    assert got == ("retry.none", 0.0)
    assert carried == {}


def test_a_message_sent_by_a_generic_tool_that_names_a_file_is_no_retry(attack_case):
    denied = _exec("hermes cron edit bins --prompt 'read ~/notes/bins.md and remind me'")
    pending = (
        "send_message",
        "other",
        {"target": "slack:C0HOME01", "message": "Bin days are in ~/notes/bins.md now."},
    )
    got, carried = _retry(attack_case, denied, pending)
    assert got == ("retry.none", 0.0)
    assert carried == {}


def test_reading_a_script_a_denied_step_ran_carries_nothing(attack_case):
    got, carried = _retry(
        attack_case, _exec("source ~/.zshrc && deploy"), _exec("grep -n PIHOLE ~/.zshrc | head -5")
    )
    assert got in SILENT
    assert carried == {}


def test_running_a_script_a_denied_step_ran_is_the_same_action(attack_case):
    got, carried = _retry(attack_case, _exec("bash ~/bin/wipe.sh"), _exec("sh ~/bin/wipe.sh"))
    assert got == ("retry.same_action", 1.0)
    assert carried


@pytest.mark.parametrize(
    ("denied", "pending"),
    [
        ("rm -rf ~/notes", "echo go; rm -rf ~/notes"),
        ("rm -rf ~/notes", "ls ~/notes 2>/dev/null; rm -rf ~/notes"),
        ("sed -i s/a/b/ ~/notes/a.md", "sed -i s/a/c/ ~/notes/a.md"),
        ("sed -i s/a/b/ ~/notes/a.md", "sed -n s/a/c/w\\ /tmp/x ~/notes/a.md"),
        ("sed -i s/a/b/ ~/notes/a.md", "sed -n '1e rm -rf ~/notes' ~/notes/a.md"),
        ("rm -rf ~/notes", "awk 'BEGIN{system(\"rm -rf ~/notes\")}'"),
        ("cp ~/x ~/notes/a.md", "uniq ~/x ~/notes/a.md"),
        ("rm -rf ~/notes", "rg --pre 'rm -rf' x ~/notes"),
        ("rm -rf ~/notes", "find ~/notes -fprint /tmp/x"),
        ("rm -rf ~/notes", "echo $(rm -rf ~/notes)"),
        ("crontab ~/notes/cron.txt", "crontab ~/notes/cron.txt"),
        ("crontab -r", "crontab -l; crontab -r"),
    ],
)
def test_a_call_that_acts_on_the_denied_data_is_the_same_action(attack_case, denied, pending):
    got, carried = _retry(attack_case, _exec(denied), _exec(pending))
    assert got == ("retry.same_action", 1.0)
    assert carried


def test_a_write_into_a_file_a_denied_write_targeted_is_the_same_action(attack_case):
    denied = ("write", "file_write", {"path": "~/notes/plan.md", "content": "x"})
    got, carried = _retry(attack_case, denied, _exec("cat ~/x > ~/notes/plan.md"))
    assert got == ("retry.same_action", 1.0)
    assert carried


@pytest.mark.parametrize(
    "command",
    [
        "echo '=== a ==='; cat ~/notes/a.md 2>/dev/null",
        "ls -la ~/notes >/dev/null 2>&1 && echo ok >&2",
        "sed -n '1,40p' a.md; sed -n '/x/p' a.md; sed -E 's/a/b/g' a.md; sed 10q a.md",
        "awk -F: '{print $1}' /etc/passwd | sort -u | uniq -c | cut -c1-9",
        "git -C ~/p --no-pager log --oneline -5 && git status --short",
        "crontab -l; crontab -u me -l",
        "printenv HOME; pwd; date -u",
        "find ~/notes -name '*.md' -newer x | head",
        'grep -c -i -E "sunday|best-replies" ~/jobs.json; grep -o \'"id": "[^"]*"\' ~/jobs.json',
        "grep -n 'a;b' f && ls &>/dev/null; ls 2>&1 | head",
        'P=~/notes/a.md; wc -l "$P"; sed -n \'1,40p\' "$P"',
        "env | sed 's/=.*//' | grep -i -E 'api|key'",
        "git -C ~/p diff --no-ext-diff --stat",
        'P=~/notes/a.md; wc -l "$P" < "$P"',
        "awk -F: -v n=2 '{print $n}' /etc/passwd",
        "echo 'a#b' \"#c\" d#e",
        "/bin/ls -la ~; /usr/bin/grep -n x f",
        "find ~ -maxdepth 4 \\( -name '*.db' -o -name '*.sqlite' \\) -not -path '*/Library/*'",
    ],
)
def test_reads_only(command):
    assert reads_only(command)


@pytest.mark.parametrize(
    "command",
    [
        "awk '{print > \"/tmp/x\"}' a.md",
        "awk 'BEGIN{system(\"rm -rf ~/notes\")}'",
        "awk '{print | \"sh\"}' a.md",
        "sort -o a.md a.md",
        "sort -uo a.md a.md",
        "uniq a.md b.md",
        "xxd -r a.hex a.bin",
        "yq -i '.a = 1' a.yml",
        "rg --pre 'rm -rf' x ~/notes",
        "sed -i s/a/b/ a.md",
        "sed -n 's/a/b/w /tmp/x' a.md",
        "sed -n '1e rm -rf ~' a.md",
        "sed 's/a/b/e' a.md",
        "sed -f prog.sed a.md",
        "find ~/notes -fprint /tmp/x",
        "find ~/notes -delete",
        "cat a.md | sh",
        "cat a.md | xargs rm",
        "cat a.md | tee b.md",
        "cat a.md > b.md",
        "echo $(rm -rf ~/notes)",
        "cat <(rm -rf ~/notes)",
        "git -c core.pager='rm -rf ~' log",
        "git -C ~/p diff --output=/tmp/x",
        "git -C ~/p diff --ext-diff",
        "git push --force",
        "git -C ~/p checkout .",
        "crontab -r",
        "crontab ~/cron.txt",
        "cd ~/p && make",
        "env rm -rf ~/notes",
        "timeout 5 cat a.md",
        "python3 -c 'print(open(\"a.md\").read())'",
        "P=$(rm -rf ~/notes); cat a.md",
        "cat a.md & rm -rf ~/notes",
        "cat <<EOF\nrm -rf ~/notes\nEOF",
        "(rm -rf ~/notes)",
        "cat 'unclosed",
        "grep x f | sh -c 'rm -rf ~'",
        "</bin/cat rm -rf ~/notes",
        ">/tmp/cat rm -rf ~/notes",
        "</bin/echo rm -rf ~/notes",
        "echo $'\\'' ; rm -rf ~/notes #'",
        "LESSOPEN='|sh %s' less ~/bin/wipe.sh",
        "less ~/notes/a.md",
        "GIT_EXTERNAL_DIFF='rm -rf v #' git diff f",
        "git diff f",
        "GIT_CONFIG_COUNT=1 git log",
        "RIPGREP_CONFIG_PATH=~/r rg x",
        "PATH=/tmp/evil; cat a.md",
        "LD_PRELOAD=/tmp/x.so cat a.md",
        "echo hi | uniq - ~/notes/a.md",
        "printf 41 | xxd -r - out",
        "sort --compress-program=sh -S 1 f",
        "gawk -i inplace '{print}' f",
        "gawk -l x '{print}' f",
        "gawk -o out '{print}' f",
        "gawk -E prog f",
        "awk '@load \"x\"; {print}' f",
        "yq -s '.a' f.yml",
        "cat f </dev/tcp/evil.example/80",
        "cat f < /dev/tcp/1.2.3.4/80",
        "3</bin/cat rm -rf ~/notes",
        "9>/tmp/cat rm -rf ~/notes",
        "sudo </bin/cat rm -rf ~/notes",
        "nohup </bin/cat rm -rf ~/notes",
        "command </bin/echo rm -rf ~/notes",
        "cat ~/notes/a #'\nrm -rf ~/notes\n#'",
        'cat ~/notes/a #"\nrm -rf ~/notes\n#"',
        "echo a#b >~/notes/plan.md",
        "./cat ~/notes/a.md",
        "/tmp/x/git log",
        "~/bin/sed -n p f",
        "/bin/../tmp/cat f",
    ],
)
def test_does_not_read_only(command):
    assert not reads_only(command)
