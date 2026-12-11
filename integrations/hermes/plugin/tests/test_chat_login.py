"""`/sentrook login`: sign in from the owner's own direct message to the bot.

Must answer: the owner's DM gets the link and the code; once approved the credentials are stored, the scan token is
dropped (no restart), the same DM is told, naming the approving account, and status shows that account. On the machine
itself, which Sentrook cannot send to, the reply points to status. One sign-in at a time; cancel and expiry store
nothing. Must stay silent: anyone but the owner, and the owner in a group or channel, start no sign-in and never see a
link; where Hermes's own writer is missing, the reply says to set the credentials by hand.
"""

import json
import threading
from pathlib import Path

import pytest

from plugin import chat_login, commands, consent, login, skill_review

from . import test_hold
from .test_owner_settings import from_chat, records, slash, source, status_lines

FIXTURE = json.loads(
    (Path(__file__).resolve().parents[3] / "fixtures" / "login" / "cases.json").read_text(
        encoding="utf-8"
    )
)
ISSUER = FIXTURE["issuer"]
CODE = FIXTURE["code_response"]
LINK = CODE["verification_uri_complete"]
ID = "sentrook-scan-abc-0001"
SECRET = "not-a-real-secret-aaaaaaaaaaaaaaaa"
PENDING = {"status": 400, "body": {"error": "authorization_pending"}}
ACCOUNT = "m…@example.com"

h = test_hold.h


def approved(**extra):
    return {
        "status": 200,
        "body": {"client_id": ID, "client_secret": SECRET, "name": "x", "replaced": False, **extra},
    }


class Identity:
    """A stand-in identity service: discovery, the device code, then `polls` in order (pending once they run out).
    `gate`, when set, holds each wait between polls until it is set."""

    def __init__(self, polls):
        self.polls = list(polls)
        self.requests: list[str] = []
        self.t = 0.0
        self.gate: threading.Event | None = None
        #: When set, the code request (or the first poll) waits for `.set()` after flagging that it started.
        self.code_hold: tuple[threading.Event, threading.Event] | None = None
        self.poll_hold: tuple[threading.Event, threading.Event] | None = None

    def __call__(self, url, *, data=None, headers=None, timeout):
        if url == f"{ISSUER}/.well-known/openid-configuration":
            self.requests.append("discovery")
            return 200, FIXTURE["discovery"], {}
        if url == FIXTURE["discovery"]["device_authorization_endpoint"]:
            self.requests.append("code")
            if self.code_hold is not None:
                self.code_hold[0].set()
                assert self.code_hold[1].wait(10)
            return 200, CODE, {}
        if url == FIXTURE["credentials_endpoint"]:
            self.requests.append("poll")
            if self.poll_hold is not None and self.requests.count("poll") == 1:
                self.poll_hold[0].set()
                assert self.poll_hold[1].wait(10)
            a = self.polls.pop(0) if self.polls else PENDING
            return a["status"], a["body"], {}
        raise AssertionError(f"unexpected request to {url}")

    def now(self):
        return self.t

    def sleep(self, s):
        if self.gate is not None:
            assert self.gate.wait(10)
        self.t += s


@pytest.fixture
def idp(h, monkeypatch):
    """The `h` harness signed out, with the identity service, the store and the token drop under test control."""
    chat_login.reset()
    monkeypatch.setenv("SENTROOK_OIDC_ISSUER", ISSUER)
    idp = Identity([])
    idp.saved, idp.applied = [], []

    def save(values):
        # As Hermes's writer: stored, and handed over from now on.
        idp.saved.append(dict(values))
        for k, v in values.items():
            monkeypatch.setenv(k, v)
        return "to Hermes's .env"

    monkeypatch.setattr(
        commands,
        "LOGIN_DEPS",
        lambda: login.LoginDeps(
            http=idp, sleep=idp.sleep, now=idp.now, hostname=lambda: "vps-1", save=save
        ),
    )
    monkeypatch.setattr(
        chat_login, "clear_scan_token_cache", lambda: idp.applied.append("token dropped")
    )
    yield idp
    if idp.gate is not None:
        idp.gate.set()
    chat_login.reset()
    chat_login.wait_for_chat_logins()


def dm(h, monkeypatch, raw="login"):
    return from_chat(h, monkeypatch, raw)


def settle():
    chat_login.wait_for_chat_logins()
    test_hold.hold.wait_for_notices()


def told(h):
    """What was sent to the owner after the reply, as (target, text)."""
    return [(s["args"]["target"], s["args"]["message"]) for s in h.sent]


# ---- must answer ---------------------------------------------------------------------------------------------------


def test_the_owners_dm_gets_the_link_then_the_credentials_are_used_and_the_dm_names_the_account(
    h, idp, monkeypatch
):
    idp.polls = [PENDING, approved(account=ACCOUNT)]
    reply = dm(h, monkeypatch)
    assert LINK in reply and CODE["user_code"] in reply
    assert "Sentrook says here when it is connected." in reply
    assert "/sentrook login cancel" in reply
    settle()
    values = {login.CLIENT_ID_VAR: ID, login.CLIENT_SECRET_VAR: SECRET}
    assert idp.saved == [values]
    assert idp.applied == ["token dropped"], "the running plugin uses the new credentials"
    [(target, text)] = told(h)
    assert target == "telegram:4242"
    assert text.startswith(
        f'Sentrook is connected as "Hermes on vps-1" to the FIDU account {ACCOUNT}.'
    )
    assert chat_login.NO_RESTART in text
    invite = consent.FEEDBACK_INVITE.replace("{feedback_on}", "/sentrook feedback on")
    assert text.endswith("\n\n" + invite), (
        "a chat sign-in names the chat command to turn statistics on"
    )
    assert SECRET not in reply and SECRET not in text
    state = h.dir / "sentrook"
    assert login.load_account(state, ID)["account"] == ACCOUNT
    logins = records(h, "login")
    assert [r["outcome"] for r in logins] == ["started", "connected"]
    assert all(r["route"] == "chat" and r["by"] for r in logins)
    assert ACCOUNT not in json.dumps(logins) and LINK not in json.dumps(logins)


def test_status_names_the_account_that_approved_it(h, idp, monkeypatch):
    idp.polls = [approved(account=ACCOUNT)]
    dm(h, monkeypatch)
    settle()
    [line] = [x for x in status_lines(h) if x.startswith("credentials:")]
    assert line.startswith(f"credentials: present, FIDU account {ACCOUNT} (signed in 20"), line


def test_an_answer_without_an_account_signs_in_and_names_none(h, idp, monkeypatch):
    idp.polls = [approved()]
    dm(h, monkeypatch)
    settle()
    [(_, text)] = told(h)
    assert text.startswith('Sentrook is connected as "Hermes on vps-1". '), text
    assert login.load_account(h.dir / "sentrook", ID) is None
    [line] = [x for x in status_lines(h) if x.startswith("credentials:")]
    assert line == "credentials: present"


def test_a_new_sign_in_announces_a_later_consent_withdrawal_again(h, idp, monkeypatch):
    called = []
    monkeypatch.setattr(consent, "reset", lambda state_dir: called.append(state_dir))
    idp.polls = [approved()]
    dm(h, monkeypatch)
    settle()
    assert called == [h.dir / "sentrook"]


def test_one_sign_in_at_a_time_asking_again_shows_the_same_link(h, idp, monkeypatch):
    idp.gate = threading.Event()
    first = dm(h, monkeypatch)
    again = dm(h, monkeypatch)
    assert again.startswith("A sign-in is already waiting for approval.")
    assert LINK in again and CODE["user_code"] in again
    assert idp.requests.count("code") == 1, "no second code is asked for"
    assert LINK in first


def test_cancel_stops_a_waiting_sign_in_and_stores_nothing(h, idp, monkeypatch):
    idp.gate = threading.Event()
    idp.polls = [PENDING, approved(account=ACCOUNT)]
    dm(h, monkeypatch)
    assert dm(h, monkeypatch, "login cancel") == chat_login.CANCELLED
    idp.gate.set()
    settle()
    assert idp.saved == [] and idp.applied == [] and told(h) == []
    assert dm(h, monkeypatch, "login cancel") == chat_login.NOTHING_WAITING
    assert [r["outcome"] for r in records(h, "login")] == ["started", "cancelled"]


def test_a_code_that_expires_is_reported_in_the_dm_and_nothing_is_stored(h, idp, monkeypatch):
    dm(h, monkeypatch)
    settle()
    assert idp.saved == []
    [(target, text)] = told(h)
    assert target == "telegram:4242"
    assert "expired" in text and "Send /sentrook login again." in text, text
    assert [r["outcome"] for r in records(h, "login")] == ["started", "expired"]


def test_denied_in_the_browser_is_reported_in_the_dm(h, idp, monkeypatch):
    idp.polls = [{"status": 400, "body": {"error": "access_denied"}}]
    dm(h, monkeypatch)
    settle()
    assert idp.saved == []
    [(_, text)] = told(h)
    assert "denied" in text.lower(), text


def test_on_the_machine_itself_the_reply_points_to_status(h, idp):
    idp.polls = [approved()]
    reply = slash(h, "login")
    assert LINK in reply
    assert "Once you have approved, send /sentrook status here to check it is connected." in reply
    settle()
    assert len(idp.saved) == 1
    assert told(h) == [], "the machine has no chat to send to"


def test_other_arguments_get_the_usage(h, idp, monkeypatch):
    assert dm(h, monkeypatch, "login now") == chat_login.USAGE
    assert idp.requests == []


def test_where_hermess_writer_is_missing_the_reply_says_to_set_the_credentials_by_hand(
    h, idp, monkeypatch
):
    monkeypatch.setattr(commands, "LOGIN_DEPS", lambda: login.LoginDeps(http=idp))
    monkeypatch.setattr(login, "hermes_can_save", lambda: False)
    assert dm(h, monkeypatch) == chat_login.BY_HAND
    assert idp.requests == []


def test_under_host_isolation_a_store_that_fails_says_to_set_them_by_hand(h, idp, monkeypatch):
    def refused(_values):
        raise PermissionError("sandboxed")

    monkeypatch.setattr(
        commands,
        "LOGIN_DEPS",
        lambda: login.LoginDeps(
            http=idp, sleep=idp.sleep, now=idp.now, hostname=lambda: "vps-1", save=refused
        ),
    )
    monkeypatch.setattr(skill_review, "host_isolated", lambda _env=None: True)
    idp.polls = [approved()]
    dm(h, monkeypatch)
    settle()
    [(_, text)] = told(h)
    assert text.startswith("Signed in, but the credentials could not be stored (PermissionError).")
    assert "Set them in Hermes by hand" in text
    assert idp.applied == []


# ---- must stay silent ----------------------------------------------------------------------------------------------


@pytest.mark.parametrize("chat_type", ["group", "channel"])
def test_the_owner_in_a_group_or_channel_is_refused_and_no_sign_in_starts(
    h, idp, monkeypatch, chat_type
):
    facts = {"platform": "telegram", "chat_type": chat_type, "user_id": "u1", "chat_id": "-100"}
    reply = from_chat(
        h, monkeypatch, "login", facts=facts, src=source(chat_id="-100", chat_type=chat_type)
    )
    assert LINK not in reply and CODE["user_code"] not in reply
    assert "direct message" in reply, reply
    assert idp.requests == []
    settle()
    assert told(h) == [] and records(h, "login") == []


def test_anyone_but_the_owner_is_refused_and_no_sign_in_starts(h, idp, monkeypatch):
    facts = {"platform": "telegram", "chat_type": "dm", "user_id": "u2", "chat_id": "5151"}
    reply = from_chat(h, monkeypatch, "login", facts=facts, src=source(chat_id="5151"))
    assert LINK not in reply and CODE["user_code"] not in reply
    assert idp.requests == []
    assert records(h, "login") == []


def test_a_dm_other_than_the_one_the_owner_check_judged_gets_no_message():
    who = {"platform": "telegram", "basis": ["sender_is_owner"]}
    dm_chat = {"platform": "telegram", "chat_id": "4242", "chat_type": "dm"}
    assert chat_login.dm_target(dm_chat, who) == "telegram:4242"
    assert chat_login.dm_target({**dm_chat, "owner_chat_id": "9999"}, who) is None
    assert chat_login.dm_target({**dm_chat, "chat_type": "group"}, who) is None
    assert chat_login.dm_target(dm_chat, {**who, "platform": "discord"}) is None
    assert chat_login.dm_target(dm_chat, {**who, "basis": ["local_terminal"]}) is None
    assert chat_login.dm_target({**dm_chat, "platform": "cli"}, who) is None
    assert chat_login.dm_target({**dm_chat, "chat_id": "bad id\n"}, who) is None
    assert chat_login.dm_target(None, who) is None


# ---- one at a time, cancel, and status ------------------------------------------------------------------------


def test_status_does_not_name_the_account_of_credentials_replaced_since(h, idp, monkeypatch):
    idp.polls = [approved(account=ACCOUNT)]
    dm(h, monkeypatch)
    settle()
    # Set by hand since (or stored by a sign-in on the machine that this process has not loaded).
    monkeypatch.setenv(login.CLIENT_ID_VAR, "sentrook-scan-set-by-hand")
    [line] = [x for x in status_lines(h) if x.startswith("credentials:")]
    assert line == "credentials: present"


def test_two_at_once_start_one_sign_in_with_one_device_code(h, idp, monkeypatch):
    started, release = threading.Event(), threading.Event()
    idp.code_hold = (started, release)
    idp.polls = [approved()]
    first: list[str] = []
    t = threading.Thread(target=lambda: first.append(slash(h, "login")))
    t.start()
    assert started.wait(10)
    assert slash(h, "login") == chat_login.STARTING
    release.set()
    t.join(10)
    assert LINK in first[0]
    settle()
    assert idp.requests.count("code") == 1, "exactly one device-code request"
    assert len(idp.saved) == 1


def test_a_cancel_while_the_credentials_are_handed_over_stores_them_and_says_so(
    h, idp, monkeypatch
):
    started, answer = threading.Event(), threading.Event()
    idp.poll_hold = (started, answer)
    idp.polls = [approved(account=ACCOUNT)]
    dm(h, monkeypatch)
    assert started.wait(10)
    reply = dm(h, monkeypatch, "login cancel")
    assert reply != chat_login.CANCELLED, "never 'nothing was changed' once a poll is out"
    assert "can no longer be cancelled" in reply
    answer.set()
    settle()
    assert len(idp.saved) == 1, (
        "kept: the identity service has already replaced the earlier credentials"
    )
    [(_, text)] = told(h)
    assert text.startswith(chat_login.APPROVED_BEFORE_CANCEL + "\nSentrook is connected as"), text
    assert [r["outcome"] for r in records(h, "login")] == ["started", "connected"]


def test_a_cancel_while_a_poll_is_out_that_comes_back_waiting_changes_nothing(h, idp, monkeypatch):
    started, answer = threading.Event(), threading.Event()
    idp.poll_hold = (started, answer)
    idp.polls = [PENDING, approved()]
    dm(h, monkeypatch)
    assert started.wait(10)
    assert "can no longer be cancelled" in dm(h, monkeypatch, "login cancel")
    answer.set()
    settle()
    assert idp.saved == [] and told(h) == []
    assert idp.requests.count("poll") == 1, "no poll starts after a cancel"
    assert [r["outcome"] for r in records(h, "login")] == ["started", "cancelled"]


def test_a_cancel_that_says_nothing_changed_never_meets_a_save(h, idp, monkeypatch):
    idp.gate = threading.Event()
    idp.polls = [approved()]
    dm(h, monkeypatch)
    assert dm(h, monkeypatch, "login cancel") == chat_login.CANCELLED
    idp.gate.set()
    settle()
    assert idp.saved == [] and idp.requests.count("poll") == 0


def test_asking_again_from_another_chat_keeps_the_first_chats_wording(h, idp, monkeypatch):
    idp.gate = threading.Event()
    slash(h, "login")  # on the machine: nothing to send to
    again = dm(h, monkeypatch)
    assert "Once you have approved, send /sentrook status here" in again, again
    idp.gate.set()
    settle()
    assert told(h) == [], "the answer goes to where it started, which has no chat"


def test_status_shows_a_waiting_sign_in_and_how_one_from_the_machine_ended(h, idp, monkeypatch):
    idp.gate = threading.Event()
    slash(h, "login")
    assert "chat sign-in: waiting for approval (/sentrook login cancel stops it)" in status_lines(h)
    idp.gate.set()
    settle()
    [line] = [x for x in status_lines(h) if x.startswith("chat sign-in:")]
    assert line.startswith(
        "chat sign-in: the last one the code expired before it was approved, 20"
    ), line
    assert line.endswith(" UTC")


def test_status_shows_a_denial_and_says_nothing_after_a_connection(h, idp, monkeypatch):
    idp.polls = [{"status": 400, "body": {"error": "access_denied"}}]
    slash(h, "login")
    settle()
    assert any(
        x.startswith("chat sign-in: the last one denied in the browser, ") for x in status_lines(h)
    )
    idp.polls = [approved()]
    slash(h, "login")
    settle()
    assert not any(x.startswith("chat sign-in:") for x in status_lines(h))


def test_each_hermes_home_has_its_own_sign_in(h, idp, tmp_path):
    def run(home):
        return chat_login.ChatLoginRun(
            settings={"state_dir": str(home)},
            env=None,
            deps=commands.LOGIN_DEPS(),
            tell=None,
        )

    idp.gate = threading.Event()
    a, b = tmp_path / "a", tmp_path / "b"
    assert LINK in chat_login.chat_login("", run(a))
    assert LINK in chat_login.chat_login("", run(b)), "another home's sign-in is not this one"
    assert idp.requests.count("code") == 2
    assert chat_login.chat_login("cancel", run(a)) == chat_login.CANCELLED
    assert chat_login.status_line(b, login.datetime.now(login.UTC)).startswith(
        "chat sign-in: waiting"
    )


def test_a_command_served_for_another_profile_is_pointed_to_the_terminal_login(h, idp, monkeypatch):
    monkeypatch.setattr(login, "serves_routed_profile", lambda: True)
    assert dm(h, monkeypatch) == chat_login.ROUTED
    assert "hermes sentrook login" in chat_login.ROUTED
    assert idp.requests == [] and records(h, "login") == []


# ---- plugins.isolation: host where Hermes's writer can be reached ------------------------------------------------


def test_under_host_isolation_with_hermess_writer_every_text_names_the_chat_sign_in_first(
    h, idp, monkeypatch
):
    from plugin import card, scan_error_policy

    monkeypatch.setattr(skill_review, "host_isolated", lambda _env=None: True)
    monkeypatch.setattr(login, "hermes_can_save", lambda: True)
    assert login.sign_in_route() == "chat"
    for setup in ("not_signed_in", "sign_in_rejected", "consent_withdrawn"):
        failure = scan_error_policy.ScanFailure(ok=False, kind="config", detail="x", setup=setup)
        cause = scan_error_policy.failure_cause(failure)
        assert cause == f"{setup}_in_chat"
        text = card.hermes_error_message(cause)
        assert "DM /sentrook login" in text and "install guide" in text
        assert text.index("/sentrook login") < text.index("install guide"), "the chat sign-in first"
        assert len(text) <= 300, (cause, len(text))
        reason = scan_error_policy._block_reason_for(failure)
        assert reason.index("`/sentrook login`") < reason.index("install guide"), reason
        assert "hermes sentrook login" not in reason
    notice = consent.withdrawn_text(login.sign_in_route())
    assert notice.index("/sentrook login") < notice.index("install guide")
    monkeypatch.delenv(login.CLIENT_SECRET_VAR)
    [line] = [x for x in status_lines(h) if x.startswith("credentials:")]
    assert (
        "send /sentrook login to the bot in a direct message, or set them in Hermes by hand" in line
    )


def test_under_host_isolation_without_hermess_writer_the_texts_stay_by_hand(h, monkeypatch):
    from plugin import card, scan_error_policy

    monkeypatch.setattr(skill_review, "host_isolated", lambda _env=None: True)
    monkeypatch.setattr(login, "hermes_can_save", lambda: False)
    failure = scan_error_policy.ScanFailure(
        ok=False, kind="config", detail="x", setup="not_signed_in"
    )
    assert scan_error_policy.failure_cause(failure) == "not_signed_in_by_hand"
    assert "/sentrook login" not in card.hermes_error_message("not_signed_in_by_hand")
    assert "/sentrook login" not in consent.withdrawn_text(login.sign_in_route())


# ---- must stay silent: runs nobody is at, and the model ---------------------------------------------------------


@pytest.mark.parametrize("platform", ["cron", "subagent", "webhook", "api_server"])
def test_runs_nobody_attends_start_no_sign_in(h, idp, monkeypatch, platform):
    facts = {"platform": platform, "chat_type": "dm", "user_id": "u1", "chat_id": "4242"}
    reply = from_chat(
        h, monkeypatch, "login", facts=facts, src=source(platform=platform), platform=platform
    )
    assert LINK not in reply and CODE["user_code"] not in reply
    assert idp.requests == [], "the identity service is never asked"
    assert records(h, "login") == []


def test_the_model_cannot_sign_in_there_is_no_login_tool(h):
    tools = getattr(h.ctx, "tools", {})
    assert tools, "the plugin's own tools are registered"
    assert not [n for n in tools if "login" in n or "sign" in n or "credential" in n], list(tools)
