import contextvars
import json
import sys
from pathlib import Path

import pytest

# The plugin is a package named after its directory; tests import it as `plugin`.
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import plugin  # noqa: E402
from plugin import auth, scan_client  # noqa: E402

# The scanner's scaling check (tests are not published with the plugin).
sys.path.insert(0, str(Path(__file__).resolve().parents[4] / "sentrook" / "tests"))
from scaling import Scaling, cpu_call  # noqa: E402


@pytest.fixture
def scaling() -> Scaling:
    """Checks that work grows linearly with its input (sentrook/tests/scaling.py); the plugin keeps no
    text caches of the scanner's to clear. A test that uses it is marked `timing`."""
    return Scaling(call=lambda work, x: cpu_call(work, x, caches=()))


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    for item in items:
        if "scaling" in getattr(item, "fixturenames", ()):
            item.add_marker(pytest.mark.timing)


#: The salt the harness pins for each test's install: the shared id-refs fixture's.
TEST_SALT = "golden-salt"


class FakeScanner:
    """Risk from markers in the command; 500 when the command says FAIL; FLOOR enforces a review
    below the review line."""

    def __init__(self):
        self.scans = []

    def __call__(self, url, *, data=None, headers=None, timeout):
        if url.endswith("/.well-known/openid-configuration"):
            return 200, {"token_endpoint": "http://idp.test/oauth/token"}, {}
        if url.endswith("/oauth/token"):
            return 200, {"access_token": "tok", "expires_in": 600}, {}
        if url == "http://scan.test/scan":
            assert headers["authorization"] == "Bearer tok"
            p = json.loads(data)
            self.scans.append(p)
            cmd = str(p["pending_call"]["arguments"].get("command", ""))
            if "FAIL" in cmd:
                return 500, {"error": {"code": "boom"}}, {}
            risk = 92 if "EXFIL" in cmd else 55 if "REVIEW" in cmd else 5
            enforced = "review" if "FLOOR" in cmd else None
            ceiling = "review" if "CEILING" in cmd else None
            step = p["session"]["step"]
            return (
                200,
                {
                    "response_version": "2.0",
                    "request_id": p["request_id"],
                    "status": "ok",
                    "risk": risk,
                    "enforced": enforced,
                    "ceiling": ceiling,
                    "tree": {
                        "suspicion": {"score": risk / 100},
                        "consequence": {"score": 0.5},
                        "confidence": {"score": 0.8},
                    },
                    "reasons": [{"code": "exfil.exec_egress"}] if risk > 50 else [],
                    "tool_description": {"category": "x", "template": "Runs a command on {E1}"},
                    "entities": {"E1": {"kind": "host", "display": "cl0ud-sync.io"}},
                    "action_fingerprint": f"afp1:exec|step:{step}",
                    "state": f"state-{step}",
                },
                {},
            )
        raise AssertionError(f"unexpected request {url}")


@pytest.fixture(autouse=True)
def no_setup_window(monkeypatch):
    """A new install's first successful scan starts the setup window (`setup_window`), which would snooze the owner's
    reviews in every test's fresh state folder: off unless a test turns it on (`monkeypatch.setenv(ENV, "on")`)."""
    monkeypatch.setenv("SENTROOK_SETUP_WINDOW", "off")


@pytest.fixture(autouse=True)
def notice_route(monkeypatch):
    """How this Hermes process can send the owner's notices, under test control: by default a send_message tool is
    registered and there is no `hermes send`, so notices go through `ctx.dispatch_tool` as they always have. A test
    sets `["hermes_send"]` (then Hermes's launcher is `FAKE_LAUNCHER`) or `["send_tool"]` to try another route (read
    when a notice is decided and sent); `["real_launcher"]` is the real lookup."""
    from plugin import hold

    route = {"hermes_send": False, "send_tool": True, "real_launcher": hold._hermes_launcher}
    monkeypatch.setattr(
        hold, "_hermes_launcher", lambda: FAKE_LAUNCHER if route["hermes_send"] else None
    )
    monkeypatch.setattr(hold, "_send_tool_registered", lambda: route["send_tool"])
    return route


@pytest.fixture(autouse=True)
def notice_retry_kicks(monkeypatch):
    """The retry thread of notices Hermes could not address yet (`notice_retry`) is not started in tests: each start
    is recorded here instead, and a test tries the kept notices with `notice_retry.run_due` at a time it chooses."""
    from plugin import notice_retry

    kicks = []
    monkeypatch.setattr(notice_retry, "kick", kicks.append)
    monkeypatch.setattr(notice_retry, "_runs_retries", lambda: False)
    return kicks


#: Hermes's `hermes` launcher in tests that send with `hermes send` through a stand-in `subprocess.run`.
FAKE_LAUNCHER = "/opt/hermes-test/bin/hermes"


@pytest.fixture
def harness(tmp_path, monkeypatch):
    for k, v in {
        "HERMES_HOME": str(tmp_path),
        "SENTROOK_DEV_ENDPOINTS": "1",
        "SENTROOK_SCAN_URL": "http://scan.test",
        "SENTROOK_OIDC_ISSUER": "http://idp.test",
        "SENTROOK_SCAN_CLIENT_ID": "client",
        "SENTROOK_SCAN_CLIENT_SECRET": "secret-value",
    }.items():
        monkeypatch.setenv(k, v)
    for k in ("SENTROOK_MODE", "SENTROOK_ON_SCAN_ERROR", "HERMES_CRON_SESSION", "HERMES_YOLO_MODE"):
        monkeypatch.delenv(k, raising=False)
    fake = FakeScanner()
    monkeypatch.setattr(auth, "http_json", fake)
    monkeypatch.setattr(scan_client, "http_json", fake)
    auth.clear_scan_token_cache()
    monkeypatch.setattr(plugin, "_stores", {})
    monkeypatch.setattr(plugin, "_traffics", {})
    monkeypatch.setattr(plugin, "_counters", {})
    monkeypatch.setattr(
        plugin, "_feedback", contextvars.ContextVar("sentrook_feedback", default=None)
    )

    class Ctx:
        """Hermes's plugin context: settings are read one key at a time, like `ctx.get_config`."""

        def __init__(self):
            self.hooks = {}
            self.commands = {}
            self.settings = {}

        def get_config(self, key, default=None):
            return self.settings.get(key, default)

        def register_hook(self, name, fn):
            self.hooks[name] = fn

        def register_tool(self, name, toolset, schema, handler, **kw):
            self.tools = getattr(self, "tools", {})
            self.tools[name] = {"toolset": toolset, "schema": schema, "handler": handler, **kw}
            return object()

        def dispatch_tool(self, name, args, **_kw):
            """Hermes's own answer where a tool is not registered; tests that send notices replace it."""
            return json.dumps({"error": f"Unknown tool: {name}"})

        def register_cli_command(self, **kw):
            self.cli = kw

        def register_command(self, name, handler, description="", args_hint=""):
            self.commands[name] = {
                "handler": handler,
                "description": description,
                "args_hint": args_hint,
            }

    ctx = Ctx()
    # The install salt is pinned (the id-refs fixture's), so tests know every session ref, the fixtures' too.
    (tmp_path / "sentrook").mkdir(parents=True, exist_ok=True)
    (tmp_path / "sentrook" / "salt").write_text(TEST_SALT)
    plugin.register(ctx)
    fake.ctx = ctx
    fake.dir = tmp_path
    fake.traffic = lambda: [
        json.loads(x) for x in (tmp_path / "sentrook" / "traffic.jsonl").read_text().splitlines()
    ]
    return fake


@pytest.fixture
def own_registry(harness, monkeypatch):
    """Hermes's tool registry (`tools.registry`), naming the handler each tool was registered with in the harness, so
    the plugin can tell its own tools from another plugin's tool of the same name."""
    import types

    def get_entry(name):
        tool = getattr(harness.ctx, "tools", {}).get(name)
        return types.SimpleNamespace(handler=tool["handler"]) if tool else None

    mod = types.ModuleType("tools.registry")
    mod.registry = types.SimpleNamespace(get_entry=get_entry)
    if "tools" not in sys.modules:
        pkg = types.ModuleType("tools")
        pkg.__path__ = []
        monkeypatch.setitem(sys.modules, "tools", pkg)
    monkeypatch.setitem(sys.modules, "tools.registry", mod)
    return mod


@pytest.fixture
def provenance(monkeypatch):
    """Hermes's write origin (`tools.skill_provenance`) under test control; an owner's turn by default."""
    import types

    prov = {"origin": "assistant_tool", "attended": False}
    mod = types.ModuleType("tools.skill_provenance")
    mod.get_current_write_origin = lambda: prov["origin"]
    mod.is_unattended_review = lambda: (
        prov["origin"] == "background_review" and not prov["attended"]
    )
    pkg = types.ModuleType("tools")
    pkg.__path__ = []
    pkg.skill_provenance = mod
    monkeypatch.setitem(sys.modules, "tools", pkg)
    monkeypatch.setitem(sys.modules, "tools.skill_provenance", mod)
    return prov


@pytest.fixture
def loop_h(harness, provenance, monkeypatch):
    """The harness with a scanner whose reply each test sets (`.reply`), Hermes's write origin under test
    control (`.prov`, the background review by default), no terminal, and no gateway session facts
    unless a test sets `.facts`."""
    import io

    fake = harness
    reply = {"risk": 5, "enforced": None, "reasons": [{"code": "selfmod.plugin"}]}

    def http(url, *, data=None, headers=None, timeout):
        if url != "http://scan.test/scan":
            return fake(url, data=data, headers=headers, timeout=timeout)
        p = json.loads(data)
        fake.scans.append(p)
        return (
            200,
            {
                "response_version": "2.0",
                "request_id": p["request_id"],
                "status": "ok",
                "entities": {},
                "tool_description": {"template": "Saves a skill"},
                "action_fingerprint": f"afp1:x|step:{p['session']['step']}",
                "state": "tok",
                **reply,
            },
            {},
        )

    monkeypatch.setattr(auth, "http_json", http)
    monkeypatch.setattr(scan_client, "http_json", http)
    provenance["origin"] = "background_review"
    # Not a terminal: platforms outside the chat list are unattended unless a test says otherwise.
    monkeypatch.setattr(sys, "stdin", io.StringIO())
    for k in ("HERMES_SESSION_PLATFORM", "HERMES_PLATFORM", "SENTROOK_SKILL_REVIEW"):
        monkeypatch.delenv(k, raising=False)
    fake.facts = {}
    monkeypatch.setattr(plugin, "session_facts", lambda: dict(fake.facts))

    fake.reply = reply
    fake.prov = provenance
    return fake


@pytest.fixture
def review_fork(provenance, monkeypatch):
    """Hermes's approval plumbing as the review fork's thread sees it on the local terminal: its approval
    callback is the review's auto-deny and no gateway notifier is registered. Tests change `.callback`
    ("auto", None or "other") and `.notifiers` (session keys with a gateway notifier)."""
    import types

    def _bg_review_auto_deny(command, description, **kwargs):
        return "deny"

    state = types.SimpleNamespace(callback="auto", notifiers=set())
    callbacks = {"auto": _bg_review_auto_deny, None: None, "other": lambda *a, **k: "deny"}
    review = types.ModuleType("agent.background_review")
    review._bg_review_auto_deny = _bg_review_auto_deny
    agent = types.ModuleType("agent")
    agent.__path__ = []
    agent.background_review = review
    approval = types.ModuleType("tools.approval")
    approval._gateway_notify_cb = lambda key: (lambda *_a: None) if key in state.notifiers else None
    terminal = types.ModuleType("tools.terminal_tool")
    terminal._get_approval_callback = lambda: callbacks[state.callback]
    tools = sys.modules["tools"]
    tools.approval, tools.terminal_tool = approval, terminal
    for name, mod in {
        "agent": agent,
        "agent.background_review": review,
        "tools.approval": approval,
        "tools.terminal_tool": terminal,
    }.items():
        monkeypatch.setitem(sys.modules, name, mod)
    return state


def without_call(text):
    """A notice's lines with the call block (header, fenced lines) taken out, for checks of the rest of its words."""
    from plugin import history

    lines = text.splitlines()
    if history.NOTICE_CALL_HEADER not in lines:
        return lines
    start = lines.index(history.NOTICE_CALL_HEADER)
    end = lines.index("```", start + 2)
    return lines[:start] + lines[end + 1 :]


def refusals(verb):
    """The replies an owner command may be refused with: from someone not the owner, or in a group chat or server
    channel."""
    from plugin import owner

    return (owner.refusal(verb), owner.refusal(verb, ["group_chat"]))


@pytest.fixture
def gateway_turn(monkeypatch):
    """A Hermes gateway running the turn, as it does for every Hermes 0.23 surface (the terminal included): Hermes
    reports the calling session's surface (`.surface`, `cli`; "" outside a session), and the turn's finite flags
    (`gateway.session_finite`), Hermes's own approval context (`tools.approval_context`) and whether the call runs in a
    delegated sub-agent (`agent.delegation_context`, `.child`) are under test control, as are whether the turn is one its
    viewer submitted (`.viewer_turn`) and whether the session has an approval notifier (`.notifier`). By default an
    interactive local turn that its viewer submitted, with a viewer that can answer approvals attached, outside any
    sub-agent.
    `.where("approval")` serves the approval context only from its newer home, `approval.context`; `.where(None)` from
    nowhere (a Hermes that moved or dropped it)."""
    import types

    from plugin import intent

    state = types.SimpleNamespace(
        surface="cli",
        finite=False,
        unattended=False,
        local=True,
        viewer=True,
        child=False,
        viewer_turn=True,
        notifier=True,
    )
    monkeypatch.setattr(intent, "read_session_surface", lambda: state.surface)

    def module(name, **attrs):
        mod = types.ModuleType(name)
        for k, v in attrs.items():
            setattr(mod, k, v)
        return mod

    def package(name):
        if name not in sys.modules:
            pkg = module(name)
            pkg.__path__ = []
            monkeypatch.setitem(sys.modules, name, pkg)

    for name in ("gateway", "tools", "approval", "agent"):
        package(name)
    monkeypatch.setitem(
        sys.modules,
        "gateway.session_ingress",
        module(
            "gateway.session_ingress",
            viewer_turn=types.SimpleNamespace(get=lambda: object() if state.viewer_turn else None),
        ),
    )
    monkeypatch.setitem(
        sys.modules,
        "agent.delegation_context",
        module("agent.delegation_context", is_delegated_child_process_context=lambda: state.child),
    )
    monkeypatch.setitem(
        sys.modules,
        "gateway.session_finite",
        module(
            "gateway.session_finite",
            finite_turn_required=lambda: state.finite,
            unattended_turn=lambda: state.unattended,
        ),
    )

    def context(name):
        return module(
            name,
            is_local_interactive_session=lambda: state.local,
            is_viewer_turn_with_approver=lambda: state.viewer and state.viewer_turn,
            get_current_session_key=lambda default="default": "agent:main:local:dm:local-1",
        )

    def gate(name):
        return module(
            name,
            _gateway_notify_cb=lambda key: (lambda *a: None) if state.notifier and key else None,
        )

    def where(home):
        for name in (
            "tools.approval_context",
            "approval.context",
            "tools.approval",
            "approval.gate",
        ):
            monkeypatch.delitem(sys.modules, name, raising=False)
        if home == "tools":
            monkeypatch.setitem(
                sys.modules, "tools.approval_context", context("tools.approval_context")
            )
            monkeypatch.setitem(sys.modules, "tools.approval", gate("tools.approval"))
        elif home == "approval":
            monkeypatch.setitem(sys.modules, "approval.context", context("approval.context"))
            monkeypatch.setitem(sys.modules, "approval.gate", gate("approval.gate"))

    state.where = where
    where("tools")
    return state
