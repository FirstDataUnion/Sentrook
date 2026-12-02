"""Telegram bot tokens, on their own and in the Bot API link they are used with
(`https://api.telegram.org/bot<token>/sendMessage`): the token is replaced, and the host, `/bot` and the method stay,
so the scanner still sees where the call goes. The cases are shared with the OpenClaw plugin and the scanner's second
pass (`integrations/fixtures/redact-telegram`).

Tokens are built at run time, so no literal here looks like a credential to a secret scanner."""

from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path

import pytest

from plugin.redact import Redactor

from .test_redact_cues import _REDACT_TS, _forms, _node_major

# `<bot id>:A` and 34 characters of `[A-Za-z0-9_-]`.
TOKEN = "12" + "3456789" + ":A" + ("Xk29fQv7Lm2-Pq8_" * 3)[:34]
PH = r"⟦secret:telegram:[0-9a-f]{4}⟧"
_FIXTURE = json.loads(
    (
        Path(__file__).resolve().parents[3] / "fixtures" / "redact-telegram" / "cases.json"
    ).read_text()
)
REDACT = [
    (c["text"].replace("{t}", TOKEN), c["value"].replace("{t}", TOKEN)) for c in _FIXTURE["redact"]
]
STAY = [c["text"] for c in _FIXTURE["stay"]]


@pytest.mark.parametrize(("text", "value"), REDACT)
def test_a_bot_token_is_replaced_and_the_link_around_it_stays(text, value):
    r = Redactor("standard", "test-salt")
    head, tail = text.split(value, 1)
    assert re.fullmatch(re.escape(head) + PH + re.escape(tail), r.string(text)), r.string(text)
    for form in _forms(text):
        out = r.string(form)
        assert TOKEN not in out and TOKEN[12:] not in out, out


@pytest.mark.parametrize("text", STAY)
def test_look_alikes_stay(text):
    r = Redactor("standard", "test-salt")
    for form in _forms(text):
        assert r.string(form) == form


def test_a_token_ending_in_a_dash_is_replaced_in_the_link():
    token = TOKEN[:-1] + "-"
    out = Redactor("standard", "test-salt").string(f"https://api.telegram.org/bot{token}/getMe")
    assert re.fullmatch(r"https://api\.telegram\.org/bot" + PH + "/getMe", out), out


@pytest.mark.skipif(_node_major() < 2206, reason="needs node 22.6+ to run redact.ts")
def test_parity_with_the_openclaw_plugin():
    texts = [f for t in [t for t, _ in REDACT] + STAY for f in _forms(t)]
    js = (
        f"import {{ createRedactor }} from {json.dumps(_REDACT_TS.as_uri())};"
        "const input = JSON.parse((await import('node:fs')).readFileSync(0, 'utf8'));"
        "const r = createRedactor('standard', 'parity');"
        "process.stdout.write(JSON.stringify(input.map((t) => r.string(t))));"
    )
    out = subprocess.run(
        ["node", "--experimental-strip-types", "--no-warnings", "--input-type=module", "-e", js],
        input=json.dumps(texts),
        capture_output=True,
        text=True,
        check=True,
    )
    r = Redactor("standard", "parity")
    assert json.loads(out.stdout) == [r.string(t) for t in texts]
