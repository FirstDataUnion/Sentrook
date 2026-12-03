"""Secrets next to letters outside ASCII. A secret's shape ends where an ASCII letter, digit or `_` would continue it,
as in the OpenClaw plugin: a Chinese, Japanese, Korean, accented or Cyrillic letter glued to a key is a boundary, so
the key is replaced. Python's `\\b`, `\\w` and `\\d` read every script's letters and digits as word characters, so the
plugin spells its boundaries out in ASCII. The cases are shared with the OpenClaw plugin
(`integrations/fixtures/redact-unicode`).

Values are built at run time, so no literal here looks like a credential to a secret scanner."""

from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path

import pytest

from plugin.redact import Redactor

from .test_redact_cues import _REDACT_TS, _forms, _node_major

_BODY = "Q7XK2M9PLZ4WN8RT" + "B3VC6YJ1HD5GF0SA" + "E2UQ7XK2M9PL"
VALUES = {
    "{aws}": "AK" + "IA" + _BODY[:16],
    "{npm}": "np" + "m_" + _BODY[:36].lower().replace("q", "Q"),
    "{stripe}": "sk_" + "test_" + _BODY[:24],
    "{hf}": "hf" + "_" + _BODY[:30],
    "{groq}": "gs" + "k_" + _BODY[:30],
    "{ghp}": "gh" + "p_" + _BODY[:36],
    "{pw}": "Tr0ub4" + "dorXq9z",
}
_FIXTURE = json.loads(
    (Path(__file__).resolve().parents[3] / "fixtures" / "redact-unicode" / "cases.json").read_text()
)


def _fill(text: str) -> str:
    for k, v in VALUES.items():
        text = text.replace(k, v)
    return text


REDACT = [(_fill(c["text"]), _fill(c["value"]), c["kind"]) for c in _FIXTURE["redact"]]
STAY = [_fill(c["text"]) for c in _FIXTURE["stay"]]


def test_the_values_have_the_lengths_the_fixture_names():
    assert [len(VALUES[k]) for k in ("{aws}", "{npm}", "{stripe}", "{hf}", "{groq}", "{ghp}")] == [
        20,
        40,
        32,
        33,
        34,
        40,
    ]


@pytest.mark.parametrize(("text", "value", "kind"), REDACT)
def test_a_secret_next_to_letters_outside_ascii_is_replaced(text, value, kind):
    r = Redactor("standard", "test-salt")
    head, tail = text.split(value, 1)
    ph = rf"⟦secret:{kind}:[0-9a-f]{{4}}⟧"
    out = r.string(text)
    assert re.fullmatch(re.escape(head) + ph + re.escape(tail), out), out
    for form in _forms(text):
        assert value not in r.string(form), form


@pytest.mark.parametrize("text", STAY)
def test_an_ascii_letter_or_digit_glued_to_the_shape_makes_it_another_word(text):
    r = Redactor("standard", "test-salt")
    for form in _forms(text):
        assert r.string(form) == form


@pytest.mark.skipif(_node_major() < 2206, reason="needs node 22.6+ to run redact.ts")
def test_parity_with_the_openclaw_plugin():
    texts = [f for t in [t for t, _, _ in REDACT] + STAY for f in _forms(t)]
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
