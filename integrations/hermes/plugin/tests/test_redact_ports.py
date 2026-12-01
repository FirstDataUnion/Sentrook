"""Digits at the start of a value after a credential key. Up to five digits that end the value are a port or a count
(`x.token:8443/`, `password=1234`) and stay; digits with more of the value after them, after any symbol, are part of
the value (`password=12|<rest>`, `token: 99#<rest>`), so the rest of it does not leave the host. The cases are shared
with the OpenClaw plugin and the scanner's second pass (`integrations/fixtures/redact-ports`).

Values are built at run time, so no literal here looks like a credential to a secret scanner."""

from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path

import pytest

from plugin.redact import Redactor

from .test_redact_cues import _REDACT_TS, _node_major

V = "Tr0ub4" + "dorXq"
PH = r"⟦secret:credential:[0-9a-f]{4}⟧"
_FIXTURE = json.loads(
    (Path(__file__).resolve().parents[3] / "fixtures" / "redact-ports" / "cases.json").read_text()
)
REDACT = [(c["text"].replace("{v}", V), c["value"].replace("{v}", V)) for c in _FIXTURE["redact"]]
STAY = [c["text"] for c in _FIXTURE["stay"]]


def _forms(text: str) -> list[str]:
    once = json.dumps({"output": text}, ensure_ascii=False)
    return [text, once, json.dumps({"result": once}, ensure_ascii=False)]


@pytest.mark.parametrize(("text", "value"), REDACT)
def test_a_value_led_by_digits_and_a_symbol_is_replaced_whole(text, value):
    r = Redactor("standard", "test-salt")
    head, tail = text.split(value, 1)
    assert re.fullmatch(re.escape(head) + PH + re.escape(tail), r.string(text)), r.string(text)
    for form in _forms(text)[:2]:
        assert V not in r.string(form), form


@pytest.mark.parametrize("text", STAY)
def test_ports_and_counts_stay(text):
    r = Redactor("standard", "test-salt")
    for form in _forms(text):
        assert r.string(form) == form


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
