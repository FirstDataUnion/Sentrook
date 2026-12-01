"""Quoted values after a credential key. A quoted value with spaces is all of it up to the matching quote
(`password='<four words>'`, `passphrase: "<words>"`), so a passphrase does not leave the host because its first word
is short. A value in angle brackets (`api_key: "<value>"`) keeps its brackets and is replaced unless it reads as a
placeholder (`<your-password>`). The cases are shared with the OpenClaw plugin and the scanner's second pass
(`integrations/fixtures/redact-quoted`).

Values are built at run time, so no literal here looks like a credential to a secret scanner."""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

from plugin.redact import Redactor

sys.path.insert(0, str(Path(__file__).resolve().parents[4] / "sentrook" / "tests"))
from linear_time import assert_linear  # noqa: E402

from .test_redact_cues import _REDACT_TS, _node_major  # noqa: E402

V = "Xk29fQ" + "v7Lm2Pq8"
PH = r"⟦secret:[a-z_]+:[0-9a-f]{4}⟧"
_FIXTURE = json.loads(
    (Path(__file__).resolve().parents[3] / "fixtures" / "redact-quoted" / "cases.json").read_text()
)
REDACT = [(c["text"].replace("{v}", V), c["value"].replace("{v}", V)) for c in _FIXTURE["redact"]]
STAY = [c["text"].replace("{v}", V) for c in _FIXTURE["stay"]]


def _forms(text: str) -> list[str]:
    """The text, and the text as a tool result's JSON value, once and twice encoded."""
    once = json.dumps({"output": text}, ensure_ascii=False)
    return [text, once, json.dumps({"result": once}, ensure_ascii=False)]


@pytest.mark.parametrize(("text", "value"), REDACT)
def test_a_quoted_value_is_replaced_whole_and_only_it(text, value):
    r = Redactor("standard", "test-salt")
    head, tail = text.split(value, 1)
    assert re.fullmatch(re.escape(head) + PH + re.escape(tail), r.string(text)), r.string(text)
    for form in _forms(text):
        out = r.string(form)
        for word in value.split():
            if len(word) >= 4:
                assert word not in out, (form, out)


@pytest.mark.parametrize("text", STAY)
def test_placeholders_and_look_alikes_stay(text):
    r = Redactor("standard", "test-salt")
    for form in _forms(text):
        assert r.string(form) == form


def test_a_passphrase_gets_one_placeholder_however_it_is_written():
    r = Redactor("standard", "test-salt")
    phrase = "correct horse battery staple"
    outs = {
        re.search(PH, r.string(text)).group()
        for text in (
            f"password='{phrase}'",
            f'password="{phrase}"',
            f"passphrase: '{phrase}'",
            f'"password": "{phrase}"',
            f"MY_PASSWORD_VALUE='{phrase}'",
        )
    }
    assert len(outs) == 1, outs


def test_quoted_phrases_take_linear_time():
    r = Redactor("standard", "test-salt")

    def rep(unit: str, n: int) -> str:
        return (unit * (n // len(unit) + 1))[:n]

    for unit in (
        "password='a b ",
        'password="a b ',
        "password: '<a b ",
        "PASSWORD_X='ab cd ",
        "password='" + " " * 7,
    ):
        assert_linear(lambda d, u=unit: r.string(rep(u, 200_000 // d)), unit)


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
