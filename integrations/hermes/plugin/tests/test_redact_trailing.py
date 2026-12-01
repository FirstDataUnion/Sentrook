"""Trailing punctuation after a Bearer token or a command-line flag value is not part of the value, as after a key's
value or in a sentence (`Authorization: Bearer <token>.`, `--password <value>!`), so one secret gets one placeholder
whichever rule found it and the punctuation stays in the text. A quoted flag value keeps all of it. The cases are
shared with the OpenClaw plugin and the scanner's second pass (`integrations/fixtures/redact-trailing`).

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

FILL = {
    "{t19}": ("Xk29fQv7Lm2Pq8Rt" + "Wz3Nb6Yc")[:19],
    "{t}": "Xk29fQv7Lm2Pq8Rt" + "Wz3Nb6Yc",
    "{p7}": "Tr0ub4" + "d",
    "{p}": "Tr0ub4dor" + "Xq77Lm",
}
PH = r"⟦secret:credential:[0-9a-f]{4}⟧"
_FIXTURE = json.loads(
    (
        Path(__file__).resolve().parents[3] / "fixtures" / "redact-trailing" / "cases.json"
    ).read_text()
)


def _fill(s: str) -> str:
    for k, v in FILL.items():
        s = s.replace(k, v)
    return s


SAME = [[(_fill(c["text"]), _fill(c["value"])) for c in g["cases"]] for g in _FIXTURE["same"]]
REDACT = [(_fill(c["text"]), _fill(c["value"])) for c in _FIXTURE["redact"]]
STAY = [_fill(c["text"]) for c in _FIXTURE["stay"]]


def _forms(text: str) -> list[str]:
    once = json.dumps({"output": text}, ensure_ascii=False)
    return [text, once, json.dumps({"result": once}, ensure_ascii=False)]


@pytest.mark.parametrize(("text", "value"), [c for g in SAME for c in g] + REDACT)
def test_the_value_is_replaced_and_its_trailing_punctuation_stays(text, value):
    r = Redactor("standard", "test-salt")
    head, tail = text.split(value, 1)
    assert re.fullmatch(re.escape(head) + PH + re.escape(tail), r.string(text)), r.string(text)
    for form in _forms(text)[:2]:
        assert value not in r.string(form), form


@pytest.mark.parametrize("group", SAME, ids=[g["name"] for g in _FIXTURE["same"]])
def test_one_secret_gets_one_placeholder_whichever_rule_finds_it(group):
    r = Redactor("standard", "test-salt")
    assert len({re.search(PH, r.string(t)).group() for t, _ in group}) == 1


@pytest.mark.parametrize("text", STAY)
def test_look_alikes_stay(text):
    r = Redactor("standard", "test-salt")
    for form in _forms(text):
        assert r.string(form) == form


def test_long_punctuation_runs_take_linear_time():
    r = Redactor("standard", "test-salt")
    for head in ("Authorization: Bearer x", "--password x", "mysql -px", "sshpass -p x"):
        for unit in (".", ".)!?", "a."):
            assert_linear(
                lambda d, h=head, u=unit: r.string(
                    h + (u * (200_000 // d // len(u) + 1))[: 200_000 // d]
                ),
                head + unit,
            )


@pytest.mark.skipif(_node_major() < 2206, reason="needs node 22.6+ to run redact.ts")
def test_parity_with_the_openclaw_plugin():
    texts = [
        f
        for t in [t for g in SAME for t, _ in g] + [t for t, _ in REDACT] + STAY
        for f in _forms(t)
    ]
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
