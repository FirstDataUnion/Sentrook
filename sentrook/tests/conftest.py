from __future__ import annotations

import json
import os
import zlib
from pathlib import Path

import httpx
import pytest
from oracle_wire_guard import local_parts
from scaling import Scaling

from sentrook.oracle import client as oracle_client

FIXTURES = Path(__file__).parent / "fixtures"
TESTS = Path(__file__).parent

#: The files that are mostly large inputs (padded calls, long runs). CI runs them, with every test that
#: uses the `scaling` fixture, as a job of its own beside the rest (`make test-large`, `make test-rest`).
#: A name here that no longer exists stops the run, so the list cannot quietly drift.
LARGE_INPUT_FILES = (
    "test_approval_loosening_probes.py",
    "test_guardrail_unparsed.py",
    "test_large_calls.py",
    "test_long_option_runs.py",
    "test_prepare_long_option_runs.py",
    "test_redact.py",
    "test_redact_shapes.py",
    "test_scan_time.py",
    "test_slow_shapes.py",
)


#: `i/n` runs the i-th of n shards of the selected tests (CI runs the large-input job as several jobs side
#: by side). Each test goes to one shard by a hash of its id, the same on every worker and every run.
SHARD_ENV = "SENTROOK_TEST_SHARD"


def _shard() -> tuple[int, int] | None:
    raw = os.environ.get(SHARD_ENV)
    if not raw:
        return None
    index, _, count = raw.partition("/")
    i, n = int(index), int(count)
    if not 1 <= i <= n:
        raise pytest.UsageError(f"{SHARD_ENV}={raw!r}: want i/n with 1 <= i <= n")
    return i, n


def in_shard(nodeid: str, i: int, n: int) -> bool:
    return zlib.crc32(nodeid.encode()) % n == i - 1


@pytest.fixture
def scaling() -> Scaling:
    """Checks that work grows linearly with its input (see scaling.py). A test that uses it is marked
    `timing`."""
    return Scaling()


@pytest.fixture(autouse=True)
def oracle_sends_no_local_part(monkeypatch: pytest.MonkeyPatch):
    """Every oracle lookup a test makes is checked for a value with a local part (see
    oracle_wire_guard.py): each body an `HttpOracle` posts, and what a `SeedOracle` lookup would send to the
    remote oracle. The test fails at teardown, since the oracle probe turns an error in a lookup into a
    degraded scan rather than letting it through."""
    offenders: list[str] = []
    post = httpx.Client.post

    def checked_post(self, url, *args, **kwargs):
        if str(url).split("?", 1)[0].endswith(oracle_client.LOOKUP_PATH):
            body = kwargs.get("json")
            if isinstance(body, dict) and isinstance(body.get("entities"), list):
                offenders.extend(local_parts(body["entities"]))
            else:  # a lookup the guard cannot read is not let through
                offenders.append(f"unchecked lookup body: {kwargs!r}")
        return post(self, url, *args, **kwargs)

    seed_lookup = oracle_client.SeedOracle.lookup

    def checked_seed_lookup(self, queries):
        _, request = oracle_client.HttpOracle._wire(queries)
        offenders.extend(local_parts(q.to_wire() for q in request))
        return seed_lookup(self, queries)

    monkeypatch.setattr(httpx.Client, "post", checked_post)
    monkeypatch.setattr(oracle_client.SeedOracle, "lookup", checked_seed_lookup)
    yield offenders
    if offenders:
        pytest.fail(
            f"an oracle lookup would send a value with a local part: {sorted(set(offenders))}"
        )


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    missing = [name for name in LARGE_INPUT_FILES if not (TESTS / name).is_file()]
    if missing:
        raise pytest.UsageError(f"LARGE_INPUT_FILES names files that do not exist: {missing}")
    for item in items:
        if "scaling" in getattr(item, "fixturenames", ()):
            item.add_marker(pytest.mark.timing)
        if item.path.parent == TESTS and item.path.name in LARGE_INPUT_FILES:
            item.add_marker(pytest.mark.large_input)
    shard = _shard()
    if shard is not None:
        kept = [item for item in items if in_shard(item.nodeid, *shard)]
        config.hook.pytest_deselected(
            items=[item for item in items if not in_shard(item.nodeid, *shard)]
        )
        items[:] = kept


def load_fixture(name: str) -> dict:
    return json.loads((FIXTURES / "planir" / name).read_text(encoding="utf-8"))


@pytest.fixture
def attack_case() -> dict:
    return load_fixture("worked-example-attack.json")


@pytest.fixture
def twin_case() -> dict:
    return load_fixture("worked-example-twin.json")
