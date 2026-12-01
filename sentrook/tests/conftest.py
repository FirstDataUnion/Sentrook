from __future__ import annotations

import json
from pathlib import Path

import pytest
from scaling import Scaling

FIXTURES = Path(__file__).parent / "fixtures"
TESTS = Path(__file__).parent

#: The files that are mostly large inputs (padded calls, long runs). CI runs them, with every test that
#: uses the `scaling` fixture, as a job of its own beside the rest (`make test-large`, `make test-rest`).
#: A name here that no longer exists stops the run, so the list cannot quietly drift.
LARGE_INPUT_FILES = (
    "test_approval_loosening_probes.py",
    "test_guardrail_unparsed.py",
    "test_large_calls.py",
    "test_linear_time.py",
    "test_long_option_runs.py",
    "test_prepare_long_option_runs.py",
    "test_redact.py",
    "test_redact_shapes.py",
    "test_slow_shapes.py",
)


@pytest.fixture
def scaling() -> Scaling:
    """Checks that work grows linearly with its input (see scaling.py). A test that uses it is marked
    `timing`."""
    return Scaling()


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    missing = [name for name in LARGE_INPUT_FILES if not (TESTS / name).is_file()]
    if missing:
        raise pytest.UsageError(f"LARGE_INPUT_FILES names files that do not exist: {missing}")
    for item in items:
        if "scaling" in getattr(item, "fixturenames", ()):
            item.add_marker(pytest.mark.timing)
        if item.path.parent == TESTS and item.path.name in LARGE_INPUT_FILES:
            item.add_marker(pytest.mark.large_input)


def load_fixture(name: str) -> dict:
    return json.loads((FIXTURES / "planir" / name).read_text(encoding="utf-8"))


@pytest.fixture
def attack_case() -> dict:
    return load_fixture("worked-example-attack.json")


@pytest.fixture
def twin_case() -> dict:
    return load_fixture("worked-example-twin.json")
