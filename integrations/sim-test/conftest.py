"""Shared setup for the simulation harness's tests.

- The model-reply cache is a fresh folder for every test, so a local cache left by a real run never changes a
  result and a test never leaves stubs that a later run replays.
- Real commands run under macOS's `sandbox-exec`. Where it is missing (Linux CI), a test that needs one is skipped
  instead of failing; the rest still run.
"""

from __future__ import annotations

import shutil
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import tail  # noqa: E402
from world import World  # noqa: E402


# Session-scoped, because the tests' module fixtures build their worlds and tails before any test runs.
@pytest.fixture(scope="session", autouse=True)
def _own_cache(tmp_path_factory):
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(tail, "CACHE", tmp_path_factory.mktemp("sim-cache"))
        yield


@pytest.fixture(scope="session", autouse=True)
def _sandbox_or_skip():
    if shutil.which("sandbox-exec"):
        yield
        return

    def run_local(self, c: str) -> str:
        pytest.skip("runs a real command, which needs macOS sandbox-exec")

    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(World, "run_local", run_local)
        yield
