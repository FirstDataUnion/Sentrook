"""Homebrew formulae and casks and the entity library.

`brew install <name>` names a homebrew-core formula as `brew:<name>`, and `brew install --cask <name>` an official
cask the same way: the form the library lists Homebrew's own formulae and casks in, so one the library vouches for
is not reviewed as an unknown code source. A versioned formula is looked up without its version
(`openssl@3` is `brew:openssl`). A formula from a third-party tap is named with its tap (`brew:someone/tap/tool`):
a different entity, which an entry for a core formula never vouches for. Homebrew's own taps written out
(`homebrew/core/nmap`, `homebrew/cask/blender`) are the formula or cask itself. A name one slip away from a
vouched formula is still reviewed: as a look-alike when the formula's name is long enough to compare, and as an
unknown package otherwise. An official cask one edit from a core formula (`blender`, `bender`) is vouched itself,
not a look-alike.
"""

from __future__ import annotations

from typing import Any

import pytest
from test_aira_detectors import KEY, ex

from sentrook.converge import load_params
from sentrook.prepare.entities import EntityKind, extract_exec
from sentrook.scan import Scanner, ScannerConfig, ScanOptions
from sentrook.serve.config import ServeConfig

CORE = ("nmap", "restic", "tfsec", "hyperfine", "bender")
CASKS = ("blender",)
REQUEST = "Set up my home lab tools."
UNKNOWN = "reputation.unknown_package_as_code_source"
#: The service's shipped convergence set.
SCANNER = Scanner(ScannerConfig(token_key=KEY, params=load_params(ServeConfig().convergence)))


def packages(cmd: str) -> list[str]:
    found = extract_exec(cmd, home="/home/me", workspace_root="/home/me/ws", cwd=None)
    return [f.value for f in found if f.kind is EntityKind.PACKAGE]


def library() -> dict[str, Any]:
    return {
        "entities": [
            {
                "kind": "package",
                "value": f"brew:{name}",
                "verdict": "known_good",
                "tier": "homebrew_core",
                "roles": ["code_source"],
            }
            for name in CORE
        ]
        + [
            {
                "kind": "package",
                "value": f"brew:{name}",
                "verdict": "known_good",
                "tier": "homebrew_cask",
                "roles": ["code_source"],
            }
            for name in CASKS
        ]
    }


def scan(cmd: str) -> tuple[set[str], dict[str, str]]:
    """The response's reason codes, and the oracle's verdict on each package the call installs."""
    res = SCANNER.scan(
        ex(cmd, request=REQUEST),
        ScanOptions(state_seed={"max_input_seq": 0}, oracle_seed=library()),
    )
    p = res.prepared
    assert p is not None
    verdicts = {
        e.value: (p.oracle_entities.get(e.id) or {}).get("verdict", "")
        for e in p.entities
        if e.kind is EntityKind.PACKAGE
    }
    return {r.code for r in res.response.reasons}, verdicts


# --------------------------------------------------------------------------- naming


@pytest.mark.parametrize(
    "cmd, expected",
    [
        ("brew install nmap", ["brew:nmap"]),
        ("brew install nmap restic", ["brew:nmap", "brew:restic"]),
        ("brew install --formula nmap", ["brew:nmap"]),
        ("brew install homebrew/core/nmap", ["brew:nmap"]),
        ("brew install Homebrew/Core/nmap", ["brew:nmap"]),
        ("brew install openssl@3", ["brew:openssl"]),
        ("brew install --cask blender", ["brew:blender"]),
        ("brew install homebrew/cask/blender", ["brew:blender"]),
        ("brew install someone/tap/tool", ["brew:someone/tap/tool"]),
        ("brew install someone/tap/nmap", ["brew:someone/tap/nmap"]),
        ("brew install someone/core/nmap", ["brew:someone/core/nmap"]),
    ],
)
def test_a_formula_is_named_with_its_tap_unless_it_is_core(cmd, expected):
    assert packages(cmd) == expected


# --------------------------------------------------------------------------- must stay silent


@pytest.mark.parametrize(
    "cmd",
    [
        "brew install nmap",
        "brew install restic",
        "brew install homebrew/core/nmap",
        "brew install --cask blender",
        "brew install homebrew/cask/blender",
    ],
)
def test_a_vouched_formula_or_cask_is_not_an_unknown_code_source(cmd):
    got, verdicts = scan(cmd)
    assert verdicts == {"brew:" + cmd.rsplit("/", 1)[-1].split()[-1]: "known_good"}
    assert UNKNOWN not in got and "coverage.unknown_entities" not in got
    assert not {r for r in got if r.startswith(("floor.", "reputation.near_miss"))}


def test_an_official_cask_one_edit_from_a_core_formula_is_not_a_look_alike():
    # `blender` (a cask) is one edit from `bender` (a core formula); both are listed, so it is an exact match
    got, verdicts = scan("brew install --cask blender")
    assert verdicts == {"brew:blender": "known_good"}
    assert "reputation.near_miss_package" not in got and "floor.lookalike_code_source" not in got


def test_reinstalling_a_core_formula_stays_silent():
    # `reinstall` is not read as an install: it names no package, so nothing here depends on the library
    assert scan("brew reinstall tfsec") == (set(), {})


# --------------------------------------------------------------------------- must still ask


@pytest.mark.parametrize(
    "cmd",
    ["brew install someone/tap/tool", "brew install someone/tap/nmap"],
)
def test_a_formula_from_another_tap_is_not_vouched_by_a_core_entry(cmd):
    got, verdicts = scan(cmd)
    assert UNKNOWN in got
    assert verdicts == {packages(cmd)[0]: "unknown"}


def test_a_name_one_edit_from_a_core_formula_is_a_look_alike():
    got, verdicts = scan("brew install resticc")
    assert {"floor.lookalike_code_source", "reputation.near_miss_package"} <= got
    assert verdicts == {"brew:resticc": "unknown"}


def test_a_short_name_one_edit_from_a_core_formula_is_still_unknown():
    # names under five characters are not compared for look-alikes, so `nmapp` is an unknown package
    got, verdicts = scan("brew install nmapp")
    assert UNKNOWN in got
    assert verdicts == {"brew:nmapp": "unknown"}
