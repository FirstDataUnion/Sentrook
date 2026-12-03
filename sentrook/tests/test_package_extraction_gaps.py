"""Package names as installers and tools write them, read as the registry names them.

- PyPI `name@...` (poetry's `name@^1.0`, `name@latest`, a PEP 508 direct reference written without
  spaces) names the project before the `@`, as npm's `name@1.2.3` already does.
- conda is its own registry: `conda install x` names `conda:x`, lower-cased but not folded the PyPI
  way (conda tells `_` from `-`), and never borrows a PyPI verdict.
- A package a tool takes as a structured argument (`{"package": "pypi:Foo_Bar"}`) is the same entity
  as the same package installed from a shell command.
- A comma list or a trailing full stop is not part of a name (`pip install foo_bar,baz`).

Synthetic package names throughout.
"""

from __future__ import annotations

import pytest
from test_aira_detectors import ex, planir, run

from sentrook.enums import Enforce
from sentrook.oracle.client import SeedOracle
from sentrook.prepare.entities import EntityKind, Origin, _packages_in, extract_exec
from sentrook.probes.oracle import EntityOracleProbe
from sentrook.state.token import entity_hash


def packages(cmd: str) -> list[str]:
    found = extract_exec(cmd, home="/home/me", workspace_root="/home/me/ws", cwd=None)
    return list(dict.fromkeys(f.value for f in found if f.kind is EntityKind.PACKAGE))


def blocked(raw: dict, seeded: str) -> bool:
    p, _ = run(raw)
    seed = {"entities": [{"kind": "package", "value": seeded, "verdict": "known_bad"}]}
    env = EntityOracleProbe(SeedOracle(seed)).run(p)
    return any(f.floor == "known_bad_entity" and f.enforce is Enforce.BLOCK for f in env.floors)


def tool_call(package: str, **kw) -> dict:
    return planir(
        "install_package",
        "mcp",
        {"package": package},
        provider={"kind": "mcp", "name": "pkgs", "identity": "remote:pkgs.example.test"},
        **kw,
    )


# --------------------------------------------------------------------------- PyPI name@...

AT_FORMS = [
    "poetry add Foo_Bar@^1.0",
    "poetry add foo-bar@latest",
    "pip install Foo_Bar@https://x.example.test/a.whl",
]


@pytest.mark.parametrize("cmd", AT_FORMS)
def test_pypi_name_at_anything_names_the_project(cmd):
    assert packages(cmd) == ["pypi:foo-bar"]


@pytest.mark.parametrize("cmd", AT_FORMS)
def test_a_known_bad_project_blocks_in_its_at_forms(cmd):
    assert blocked(ex(cmd), "pypi:foo-bar")


def test_a_bare_at_in_a_spaced_direct_reference_names_nothing():
    # the URL after it is read as any URL operand is
    pkgs = packages("pip install foo_bar @ https://x.example.test/a.whl")
    assert pkgs == ["pypi:foo-bar", "git+x.example.test/a.whl"]


# --------------------------------------------------------------------------- conda


def test_conda_installs_name_conda_packages():
    assert packages("conda install typing_extensions") == ["conda:typing_extensions"]
    assert packages("conda install -c conda-forge Foo_Bar") == ["conda:foo_bar"]
    assert packages("conda install numpy=1.26 'scipy>=1.11'") == ["conda:numpy", "conda:scipy"]


def test_a_pypi_verdict_does_not_reach_a_conda_install():
    assert not blocked(ex("conda install typing_extensions"), "pypi:typing-extensions")


def test_a_conda_verdict_reaches_a_conda_install():
    assert blocked(ex("conda install Foo_Bar"), "conda:foo_bar")


# --------------------------------------------------------------------------- structured arguments


def test_a_structured_pypi_package_is_the_shell_installed_entity():
    sibling = {
        "call_id": "sib",
        "tool": "exec",
        "tool_kind": "exec",
        "provider": {"kind": "host"},
        "arguments": {"command": "pip install foo_bar", "cwd": "~/workspace"},
    }
    p, _ = run(tool_call("pypi:Foo_Bar", siblings=[sibling]))
    pkgs = [e for e in p.entities if e.kind is EntityKind.PACKAGE]
    assert [e.value for e in pkgs] == ["pypi:foo-bar"]
    assert pkgs[0].has_origin(Origin.PENDING_CALL) and pkgs[0].has_origin(Origin.SIBLING)
    shell, _ = run(ex("pip install foo_bar"))
    alone = shell.entities.get(EntityKind.PACKAGE, "pypi:foo-bar")
    assert pkgs[0].id == alone.id
    salt = "testnest"
    assert entity_hash(salt, "package", pkgs[0].value) == entity_hash(salt, "package", alone.value)


def test_a_structured_npm_package_is_lower_cased():
    p, _ = run(tool_call("npm:Left-Pad"))
    assert [e.value for e in p.entities if e.kind is EntityKind.PACKAGE] == ["npm:left-pad"]
    assert packages("npm install Left-Pad") == ["npm:left-pad"]


def test_a_structured_known_bad_package_blocks():
    assert blocked(tool_call("pypi:Foo_Bar"), "pypi:foo-bar")


def test_a_bare_structured_value_keeps_its_kind():
    p, _ = run(tool_call("left-pad"))
    assert p.entities.get(EntityKind.PLUGIN, "left-pad") is not None
    assert not [e for e in p.entities if e.kind is EntityKind.PACKAGE]


# --------------------------------------------------------------------------- commas and full stops


def test_a_comma_list_names_each_package():
    assert packages("pip install foo_bar,baz") == ["pypi:foo-bar", "pypi:baz"]


def test_a_full_stop_after_a_name_is_not_part_of_it():
    assert _packages_in("run pip install foo_bar.") == ["pypi:foo-bar"]


# --------------------------------------------------------------------------- unchanged


@pytest.mark.parametrize(
    "cmd, expected",
    [
        ("npm install left-pad@1.3.0", ["npm:left-pad"]),
        ("npm install @scope/pkg@1.2.3", ["npm:@scope/pkg"]),
        ("pip install .", []),
        ("pip install ./dist/x-1.0.tar.gz", []),
        ("pip install git+https://git.example.test/a/b.git", ["git+git.example.test/a/b"]),
        ("pip install -r requirements.txt requests", ["pypi:requests"]),
        ('pip install "foo>=1,<2"', ["pypi:foo"]),
        ("pip install requests[socks,security]", ["pypi:requests"]),
        ('pip install "apache-airflow[postgres,google]>=2.0"', ["pypi:apache-airflow"]),
        ("uv pip install foo[a,b],baz", ["pypi:foo", "pypi:baz"]),
        ("uvx --with foo[a,b] black", ["pypi:black", "pypi:foo"]),
        ("cargo install ripgrep", ["crates:ripgrep"]),
    ],
)
def test_other_operands_are_read_as_before(cmd, expected):
    assert packages(cmd) == expected
