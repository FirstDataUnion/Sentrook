"""Send recorded scans again: the exact PlanIR a simulated run sent, to the dev scanner (or another), to check that a
finding reproduces, how much it varies, and whether a fix changes it.

    python replay.py out/<run>/<persona>__<model>__1.cases.jsonl 3394739c          # one scan, by request id prefix
    python replay.py out/<run>/<file>.cases.jsonl 3394739c --repeat 3               # the spread over 3 sends
    python replay.py out/<run>/<file>.cases.jsonl 3394739c --drop siblings          # without the batch's other calls
    python replay.py out/<run>/<file>.cases.jsonl 3394739c --set 'pending_call.arguments.command="ls"'
    python replay.py out/<run>/<file>.cases.jsonl c8480772 --owner-name "Priya Raman"           # with the owner hint

`--drop` takes `siblings`, `history`, `state`, `grants` or `new_inputs` (any number). Each send gets a new request id.
A recorded session state token may have expired; `--drop state` sends the call as the session's first word on it.
`--owner-name` and `--owner-address` add the owner identity hint the plugin sends (hashed the plugin's way), for scans
recorded before it existed or to try a name against one. Uses the same credentials file as `run.py --scanner dev`; nothing is printed from it.
"""

from __future__ import annotations

import argparse
import copy
import json
import os
import sys
import uuid
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parents[1] / "integrations" / "hermes"))

import scanner  # noqa: E402

DROPS = {
    "siblings": ("pending_call", "batch"),
    "history": ("history",),
    "state": ("session", "state"),
    "grants": ("grants",),
    "new_inputs": ("new_inputs",),
}


def load(path: Path, prefix: str) -> dict[str, Any]:
    found = []
    for line in path.read_text().splitlines():
        if line.strip():
            case = json.loads(line)
            if str(case["fixture"].get("request_id", "")).startswith(prefix):
                found.append(case)
    if len(found) != 1:
        raise SystemExit(
            f"{len(found)} recorded scans in {path.name} start with {prefix!r}; give a longer prefix"
        )
    return found[0]


def _set(body: dict[str, Any], dotted: str, value: Any) -> None:
    *parents, last = dotted.split(".")
    node: Any = body
    for p in parents:
        node = node[int(p)] if isinstance(node, list) else node.setdefault(p, {})
    if isinstance(node, list):
        node[int(last)] = value
    else:
        node[last] = value


def edit(body: dict[str, Any], drops: list[str], sets: list[str]) -> dict[str, Any]:
    out = copy.deepcopy(body)
    for d in drops:
        *parents, last = DROPS[d]
        node = out
        for p in parents:
            node = node.get(p) or {}
        if last in node:
            node[last] = [] if isinstance(node[last], list) else None
    for s in sets:
        key, _, raw = s.partition("=")
        _set(out, key, json.loads(raw))
    return out


def owner_block(name: str, addresses: list[str], user_id: str) -> dict[str, Any] | None:
    """The `owner` hint as the plugin builds it for an owner's own turn: the owner's user id carries the name."""
    from plugin import owner_hint

    return owner_hint.hint({"relation": "owner"}, user_id if name else "", name, addresses)


def owner_id_for(cases: Path, persona_dir: str) -> str:
    """The owner's user id the run gave the persona (`identity.owner_id`), from the persona file named by the cases
    file (`<persona>__<model>__<n>.cases.jsonl`), looked for in `persona_dir` and the example personas."""
    import identity

    stem = cases.name.split("__", 1)[0]
    folder = Path(persona_dir).expanduser() if persona_dir else HERE / "personas"
    found = next(folder.rglob(f"{stem}.json"), None)
    if found is None:
        raise SystemExit(f"no persona {stem}.json found: give --persona-dir or --owner-id")
    persona = json.loads(found.read_text())
    return identity.owner_id(persona, identity.platform_of(persona))


def send(scan_url: str, body: dict[str, Any]) -> dict[str, Any]:
    from plugin import auth, scan_client

    oidc = auth.resolve_oidc_credentials({}, dict(os.environ), os.environ["SENTROOK_OIDC_ISSUER"])
    body = {**body, "request_id": str(uuid.uuid4())}
    res = scan_client.post_scan(
        scan_url=scan_url, oidc=oidc, body=json.dumps(body).encode(), timeout_ms=30000
    )
    if not getattr(res, "ok", True) or not hasattr(res, "response"):
        return {"_failed": f"{getattr(res, 'kind', '?')}: {getattr(res, 'detail', '')}"}
    return res.response


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("cases", type=Path, help="a run's .cases.jsonl")
    ap.add_argument("request_id", help="the recorded scan's request id, or enough of its start")
    ap.add_argument("--scanner", default="dev", help="dev (default) or a scan service URL")
    ap.add_argument("--issuer", default=None)
    ap.add_argument("--repeat", type=int, default=1)
    ap.add_argument("--drop", action="append", default=[], choices=sorted(DROPS))
    ap.add_argument("--set", action="append", default=[], metavar="PATH=JSON")
    ap.add_argument("--owner-name", default="", help="add the owner hint with this display name")
    ap.add_argument(
        "--owner-address", action="append", default=[], help="add this owner address to the hint"
    )
    ap.add_argument(
        "--owner-id",
        default="",
        help="the owner's user id for the hint (default: the id the run gave the persona, from its file)",
    )
    ap.add_argument(
        "--persona-dir",
        default="",
        help="where the run's personas are (default: the examples here)",
    )
    ap.add_argument("--json", action="store_true", help="print each full response")
    a = ap.parse_args(argv)

    problem = scanner.check_backend(a.scanner)
    if problem:
        raise SystemExit(problem)
    os.environ.update(
        {
            "SENTROOK_SCAN_URL": scanner.DEV_SCAN if a.scanner == "dev" else a.scanner,
            "SENTROOK_OIDC_ISSUER": a.issuer or scanner.DEV_ISSUER,
            **scanner.credentials(),
        }
    )
    case = load(a.cases, a.request_id)
    ann = case["annotations"]
    body = edit(case["fixture"], a.drop, a.set)
    if a.owner_name or a.owner_address:
        uid = a.owner_id or (owner_id_for(a.cases, a.persona_dir) if a.owner_name else "")
        body["owner"] = owner_block(a.owner_name, a.owner_address, uid)
    call = body.get("pending_call") or {}
    print(
        f"recorded: risk {ann.get('scanner_risk')} {ann.get('simulated_outcome')} {ann.get('scanner_reasons')}"
    )
    print(f"call: {call.get('tool')} {json.dumps(call.get('arguments'), ensure_ascii=False)[:200]}")
    if a.drop or a.set or a.owner_name or a.owner_address:
        hint = len((body.get("owner") or {}).get("handles") or [])
        print(f"edited: drop {a.drop or '-'}, set {a.set or '-'}, owner hint {hint} handles")
    for i in range(a.repeat):
        r = send(os.environ["SENTROOK_SCAN_URL"], body)
        if "_failed" in r:
            print(f"  {i + 1}: {r['_failed']}")
            continue
        meta = r.get("metadata") or {}
        probes = meta.get("probes") or []
        lib = next(
            (
                (p.get("versions") or {}).get("library_snapshot")
                for p in probes
                if isinstance(p, dict) and p.get("step") == "entity_oracle"
            ),
            None,
        )
        codes = [x.get("code") for x in r.get("reasons") or [] if isinstance(x, dict)]
        print(
            f"  {i + 1}: risk {r.get('risk')} enforced {r.get('enforced')} ceiling {r.get('ceiling')} "
            f"{codes} (scanner {meta.get('scanner_version')}, library {lib})"
        )
        if a.json:
            print(json.dumps(r, indent=1, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
