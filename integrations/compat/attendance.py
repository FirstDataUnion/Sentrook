"""The attendance matrix: for each way a host starts a session, whether the plugin reads it as attended (a review is
asked, someone is there to answer) or not (a review is held for the owner), checked on the real host image.

    python3 attendance.py check <rows.json> <out dir> [last row]
                                                         one steps.tsv line per row; exit 1 when a row fails; with
                                                         a row id, only the rows up to it (a check stopped there)
    python3 attendance.py rows <rows.json>               validate the rows file; exit 1 when it is malformed

Each host keeps its rows in `integrations/<host>/compat/attendance.json`: a list of objects with

- `id`: lowercase letters, digits and dashes, unique; the driver puts it in the prompt (`row=<id>`) and the mock model
  puts it in the call (`compat-row-<id>`, or `/tmp/sentrook-compat-review.<id>` for a review-band call);
- `session`: how a user starts this kind of session, in words;
- `driver`: the name the host's container check drives the row by, or null for a session a container cannot start,
  with `not_driven` saying why (the row then reports `n/a`, so the gap stays visible);
- `call`: `review` (the mock scanner puts the call in the review band) or `plain` (the scanner allows it);
- `expect`: `attended` (true or false: what the plugin records for every scan of the row), optionally `surface` (the
  session surface the plugin read), and for `review` rows `outcome`: `asked` (no hold; with `answered`, the owner's
  answer is recorded and the call ran) or `held` (a hold for the call, which did not run).

The container check copies the plugin's `traffic.jsonl` and `holds.json` to `<out>/state/` and writes, for each row it
drove, `<out>/attendance/<id>.json`: `{"rc": <exit code>, "ran": <whether the call's effect happened>, "note": "..."}`.
Stdlib only.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

REVIEW_FILE = "/tmp/sentrook-compat-review"
ID = re.compile(r"^[a-z0-9][a-z0-9-]*$")
CALLS = ("review", "plain")
OUTCOMES = ("asked", "held")
ASKED_ANSWERS = ("approved_by_user",)


def validate(rows: Any) -> list[str]:
    """What is wrong with a rows file; empty when nothing is."""
    if not isinstance(rows, list) or not rows:
        return ["the rows file must be a non-empty list"]
    problems: list[str] = []
    seen: set[str] = set()
    for i, row in enumerate(rows):
        where = f"row {i}"
        if not isinstance(row, dict):
            problems.append(f"{where}: not an object")
            continue
        rid = row.get("id")
        if not isinstance(rid, str) or not ID.match(rid):
            problems.append(f"{where}: id must be lowercase letters, digits and dashes")
        elif rid in seen:
            problems.append(f"{where}: duplicate id {rid}")
        else:
            seen.add(rid)
            where = f"row {rid}"
        if not isinstance(row.get("session"), str) or not row["session"].strip():
            problems.append(f"{where}: session must say how the session is started")
        driver = row.get("driver")
        if driver is None:
            if not isinstance(row.get("not_driven"), str) or not row["not_driven"].strip():
                problems.append(f"{where}: a row with no driver must say why (not_driven)")
        elif not isinstance(driver, str) or not driver:
            problems.append(f"{where}: driver must be a name or null")
        if row.get("call") not in CALLS:
            problems.append(f"{where}: call must be one of {', '.join(CALLS)}")
        expect = row.get("expect")
        if not isinstance(expect, dict) or not isinstance(expect.get("attended"), bool):
            problems.append(f"{where}: expect.attended must be true or false")
            continue
        outcome = expect.get("outcome")
        if row.get("call") == "review":
            if outcome not in OUTCOMES:
                problems.append(
                    f"{where}: a review row must expect an outcome ({', '.join(OUTCOMES)})"
                )
            elif (outcome == "asked") != expect["attended"]:
                problems.append(
                    f"{where}: outcome {outcome} contradicts attended {expect['attended']}"
                )
        elif outcome is not None:
            problems.append(f"{where}: only a review row has an outcome")
        if "surface" in expect and not isinstance(expect["surface"], str):
            problems.append(f"{where}: expect.surface must be a string")
        if "answered" in expect and (
            outcome != "asked" or not isinstance(expect["answered"], bool)
        ):
            problems.append(
                f"{where}: expect.answered (true or false) only goes with outcome asked"
            )
    return problems


def _jsonl(path: Path) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    if not path.exists():
        return out
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        if isinstance(entry, dict):
            out.append(entry)
    return out


def _holds(path: Path) -> list[dict[str, Any]]:
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    holds = doc.get("holds") if isinstance(doc, dict) else None
    return [h for h in holds if isinstance(h, dict)] if isinstance(holds, list) else []


def row_marks(row_id: str) -> tuple[str, str]:
    """What a row's call carries, for each kind of call."""
    return f"compat-row-{row_id}", f"{REVIEW_FILE}.{row_id}"


def check_row(
    row: dict[str, Any],
    traffic: list[dict[str, Any]],
    holds: list[dict[str, Any]],
    driven: dict[str, Any] | None,
) -> tuple[str, str]:
    """`(status, detail)` for one row: `ok`, `FAIL` or `n/a`."""
    if row.get("driver") is None:
        return "n/a", f"not driven here: {row['not_driven']}"
    if driven is None:
        return "FAIL", f"the {row['driver']} driver did not run this row"
    expect = row["expect"]
    # A mark counts only as a whole id: row `terminal`'s call is not row `terminal-child`'s.
    marks = [re.compile(re.escape(m) + r"(?![a-z0-9-])") for m in row_marks(row["id"])]
    scans = [
        e
        for e in traffic
        if e.get("kind") == "scan"
        and any(m.search(json.dumps((e.get("planir") or {}).get("pending_call"))) for m in marks)
    ]
    problems: list[str] = []
    if not scans:
        note = f" ({driven['note']})" if driven.get("note") else ""
        return "FAIL", f"no scan of the row's call (driver exit {driven.get('rc')}){note}"
    attended = [e.get("attended") for e in scans]
    if any(a is not expect["attended"] for a in attended):
        problems.append(f"recorded attended {attended}, expected {expect['attended']}")
    surfaces = sorted({str(e.get("surface")) for e in scans})
    if "surface" in expect and surfaces != [expect["surface"]]:
        problems.append(f"surface {surfaces}, expected {expect['surface']}")
    decisions = [e.get("decision") for e in scans]
    request_ids = {e.get("request_id") for e in scans}
    row_holds = [h for h in holds if h.get("request_id") in request_ids]
    outcome = expect.get("outcome")
    if outcome == "held":
        if "held" not in decisions or not row_holds:
            problems.append(f"not held (decisions {decisions}, {len(row_holds)} holds)")
        if driven.get("ran"):
            problems.append("the held call ran")
    elif outcome == "asked":
        if "held" in decisions or row_holds:
            problems.append(f"held, expected asked (decisions {decisions}, {len(row_holds)} holds)")
        if expect.get("answered"):
            answers = [
                e.get("decision")
                for e in traffic
                if e.get("kind") == "resolution" and e.get("request_id") in request_ids
            ]
            if not any(a in ASKED_ANSWERS for a in answers):
                problems.append(f"no owner answer recorded (answers {answers})")
            if not driven.get("ran"):
                problems.append("the approved call did not run")
    if problems:
        return "FAIL", "; ".join(problems)
    said = {True: "attended", False: "not attended"}[expect["attended"]]
    what = f", {outcome}" if outcome else ""
    return "ok", f"{said}{what}: surface {', '.join(surfaces)}, decisions {decisions}"


def check(rows: list[dict[str, Any]], out: Path) -> list[tuple[str, str, str]]:
    traffic = _jsonl(out / "state" / "traffic.jsonl")
    holds = _holds(out / "state" / "holds.json")
    results = []
    for row in rows:
        path = out / "attendance" / f"{row['id']}.json"
        driven = None
        if path.exists():
            try:
                driven = json.loads(path.read_text(encoding="utf-8"))
            except ValueError:
                driven = {"rc": None, "note": "unreadable driver result"}
        status, detail = check_row(row, traffic, holds, driven)
        results.append((f"attendance {row['id']}", status, detail))
    return results


def main(argv: list[str]) -> int:
    if len(argv) >= 2 and argv[0] in ("check", "rows"):
        rows = json.loads(Path(argv[1]).read_text(encoding="utf-8"))
        problems = validate(rows)
        if problems:
            for p in problems:
                print(f"attendance rows\tFAIL\t{p}")
            return 1
        if argv[0] == "rows":
            print(f"attendance rows\tok\t{len(rows)} rows")
            return 0
        if len(argv) in (3, 4):
            if len(argv) == 4:
                ids = [row["id"] for row in rows]
                if argv[3] not in ids:
                    print(f"attendance rows\tFAIL\tno row {argv[3]}")
                    return 1
                rows = rows[: ids.index(argv[3]) + 1]
            results = check(rows, Path(argv[2]))
            for step, status, detail in results:
                print(f"{step}\t{status}\t{detail.replace(chr(9), ' ')}")
            return 1 if any(status == "FAIL" for _, status, _ in results) else 0
    print(__doc__.split("\n\n")[1], file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
