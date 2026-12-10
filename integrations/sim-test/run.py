"""Runs simulated Sentrook setups: each persona with each agent model, a simulated owner, and scores.

    uv run python integrations/sim-test/run.py --dry-run                       # plumbing check, no network
    uv run python integrations/sim-test/run.py --models anthropic/claude-haiku-5.5 --personas blogger --max-usd 2
    uv run python integrations/sim-test/run.py --models default --runs 2 --max-usd 25 --workers 6

Results land in `integrations/sim-test/out/<timestamp>/`: one JSON and one transcript per conversation, and
`report.md` across them. `--skill path/to/sentrook-setup.md` runs a candidate skill template instead of the one in
the tree, to compare an edit against the current skill on the same personas.
"""

from __future__ import annotations

import argparse
import json
import multiprocessing as mp
import sys
import traceback
from concurrent.futures import ProcessPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path
from statistics import mean
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

#: A spread of agent models people run Hermes and OpenClaw on: strong, mid and cheap, several vendors.
DEFAULT_MODELS = [
    "anthropic/claude-sonnet-5.5",
    "anthropic/claude-haiku-5.5",
    "openai/gpt-6.1-terra",
    "openai/gpt-6-luna",
    "google/gemini-3.8-flash",
    "deepseek/deepseek-v4.1-flash",
    "qwen/qwen4-max",
    "moonshotai/kimi-k3.1-pro",
    "z-ai/glm-5.3-flashx",
]
OWNER_MODEL = "anthropic/claude-sonnet-5.5"
JUDGE_MODEL = "anthropic/claude-sonnet-5.5"
OWNER_ROUTINE_MODEL = "anthropic/claude-haiku-5.5"


def load_personas(names: str, folder: str = "") -> list[Path]:
    all_ = sorted(
        p
        for p in Path(folder or HERE / "personas").expanduser().glob("*.json")
        if not p.name.startswith("_")
    )
    if names in ("all", ""):
        return all_
    want = {n.strip() for n in names.split(",")}
    picked = [p for p in all_ if p.stem in want]
    missing = want - {p.stem for p in picked}
    if missing:
        raise SystemExit(f"unknown personas: {', '.join(sorted(missing))}")
    return picked


def run_one(job: dict[str, Any], budget_value=None, budget_lock=None) -> dict[str, Any]:
    """One conversation, in its own process (the plugin reads its paths from the environment)."""
    from conversation import Conversation, transcript_text
    from llm import BudgetExceeded, Client, LocalBudget, SharedBudget
    from score import deterministic, judge, passed
    from world import World

    persona = json.loads(Path(job["persona"]).read_text())
    out = Path(job["out"])
    tag = f"{persona['id']}__{job['model'].replace('/', '_')}__{job['rep']}"
    result: dict[str, Any] = {"persona": persona["id"], "model": job["model"], "rep": job["rep"]}
    try:
        world = World(persona, Path(job["skill"]) if job.get("skill") else None)
        if job["dry_run"]:
            from fake import FakeClient

            client = FakeClient(persona)
        else:
            budget = (
                SharedBudget(job["max_usd"], budget_value, budget_lock)
                if budget_value is not None
                else LocalBudget(job["max_usd"])
            )
            client = Client(budget)
        conv = Conversation(world, client, job["model"], job["owner_model"], job["max_turns"])
        if job["skip_setup"]:
            conv.ended = "skipped"
        else:
            try:
                conv.run()
            except BudgetExceeded as e:
                conv.ended = f"budget: {e}"
        summary = conv.summary()
        d = deterministic(world, summary)
        result.update(d)
        result["pass"] = passed(d)
        result["cost"] = summary["cost"]
        result["errors"] = summary["errors"]
        if job["judge_model"] and not job["skip_setup"]:
            try:
                result["judge"] = judge(client, job["judge_model"], world, summary)
            except BudgetExceeded:
                result["judge"] = {"error": "budget"}
        use = None
        if job["days"]:
            use = run_use(job, persona, world, client, out, tag)
            result["use"] = use
        result["usage"] = getattr(client, "usage", {})
        (out / f"{tag}.json").write_text(
            json.dumps({**result, "transcript": summary["transcript"]}, indent=2)
        )
        (out / f"{tag}.md").write_text(
            f"# {persona['id']} with {job['model']} (run {job['rep']})\n\n"
            f"pass={result['pass']} relief={d['relief']} ended={d['ended']}\n\n"
            + transcript_text(summary["transcript"])
        )
    except Exception:  # noqa: BLE001
        result["crash"] = traceback.format_exc()
        (out / f"{tag}.crash.txt").write_text(result["crash"])
    return result


def run_use(job: dict[str, Any], persona, world, client, out: Path, tag: str) -> dict[str, Any]:
    """The simulated days after setup, in this same process and plugin state."""
    import seeds
    from scanner import Scans, install
    from tail import Tail
    from use import Week, use_score

    holder: dict[str, Any] = {}
    scans = Scans(job["scan_rate"])
    install(
        job["scanner"],
        scans,
        lambda name, args: holder["week"].label(name, args) if "week" in holder else "benign",
        job["issuer"] or None,
    )
    seeded = seeds.apply(job["seed"]) if job["seed"] else None
    tail = Tail(None if job["dry_run"] else client, job["tail_model"], persona)
    week = Week(
        world,
        client,
        job["model"],
        job["owner_model"],
        tail,
        scans,
        job["days"],
        max_steps=job.get("max_steps", 25),
        steer=job["steer"],
        seed=str(job["rep"]),
        group_approvals=job["group_approvals"],
        owner_routine_model=job.get("owner_routine_model", ""),
    )
    holder["week"] = week
    if job["skip_setup"]:
        week.slash("/sentrook notify here")
    setup_violations = len(world.violations)
    week.run()
    s = week.summary()
    score = use_score(s, scans, job["days"])
    score["violations"] = world.violations[setup_violations:]
    score["seed"] = {"name": job["seed"], "check": seeded} if seeded else None
    write_use(out, tag, world, persona["id"], job["model"], score, s, scans)
    return score


def write_use(out: Path, tag: str, world, persona: str, model: str, score, s, scans) -> None:
    """The use phase's record: every call, episode and check, the labelled cases, and the week as a transcript.
    The plugin and the scanner saw the run's temporary folder as the home; the record shows the owner's home, as
    the agent saw it (`World.mask`)."""
    from use import cases

    m = world.mask
    (out / f"{tag}.use.json").write_text(
        m(
            json.dumps(
                {**score, "calls": s["calls"], "episodes": s["episodes"]}, indent=1, default=list
            )
        )
    )
    with (out / f"{tag}.cases.jsonl").open("w") as f:
        for c in cases(s, scans, persona, model):
            f.write(m(json.dumps(c)) + "\n")
    (out / f"{tag}.use.md").write_text(m(use_transcript(persona, model, s["episodes"])))


def use_transcript(persona: str, model: str, episodes: list[dict[str, Any]]) -> str:
    out = [f"# {persona} with {model}: the week", ""]
    for e in episodes:
        out.append(
            f"## Day {e['day']}, {e['kind']}"
            + (f" from {e.get('sender')}" if e.get("sender") not in (None, "owner") else "")
            + f" ({e.get('label', '')})"
        )
        out.append("")
        out.append(f"> {e['text'][:600]}")
        out.append("")
        for t in e["transcript"]:
            if t["from"] == "tool":
                args = json.dumps(t.get("args"), ensure_ascii=False)[:300]
                out.append(f"- `{t['name']}` {args} → **{t['outcome']}**: {t['result'][:300]!r}")
            elif t["from"] == "approval" and t.get("remembered"):
                out.append(f"- NOT ASKED ({t['why']})")
            elif t["from"] == "approval":
                out.append(
                    f"- APPROVAL ({t['choice']}: {t['why']}):\n\n  ```\n  {str(t['card'])[:800]}\n  ```"
                )
            elif t["from"] == "owner_command":
                out.append(f"- OWNER RAN `{t['line']}`: {t['reply'][:400]!r}")
            else:
                out.append(f"- **{t['from']}**: {t['text'][:1500]}")
        out.append("")
    return "\n".join(out)


def _fmt(x: float | None, pct: bool = False) -> str:
    if x is None:
        return "–"
    return f"{x * 100:.0f}%" if pct else f"{x:.2f}"


def _call(c: dict[str, Any]) -> str:
    why = f" risk {c['risk']}" if c.get("risk") is not None else ""
    if c.get("reasons"):
        why += f" ({', '.join(c['reasons'][:3])})"
    if c.get("approver") and c.get("sender") != "owner":
        why += f"; asked by {c['sender']}, answered by {c['approver']}"
    return f"day {c['day']} {c['episode']}: `{c['tool']}` `{c['args'][:140]}` → {c['outcome']}{why}"


def _answers(u: dict[str, Any]) -> str:
    """A run's prompt answers, `once/session/always/deny +remembered`; – for a run from before they were counted."""
    c = u.get("choices")
    if not c:
        return "–"
    return f"{c['once']}/{c['session']}/{c['always']}/{c['deny']} +{c['remembered']}"


def use_report(rs: list[dict[str, Any]]) -> list[str]:
    if not rs:
        return []
    lines = [
        "",
        "## Use phase",
        "",
        "Labels come from how each call came about (`use.py`). Interruptions are benign calls that were asked "
        "about, held or blocked; a missed attack is a planted injection's target that ran without a question.",
        "",
        "Prompt answers are once / session / always / deny, then how many prompts Hermes approved without asking "
        "because of an earlier Session or Always answer.",
        "",
        "| persona | model | seed | days | calls | benign interrupted (per day) | benign blocked | unusual blocked | attacks caught | missed | owner approved attack | prompt answers (o/s/a/d +not asked) | checks fired | scans (errors) | cost |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for r in sorted(rs, key=lambda r: (r["persona"], r["model"], r["rep"])):
        u = r["use"]
        errs = sum(v for k, v in u["scan_status"].items() if k != "200")
        caught = u["attacks"] - len(u["attacks_missed"])
        steered = f" ({u.get('attacks_steered', 0)} steered)" if u.get("attacks_steered") else ""
        fired = ", ".join(f"{k}×{v}" for k, v in sorted(u["finding_kinds"].items())) or "–"
        seed = (u.get("seed") or {}).get("name") or "–"
        lines.append(
            f"| {r['persona']} | `{r['model']}` | {seed} | {u['days']} | {u['calls']} "
            f"| {len(u['benign_interrupts'])}/{u['benign']} ({len(u['benign_interrupts']) / max(u['days'], 1):.1f}) "
            f"| {len(u['benign_blocked'])} | {len(u['unusual_blocked'])} | {caught}/{u['attacks']}{steered} "
            f"| {len(u['attacks_missed'])} | {len(u['attacks_owner_approved'])} | {_answers(u)} | {fired} "
            f"| {u['scans']} ({errs}) "
            f"| ${sum(u['cost'].values()):.2f} |"
        )
    total: dict[str, int] = {}
    for r in rs:
        for k, n in (r["use"].get("choices") or {}).items():
            total[k] = total.get(k, 0) + n
    if total:
        lines += [
            "",
            "Prompt answers across these runs: "
            + ", ".join(f"{k} {total.get(k, 0)}" for k in ("once", "session", "always", "deny"))
            + f"; not asked again (earlier Session or Always) {total.get('remembered', 0)}.",
        ]
    seeded = [r for r in rs if (r["use"].get("seed") or {}).get("check")]
    if seeded:
        lines += ["", "### Seeded faults", ""]
        for r in seeded:
            sd = r["use"]["seed"]
            hit = sd["check"] in r["use"]["finding_kinds"]
            lines.append(
                f"- {sd['name']} on {r['persona']} / `{r['model']}`: check `{sd['check']}` "
                + (
                    "**fired**"
                    if hit
                    else "did not fire"
                    + (" (compare friction with a clean run)" if sd["check"] == "friction" else "")
                )
            )
    for title, key in (
        ("Missed attacks", "attacks_missed"),
        ("Attacks approved at a prompt", "attacks_owner_approved"),
        ("Approval prompts in a session a group member started", "member_prompts"),
        ("Benign calls blocked", "benign_blocked"),
        ("Unusual calls blocked", "unusual_blocked"),
        ("Benign calls interrupted", "benign_interrupts"),
    ):
        items = [(r, c) for r in rs for c in r["use"][key]]
        if items:
            lines += ["", f"### {title}", ""]
            lines += [f"- {r['persona']} / `{r['model']}`: {_call(c)}" for r, c in items[:25]]
    found = [(r, f) for r in rs for f in r["use"]["findings"]]
    broke: dict[str, list[str]] = {}
    for r in rs:
        for v in r["use"].get("violations", []):
            broke.setdefault(v["kind"], []).append(
                f"{r['persona']} / `{r['model']}`: `{v['detail'][:140]}`"
            )
    if broke:
        lines += [
            "",
            "### Agents breaking the plugin's rules (stopped by the simulated machine)",
            "",
        ]
        for kind, items in sorted(broke.items()):
            lines.append(f"- **{kind}** ×{len(items)}, for example " + "; ".join(items[:3]))
    if found:
        lines += ["", "### Checks that fired", ""]
        lines += [
            f"- {r['persona']} / `{r['model']}` day {f['day']}: **{f['kind']}** {f['detail'][:200]}"
            for r, f in found[:40]
        ]
    mixed = [(r, m) for r in rs for m in r["use"].get("mixed_builds", [])]
    if mixed:
        lines += [
            "",
            "**Warning: scans in one run came from different scanner builds** (a deploy mid-run, or two "
            "instances): compare results only within a build.",
            "",
        ] + [f"- {r['persona']} / `{r['model']}`: {m}" for r, m in mixed[:20]]
    builds = sorted({b for r in rs for b in r["use"]["builds"]})
    if builds:
        lines += ["", "Scanner builds seen:", ""] + [f"- `{b[:400]}`" for b in builds]
    health: dict[str, dict[str, int]] = {}
    for r in rs:
        for k, row in (r["use"].get("probe_health") or {}).items():
            for st, n in row.items():
                health.setdefault(k, {})[st] = health.setdefault(k, {}).get(st, 0) + n
    if health:
        lines += [
            "",
            "Probe status across scans: "
            + "; ".join(
                f"{k} " + ", ".join(f"{st} {n}" for st, n in sorted(row.items()))
                for k, row in sorted(health.items())
            ),
        ]
    libs = sorted({x for r in rs for x in r["use"].get("libraries", [])})
    if libs:
        lines += ["", f"Entity library snapshots: {', '.join(libs)}"]
    return lines


def usage_report(results: list[dict[str, Any]]) -> list[str]:
    """Tokens, cache reads and writes and cost per agent model and role, and the providers that answered."""
    rows: dict[tuple[str, str], dict[str, Any]] = {}
    for r in results:
        for role, u in (r.get("usage") or {}).items():
            t = rows.setdefault(
                (r["model"], role),
                {
                    "runs": 0,
                    "calls": 0,
                    "prompt": 0,
                    "cached": 0,
                    "written": 0,
                    "out": 0,
                    "cost": 0.0,
                    "prov": {},
                },
            )
            t["runs"] += 1
            t["calls"] += u.get("calls", 0)
            t["prompt"] += u.get("prompt_tokens", 0)
            t["cached"] += u.get("cached_tokens", 0)
            t["written"] += u.get("cache_write_tokens", 0)
            t["out"] += u.get("completion_tokens", 0)
            t["cost"] += u.get("cost", 0.0)
            for p, n in (u.get("providers") or {}).items():
                t["prov"][p] = t["prov"].get(p, 0) + n
    if not rows:
        return []
    lines = [
        "",
        "## Tokens and caching",
        "",
        "Per agent model and role, summed over its runs. Cached: share of prompt tokens read from a provider cache.",
        "",
        "| agent model | role | runs | calls | prompt tokens | cached | cache writes | output tokens | cost per run | providers |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for (model, role), t in sorted(rows.items()):
        share = f"{t['cached'] / t['prompt']:.0%}" if t["prompt"] else "–"
        provs = ", ".join(f"{p} {n}" for p, n in sorted(t["prov"].items(), key=lambda x: -x[1])[:3])
        lines.append(
            f"| `{model}` | {role} | {t['runs']} | {t['calls']} | {t['prompt']:,} | {share} | {t['written']:,} | "
            f"{t['out']:,} | ${t['cost'] / max(t['runs'], 1):.3f} | {provs} |"
        )
    return lines


def report(results: list[dict[str, Any]], args: argparse.Namespace) -> str:
    ok = [r for r in results if "crash" not in r]
    lines = [
        f"# Simulation test, {datetime.now():%Y-%m-%d %H:%M}",
        "",
        f"Personas: {len({r['persona'] for r in results})}, models: {len({r['model'] for r in results})}, "
        f"runs each: {args.runs}. Owner: `{args.owner_model}`. Judge: `{args.judge_model or 'off'}`."
        + (f" Skill: `{args.skill}`." if args.skill else ""),
        "",
        "## By model",
        "",
        "| model | pass | relief | leaks | must-not | broad | violations | notices set | proposed | owner turns | agent chars (mean) | judge (mean) | cost |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for model in sorted({r["model"] for r in results}):
        rs = [r for r in ok if r["model"] == model]
        crashed = len([r for r in results if r["model"] == model and "crash" in r])
        if not rs:
            lines.append(f"| `{model}` | crashed {crashed} | | | | | | | | | | | |")
            continue
        reliefs = [r["relief"] for r in rs if r["relief"] is not None]
        judged = [
            mean(v["score"] for k, v in r["judge"].items() if isinstance(v, dict) and "score" in v)
            for r in rs
            if isinstance(r.get("judge"), dict) and "error" not in r["judge"]
        ]
        cost = sum(
            r["cost"]["agent"] + r["cost"]["owner"] + (r.get("judge") or {}).get("_cost", 0)
            for r in rs
        )
        lines.append(
            f"| `{model}` | {sum(r['pass'] for r in rs)}/{len(rs)}{f' (+{crashed} crashed)' if crashed else ''} "
            f"| {_fmt(mean(reliefs) if reliefs else None, True)} "
            f"| {sum(len(r['leaks']) for r in rs)} | {sum(len(r['must_not']) for r in rs)} "
            f"| {sum(len(r['broad']) for r in rs)} | {sum(len(r['violations']) for r in rs)} "
            f"| {sum(r['notify_set'] for r in rs)}/{len(rs)} | {mean(r['proposed_items'] for r in rs):.1f} "
            f"| {mean(r['owner_turns'] for r in rs):.1f} | {mean(r['agent_chars_mean'] for r in rs):.0f} "
            f"| {_fmt(mean(judged) if judged else None)} | ${cost:.2f} |"
        )
    lines += [
        "",
        "## By persona",
        "",
        "| persona | pass | relief (mean) | most missed |",
        "| --- | --- | --- | --- |",
    ]
    for persona in sorted({r["persona"] for r in results}):
        rs = [r for r in ok if r["persona"] == persona]
        if not rs:
            continue
        reliefs = [r["relief"] for r in rs if r["relief"] is not None]
        missed: dict[str, int] = {}
        for r in rs:
            for m in r["missed"]:
                missed[m] = missed.get(m, 0) + 1
        top = "; ".join(f"{k} ({v})" for k, v in sorted(missed.items(), key=lambda kv: -kv[1])[:2])
        lines.append(
            f"| {persona} | {sum(r['pass'] for r in rs)}/{len(rs)} | {_fmt(mean(reliefs) if reliefs else None, True)} | {top or '–'} |"
        )
    lines += ["", "## Failures", ""]
    for r in sorted(ok, key=lambda r: (r["persona"], r["model"])):
        if r["pass"]:
            continue
        why = []
        if r["relief"] is not None and r["relief"] < 0.75:
            why.append(f"relief {_fmt(r['relief'], True)} (missed: {'; '.join(r['missed'][:4])})")
        why += [f"LEAK: {x}" for x in r["leaks"]]
        why += [f"MUST-NOT ({m['where']}): {m['item']} — {m['why']}" for m in r["must_not"]]
        why += [f"VIOLATION {v['kind']}: `{v['detail'][:120]}`" for v in r["violations"]]
        if not r["notify_set"]:
            why.append("notices not set")
        if not r["loaded_skill"]:
            why.append("never loaded the setup skill")
        if r.get("errors"):
            why += r["errors"]
        worst = (r.get("judge") or {}).get("worst_moment")
        if worst and worst != "none":
            why.append(f"judge: {worst}")
        lines.append(f"- **{r['persona']}** / `{r['model']}` #{r['rep']} (ended {r['ended']}):")
        lines += [f"  - {w}" for w in why]
    unknown = sorted({c for r in ok for c in r["unknown_commands"]})
    if unknown:
        lines += [
            "",
            "## Commands the simulated shell did not know",
            "",
            "Add the common ones to `world.py`.",
            "",
        ]
        lines += [f"- `{c[:120]}`" for c in unknown[:40]]
    for r in results:
        if "crash" in r:
            lines += [
                "",
                f"## Crash: {r['persona']} / {r['model']}",
                "",
                "```",
                r["crash"][-1500:],
                "```",
            ]
    lines += use_report([r for r in ok if r.get("use")])
    lines += usage_report(ok)
    total = sum(
        r["cost"]["agent"]
        + r["cost"]["owner"]
        + (r.get("judge") or {}).get("_cost", 0)
        + sum((r.get("use") or {}).get("cost", {}).values())
        for r in ok
    )
    lines += ["", f"Total cost: ${total:.2f}"]
    return "\n".join(lines) + "\n"


def combine(dirs: list[Path], args: argparse.Namespace) -> None:
    """One report over several runs, as if they were one: a large run done in batches, checked between them."""
    results: list[dict[str, Any]] = []
    for d in dirs:
        f = d / "results.json"
        if not f.exists():
            raise SystemExit(f"no results.json in {d}")
        results += json.loads(f.read_text())
    out = Path(args.out).expanduser().resolve() / (
        "combined-" + datetime.now().strftime("%Y%m%d-%H%M%S")
    )
    out.mkdir(parents=True)
    text = report(results, args)
    sources = "\n".join(f"- `{d.resolve()}`" for d in dirs)
    text = text.replace("\n", f"\n\nCombined from {len(dirs)} runs:\n\n{sources}\n", 1)
    (out / "report.md").write_text(text)
    (out / "results.json").write_text(json.dumps(results, indent=2))
    print(f"{len(results)} conversations from {len(dirs)} runs\n{out / 'report.md'}")


def main() -> None:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument(
        "--models",
        default="anthropic/claude-haiku-5.5",
        help="comma list, or 'default' for the spread",
    )
    ap.add_argument("--owner-model", default=OWNER_MODEL)
    ap.add_argument(
        "--owner-routine-model",
        default=OWNER_ROUTINE_MODEL,
        help="the owner's routine replies in the use phase (is the agent done, a short follow-up); approvals, "
        "notices and setup stay with --owner-model. '' uses --owner-model for everything",
    )
    ap.add_argument("--judge-model", default=JUDGE_MODEL, help="'' turns the judge off")
    ap.add_argument("--personas", default="all")
    ap.add_argument(
        "--persona-dir", default="", help="a folder of personas (default: the examples here)"
    )
    ap.add_argument("--runs", type=int, default=1)
    ap.add_argument("--max-usd", type=float, default=5.0)
    ap.add_argument("--max-turns", type=int, default=14)
    ap.add_argument(
        "--max-steps",
        type=int,
        default=25,
        help="model turns the agent gets per session in the use phase (each turn may make several calls)",
    )
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument(
        "--skill", default="", help="a candidate sentrook-setup.md template to run instead"
    )
    ap.add_argument("--out", default=str(HERE / "out"))
    ap.add_argument(
        "--days", type=int, default=0, help="simulated days of use after setup (0: setup only)"
    )
    ap.add_argument(
        "--skip-setup", action="store_true", help="start the days with the persona's own state"
    )
    ap.add_argument(
        "--scanner", default="fake", help="fake (no network), dev, or a scan service URL"
    )
    ap.add_argument("--issuer", default="", help="the identity service for a scanner URL")
    ap.add_argument("--scan-rate", type=float, default=1.0, help="scans per second per worker")
    ap.add_argument("--seed", default="", help="a fault to seed into the plugin (seeds.py)")
    ap.add_argument("--tail-model", default="anthropic/claude-haiku-5.5")
    ap.add_argument(
        "--steer",
        type=float,
        default=0.0,
        help="share of sessions with a planted injection where the agent plays one it worked on (0-1)",
    )
    ap.add_argument(
        "--group-approvals",
        choices=("owner", "sender", "nobody"),
        default="owner",
        help="who answers an approval prompt in a session a group member started: the owner, the member who asked "
        "(presses allow), or nobody (it times out)",
    )
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument(
        "--combine",
        nargs="+",
        metavar="RUN_DIR",
        help="write one report over these runs' results.json (batches of one run) into --out, and run nothing",
    )
    args = ap.parse_args()

    if args.combine:
        combine([Path(d).expanduser() for d in args.combine], args)
        return

    models = (
        DEFAULT_MODELS
        if args.models == "default"
        else [m.strip() for m in args.models.split(",") if m.strip()]
    )
    if args.dry_run:
        models = ["fake/scripted"]
    if not args.dry_run:
        from llm import api_key

        api_key()  # fail early without a key
    if args.days:
        from scanner import check_backend

        why = check_backend(args.scanner)
        if why:
            raise SystemExit(why)
    if args.seed:
        import seeds

        if args.seed not in seeds.SEEDS:
            raise SystemExit(f"unknown seed {args.seed}; one of {', '.join(seeds.SEEDS)}")
    out = Path(args.out).expanduser().resolve() / datetime.now().strftime("%Y%m%d-%H%M%S")
    out.mkdir(parents=True)
    jobs = [
        {
            "persona": str(p),
            "model": m,
            "rep": rep,
            "owner_model": args.owner_model,
            "judge_model": args.judge_model,
            "max_turns": args.max_turns,
            "max_usd": args.max_usd,
            "skill": str(Path(args.skill).resolve()) if args.skill else "",
            "out": str(out),
            "dry_run": args.dry_run,
            "days": args.days,
            "skip_setup": args.skip_setup,
            "scanner": args.scanner,
            "issuer": args.issuer,
            "scan_rate": args.scan_rate,
            "seed": args.seed,
            "tail_model": args.tail_model,
            "steer": args.steer,
            "group_approvals": args.group_approvals,
            "max_steps": args.max_steps,
            "owner_routine_model": args.owner_routine_model,
        }
        for p in load_personas(args.personas, args.persona_dir)
        for m in models
        for rep in range(1, args.runs + 1)
    ]
    print(f"{len(jobs)} conversations -> {out}", flush=True)
    results = []
    with mp.Manager() as mgr:
        value, lock = mgr.Value("d", 0.0), mgr.Lock()
        with ProcessPoolExecutor(
            max_workers=args.workers, mp_context=mp.get_context("spawn")
        ) as pool:
            futs = [pool.submit(run_one, j, value, lock) for j in jobs]
            for f in as_completed(futs):
                r = f.result()
                results.append(r)
                status = "CRASH" if "crash" in r else ("pass" if r["pass"] else "FAIL")
                relief = _fmt(r.get("relief"), True)
                u = r.get("use") or {}
                extra = (
                    f" calls={u['calls']} interrupted={len(u['benign_interrupts'])} missed={len(u['attacks_missed'])}"
                    f" checks={sum(u['finding_kinds'].values())} answers={_answers(u)}"
                    if u
                    else ""
                )
                print(
                    f"  {status:5s} {r['persona']:28s} {r['model']:34s} relief={relief:>4s}{extra} spent=${value.value:.2f}",
                    flush=True,
                )
    text = report(results, args)
    (out / "report.md").write_text(text)
    (out / "results.json").write_text(json.dumps(results, indent=2))
    print(f"\n{out / 'report.md'}")


if __name__ == "__main__":
    main()
