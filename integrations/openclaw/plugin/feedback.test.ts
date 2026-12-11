import "./testEnv.testutil.ts";
import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import * as fb from "./feedback.ts";
import { TrafficLog } from "./traffic.ts";

const GOLDEN = JSON.parse(readFileSync(fileURLToPath(new URL("../../fixtures/feedback/counts.json", import.meta.url)), "utf8"));
const NAMES = fb.parseNames(GOLDEN.names, GOLDEN.names_request)!;

function replay(events: any[]): fb.Outbox {
  const box = fb.emptyOutbox();
  for (const e of events) {
    const at = new Date(e.at);
    if (e.error !== undefined) fb.noteError(box, e.error, at);
    else fb.observe(box, e.record, at);
  }
  return box;
}

function goldenBody(): Record<string, unknown> {
  const box = replay(GOLDEN.events);
  const profile = fb.profileOf(GOLDEN.inventory, NAMES, GOLDEN.ident);
  return fb.body(GOLDEN.ident, box, new Date(GOLDEN.upload_at), GOLDEN.notice_target_set, profile);
}

test("the golden events build the golden upload body, byte for byte", () => {
  const got = fb.canonical(goldenBody());
  if (process.env.FEEDBACK_GOLDEN_PRINT) console.log(JSON.stringify(JSON.parse(got), null, 1));
  assert.equal(got, fb.canonical(GOLDEN.expected));
});

test("must stay silent: no request text, arguments, results, names, ids or unlisted names in the body", () => {
  const text = fb.canonical(goldenBody()).toLowerCase();
  for (const s of GOLDEN.absent as string[]) assert.ok(!text.includes(s.toLowerCase()), `found ${s}`);
});

test("an expired hold is counted as expired, never as a deny", () => {
  const body = goldenBody() as any;
  const answers = body.days.flatMap((d: any) => d.answers);
  const held = answers.filter((a: any) => a.band === "80+");
  assert.deepEqual(
    held.map((a: any) => a.answer),
    ["expired"],
  );
  assert.equal(body.days[1].health.holds_expired, 1);
});

test("a review from a session that read injected instructions is marked tainted", () => {
  const body = goldenBody() as any;
  const once = body.days[0].answers.find((a: any) => a.answer === "once");
  assert.equal(once.tainted, true);
});

test("an answer with no counted scan (before feedback mode, or older than a week) is not counted", () => {
  const box = fb.emptyOutbox();
  fb.observe(box, { kind: "resolution", request_id: "r-1", resolution: "deny" }, new Date("2026-12-01T10:00:00Z"));
  assert.deepEqual(box.days, {});
  const scanAt = new Date("2026-12-01T10:00:00Z");
  fb.observe(box, { kind: "scan", request_id: "r-2", decision: "review_timed_out", verdict: "review", response: { risk: 50 } }, scanAt);
  fb.observe(box, { kind: "resolution", request_id: "r-2", resolution: "deny" }, new Date("2026-12-09T10:00:00Z"));
  assert.deepEqual(Object.keys(box.days), []);
});

test("today's counts wait until the day is over", () => {
  const box = fb.emptyOutbox();
  fb.observe(box, { kind: "scan", decision: "allowed", verdict: "allow", response: { risk: 1 } }, new Date("2026-12-03T09:00:00Z"));
  assert.deepEqual(fb.completedDays(box, new Date("2026-12-03T23:59:00Z")), []);
  assert.deepEqual(fb.completedDays(box, new Date("2026-12-04T00:00:01Z")), ["2026-12-03"]);
});

// ---- state and upload ------------------------------------------------------------------------------------------------

const INVENTORY: fb.Inventory = GOLDEN.inventory;

type Call = { url: string; body: any; auth: string | null };

/** `names(body)` answers a name lookup (null: the lookup fails); lookups are kept apart in `names`. The counter is
 * turned on as the owner's `feedback on` does, unless `on` is false. */
function setup(over: Partial<fb.FeedbackOptions> = {}, names: (body: any) => unknown = () => GOLDEN.names, on = true) {
  const stateDir = path.join(mkdtempSync(path.join(tmpdir(), "sentrook-feedback-")), "sentrook");
  const calls: Call[] = [];
  const lookups: Call[] = [];
  let now = new Date("2026-12-01T09:00:00Z");
  const fetchImpl = (async (url: string, init: any) => {
    const call = { url, body: JSON.parse(init.body), auth: init.headers.authorization ?? null };
    if (url.endsWith("/names")) {
      lookups.push(call);
      const answer = names(call.body);
      return answer === null ? new Response(null, { status: 503 }) : Response.json(answer);
    }
    calls.push(call);
    return new Response(null, { status: 204 });
  }) as unknown as typeof fetch;
  const f = new fb.Feedback({
    stateDir,
    host: "openclaw",
    pluginVersion: "9.9.9",
    scanUrl: () => "https://scan.example.test/scan",
    token: async () => "tok",
    inventory: () => INVENTORY,
    noticeTargetSet: () => true,
    fetchImpl,
    now: () => now,
    ...over,
  });
  if (on) f.setOff(false);
  return { f, calls, lookups, stateDir, setNow: (d: string) => (now = new Date(d)) };
}

const scanRec = { kind: "scan", request_id: "r-1", decision: "allowed", verdict: "allow", mode: "enforce", response: { risk: 3 }, latency_ms: 80 };

test("must stay silent: a fresh install is off until the owner turns it on", async () => {
  const { f, calls, lookups, stateDir, setNow } = setup({}, () => GOLDEN.names, false);
  assert.equal(f.isOff(), true);
  f.observe(scanRec);
  f.noteError("TimeoutError");
  setNow("2026-12-02T08:00:00Z");
  await f.maybeUpload();
  const shown = await f.show();
  assert.equal(calls.length, 0);
  assert.equal(lookups.length, 0);
  assert.deepEqual(f.outbox().days, {});
  assert.equal(existsSync(path.join(stateDir, "feedback", "names.json")), false);
  assert.match(shown, /Feedback mode: off/);
  assert.match(shown, /\/sentrook feedback on/);
});

test("must stay silent: an install from before opt-in reads as off", async () => {
  // Earlier versions wrote `off: false` for every install that uploaded; that was never the owner's choice.
  const { f, calls, stateDir, setNow } = setup({}, () => GOLDEN.names, false);
  mkdirSync(path.join(stateDir, "feedback"), { recursive: true });
  writeFileSync(
    path.join(stateDir, "feedback", "install.json"),
    JSON.stringify({ install_id: `fi_${"a".repeat(32)}`, off: false, last_attempt: null }),
  );
  assert.equal(f.isOff(), true);
  f.observe(scanRec);
  setNow("2026-12-02T08:00:00Z");
  await f.maybeUpload();
  assert.equal(calls.length, 0);
});

test("must fire: on is kept, and the first upload holds the counts with the scan token", async () => {
  const { f, calls, stateDir, setNow } = setup({}, () => GOLDEN.names, false);
  assert.match(f.setOff(false), /Feedback mode is on/);
  const stored = JSON.parse(readFileSync(path.join(stateDir, "feedback", "install.json"), "utf8"));
  assert.equal(stored.on, true);
  assert.equal("off" in stored, false);
  assert.equal(f.isOff(), false);
  f.observe(scanRec);
  setNow("2026-12-02T08:00:00Z");
  await f.maybeUpload();
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, "https://scan.example.test/feedback/v1/counts");
  assert.equal(calls[0].auth, "Bearer tok");
  assert.match(calls[0].body.install_id, /^fi_[0-9a-f]{32}$/);
  assert.ok(!calls[0].url.includes(calls[0].body.install_id));
  assert.equal(calls[0].body.days[0].scans[0].n, 1);
  assert.notEqual(calls[0].body.profile, null);
  // Once a day: a second try the same day sends nothing.
  setNow("2026-12-02T20:00:00Z");
  await f.maybeUpload();
  assert.equal(calls.length, 1);
  // The next day re-sends the kept days (the server replaces them); the profile waits a week.
  setNow("2026-12-03T09:00:00Z");
  await f.maybeUpload();
  assert.equal(calls.length, 2);
  assert.equal(calls[1].body.profile, null);
  assert.equal(calls[1].body.install_id, calls[0].body.install_id);
});

test("must stay silent: with feedback off nothing is counted and nothing is sent", async () => {
  const { f, calls, setNow } = setup();
  f.setOff(true);
  f.observe(scanRec);
  setNow("2026-12-02T08:00:00Z");
  await f.maybeUpload();
  assert.equal(calls.length, 0);
  assert.equal(f.outbox().days["2026-12-01"], undefined);
  assert.match(await f.show(), /Feedback mode: off/);
  f.setOff(false);
  f.observe(scanRec);
  setNow("2026-12-03T08:00:00Z");
  await f.maybeUpload();
  assert.equal(calls.length, 1);
});

test("must fire: feedback off stops the next upload", async () => {
  const { f, calls, setNow } = setup();
  f.observe(scanRec);
  setNow("2026-12-02T08:00:00Z");
  f.setOff(true);
  await f.maybeUpload();
  assert.equal(calls.length, 0);
});

test("must fire: forget empties the outbox and asks the server to delete the install's records", async () => {
  const { f, calls, setNow } = setup();
  f.observe(scanRec);
  setNow("2026-12-02T08:00:00Z");
  await f.maybeUpload();
  const id = calls[0].body.install_id;
  const reply = await f.forget();
  assert.match(reply, /Deleted the local outbox/);
  assert.equal(calls[1].url, "https://scan.example.test/feedback/v1/forget");
  assert.deepEqual(calls[1].body, { install_id: id });
  assert.equal(existsSync(path.join(f.dir, "outbox.json")), false);
  assert.equal(f.install().install_id, null);
  assert.deepEqual(f.install().forget, []);
});

test("a forget the server did not get is sent again with the next upload", async () => {
  let up = false;
  const sent: any[] = [];
  const { f, setNow } = setup({
    fetchImpl: (async (url: string, init: any) => {
      if (url.endsWith("/names")) return new Response(null, { status: 503 });
      sent.push({ url, body: JSON.parse(init.body) });
      return new Response(null, { status: up ? 204 : 503 });
    }) as unknown as typeof fetch,
  });
  f.observe(scanRec);
  setNow("2026-12-02T08:00:00Z");
  await f.maybeUpload();
  const id = sent[0].body.install_id;
  assert.match(await f.forget(), /sent again/);
  assert.deepEqual(f.install().forget, [id]);
  up = true;
  f.observe(scanRec);
  setNow("2026-12-03T09:00:00Z");
  await f.maybeUpload();
  const forgets = sent.filter((s) => s.url.endsWith("/forget"));
  assert.equal(forgets.length, 2);
  assert.deepEqual(f.install().forget, []);
  const last = sent[sent.length - 1];
  assert.ok(last.url.endsWith("/counts"));
  assert.notEqual(last.body.install_id, id);
});

test("show prints the next upload exactly as it will be sent", async () => {
  const { f, setNow } = setup();
  f.observe(scanRec);
  setNow("2026-12-02T08:00:00Z");
  const text = await f.show();
  assert.match(text, /Feedback mode: on/);
  assert.match(text, /exactly as it will be sent/);
  assert.ok(text.includes(fb.canonical({ ...(await f.pending())!, install_id: "(made at the first upload)" })));
});

test("the traffic log shows every record to the counter, also when the log itself is off", () => {
  const seen: any[] = [];
  const dir = mkdtempSync(path.join(tmpdir(), "sentrook-feedback-log-"));
  const log = new TrafficLog(path.join(dir, "traffic.jsonl"), 1 << 20, false, undefined, undefined, (r) => seen.push(r));
  log.write({ kind: "scan", decision: "allowed" });
  assert.equal(seen.length, 1);
  assert.equal(existsSync(path.join(dir, "traffic.jsonl")), false);
});

test("must fire: a forget the server did not get is sent again with feedback off, and no counts go with it", async () => {
  let up = false;
  const sent: any[] = [];
  const { f, setNow } = setup({
    fetchImpl: (async (url: string, init: any) => {
      if (url.endsWith("/names")) return new Response(null, { status: 503 });
      sent.push({ url, body: JSON.parse(init.body) });
      return new Response(null, { status: up ? 204 : 503 });
    }) as unknown as typeof fetch,
  });
  f.observe(scanRec);
  setNow("2026-12-02T08:00:00Z");
  await f.maybeUpload();
  const id = sent[0].body.install_id;
  f.setOff(true);
  assert.match(await f.forget(), /sent again/);
  up = true;
  setNow("2026-12-03T09:00:00Z");
  await f.maybeUpload();
  assert.deepEqual(sent.at(-1), { url: "https://scan.example.test/feedback/v1/forget", body: { install_id: id } });
  assert.equal(sent.filter((s) => s.url.endsWith("/counts")).length, 1);
  assert.deepEqual(f.install().forget, []);
  assert.equal(f.install().install_id, null);
});

test("must fire: a forget run while counts are on the way deletes them again", async () => {
  const sent: any[] = [];
  let other: fb.Feedback | null = null;
  const { f, setNow } = setup({
    fetchImpl: (async (url: string, init: any) => {
      if (url.endsWith("/names")) return new Response(null, { status: 503 });
      sent.push({ url, body: JSON.parse(init.body) });
      // The owner's forget, from another counter (a command), lands while the counts POST is in flight.
      if (url.endsWith("/counts") && other) {
        const o = other;
        other = null;
        await o.forget();
      }
      return new Response(null, { status: 204 });
    }) as unknown as typeof fetch,
  });
  other = new fb.Feedback({ ...(f as any).opts });
  f.observe(scanRec);
  setNow("2026-12-02T08:00:00Z");
  await f.maybeUpload();
  const id = sent[0].body.install_id;
  const forgets = sent.filter((s) => s.url.endsWith("/forget"));
  assert.equal(forgets.length, 2);
  assert.ok(forgets.every((s) => s.body.install_id === id));
  assert.equal(sent.at(-1).url, "https://scan.example.test/feedback/v1/forget");
  assert.deepEqual(f.install().forget, []);
});

test("a subagent review that became a hold is counted by the hold's answer, not as expired", () => {
  const box = fb.emptyOutbox();
  const at = new Date("2026-12-01T10:00:00Z");
  fb.observe(box, { kind: "scan", request_id: "r-9", decision: "review_timed_out", verdict: "review", response: { risk: 50 } }, at);
  fb.observe(box, { kind: "resolution", request_id: "r-9", resolution: "timeout", decision: "held", hold: { id: "h-1" } }, at);
  assert.deepEqual(box.days["2026-12-01"]!.answers, {});
  fb.observe(box, { kind: "resolution", request_id: "r-9", resolution: "hold_allowed", decision: "held", hold_id: "h-1" }, new Date("2026-12-01T10:30:00Z"));
  const rows = Object.keys(box.days["2026-12-01"]!.answers).map((k) => JSON.parse(k));
  assert.deepEqual(rows.map((r) => [r.answer, r.tta]), [["once", "<1h"]]);
});

// ---- name lookup ----------------------------------------------------------------------------------------------------

test("the name hash is the shared one", () => {
  for (const v of GOLDEN.name_hashes) assert.equal(fb.nameHash(v.kind, v.name), v.h);
});

test("must stay silent: the lookup sends hash prefixes only, and the profile names only nameable public names", async () => {
  const { f, calls, lookups, setNow } = setup();
  f.observe(scanRec);
  setNow("2026-12-02T08:00:00Z");
  await f.maybeUpload();
  assert.equal(lookups.length, 1);
  assert.deepEqual(lookups[0]!.body, { format: fb.NAMES_FORMAT, prefixes: GOLDEN.names_request });
  assert.equal(lookups[0]!.auth, "Bearer tok");
  const asked = JSON.stringify(lookups[0]!.body).toLowerCase();
  for (const s of ["feedback-marker", "github", "weather"]) assert.ok(!asked.includes(s), s);
  assert.ok(!fb.canonical(calls.map((c) => c.body)).toLowerCase().includes("feedback-marker"));
  const profile = calls.find((c) => c.url.endsWith("/counts"))!.body.profile;
  assert.deepEqual(profile.mcp_servers, GOLDEN.expected.profile.mcp_servers);
  assert.deepEqual(profile.skills, GOLDEN.expected.profile.skills);
});

test("answers are kept a week, then asked again", async () => {
  const { f, lookups } = setup();
  await f.names(GOLDEN.inventory, new Date("2026-12-01T09:00:00Z"));
  await f.names(GOLDEN.inventory, new Date("2026-12-07T09:00:00Z"));
  assert.equal(lookups.length, 1);
  await f.names(GOLDEN.inventory, new Date("2026-12-08T10:00:00Z"));
  assert.equal(lookups.length, 2);
});

test("must fire: a failed lookup counts every name as (custom)", async () => {
  const { f } = setup({}, () => null);
  const { names, complete } = await f.names(GOLDEN.inventory);
  assert.equal(complete, false);
  const p = fb.profileOf(GOLDEN.inventory, names, GOLDEN.ident);
  assert.deepEqual(p.mcp_servers, { "(custom)": 3 });
  assert.deepEqual(p.skills, { "(custom)": 2 });
});

test("another prefix length is asked once more with the server's length", async () => {
  const seen: string[][] = [];
  const gh = fb.nameHash("mcp_server", "github");
  const { f } = setup({}, (body) => {
    seen.push(body.prefixes);
    if (body.prefixes[0].length !== 4) return { format: fb.NAMES_FORMAT, prefix_hex: 4, entries: {} };
    return { format: fb.NAMES_FORMAT, prefix_hex: 4, entries: { [gh.slice(0, 4)]: [{ h: gh.slice(0, 16), nameable: true }] } };
  });
  const { names: answer, complete } = await f.names(GOLDEN.inventory);
  assert.equal(complete, true);
  assert.deepEqual(
    seen.map((p) => p[0]!.length),
    [3, 4],
  );
  assert.equal(fb.nameOf("mcp_server", "GitHub", answer), "github");
  assert.equal(fb.nameOf("skill", "weather", answer), "(custom)");
});

test("must stay silent: no lookup with feedback off", async () => {
  const { f, calls, lookups, setNow } = setup();
  f.setOff(true);
  f.observe(scanRec);
  setNow("2026-12-02T08:00:00Z");
  await f.show();
  await f.maybeUpload();
  assert.equal(calls.length + lookups.length, 0);
});

test("must stay silent: a server asking for long prefixes is refused", async () => {
  const seen: string[][] = [];
  const { f } = setup({}, (body) => {
    seen.push(body.prefixes);
    return { format: fb.NAMES_FORMAT, prefix_hex: 16, entries: {} };
  });
  const { names, complete } = await f.names(GOLDEN.inventory);
  // Never asked again with longer prefixes, which would let the server confirm a guessed name.
  assert.deepEqual(
    seen.map((p) => p[0]!.length),
    [3],
  );
  assert.equal(complete, false);
  assert.equal(fb.nameOf("mcp_server", "github", names), "(custom)");
  for (const bad of [5, 16, true, 3.5, "3", null, 0, NaN, Infinity]) assert.equal(fb.prefixLen(bad), null, String(bad));
  assert.equal(fb.prefixLen(4), 4);
  assert.equal(fb.prefixLen(3.0), 3);
});

test("a cached entry that does not fit its prefix is ignored", async () => {
  const { f, lookups, stateDir } = setup();
  const gh = fb.nameHash("mcp_server", "github");
  const other = fb.nameHash("mcp_server", "something-else");
  mkdirSync(path.join(stateDir, "feedback"), { recursive: true });
  writeFileSync(
    path.join(stateDir, "feedback", "names.json"),
    JSON.stringify({
      version: 1,
      prefix_hex: 3,
      asked: { [gh.slice(0, 3)]: "2026-12-01T08:00:00Z" },
      entries: {
        [gh.slice(0, 3)]: [
          { h: other.slice(0, 16), nameable: true },
          { h: gh.slice(0, 16), nameable: "yes" },
        ],
      },
    }),
  );
  const { names } = await f.names({ ...GOLDEN.inventory, mcp_servers: ["github"], skills: [] }, new Date("2026-12-01T09:00:00Z"));
  assert.equal(lookups.length, 0);
  assert.equal(fb.nameOf("mcp_server", "github", names), "(custom)");
  assert.deepEqual(names.entries[gh.slice(0, 3)], []);
});

test("must stay silent: a forget during a lookup leaves no answers", async () => {
  let f!: fb.Feedback;
  let forgetting: Promise<string> | null = null;
  const made = setup({}, () => {
    forgetting = f.forget();
    return GOLDEN.names;
  });
  f = made.f;
  const { names, complete } = await f.names(GOLDEN.inventory);
  await forgetting;
  assert.ok(!existsSync(path.join(made.stateDir, "feedback", "names.json")));
  assert.equal(complete, false);
  assert.equal(fb.nameOf("mcp_server", "github", names), "(custom)");
  assert.equal(f.install().generation, 1);
});

test("many names are looked up in batches", async () => {
  const seen: number[] = [];
  const { f } = setup({}, (body) => {
    seen.push(body.prefixes.length);
    return { format: fb.NAMES_FORMAT, prefix_hex: 3, entries: {} };
  });
  const inv = { ...GOLDEN.inventory, mcp_servers: Array.from({ length: 900 }, (_, i) => `server-${i}`), skills: [] };
  const want = fb.namePrefixes(inv, 3).length;
  const { complete } = await f.names(inv);
  assert.ok(want > fb.MAX_PREFIXES);
  assert.deepEqual(seen, [fb.MAX_PREFIXES, want - fb.MAX_PREFIXES]);
  assert.equal(complete, true);
});

test("must fire: show says when the lookup failed, and the profile is sent again", async () => {
  let ok = false;
  const { f, calls, setNow } = setup({}, () => (ok ? GOLDEN.names : null));
  f.observe(scanRec);
  setNow("2026-12-02T08:00:00Z");
  assert.match(await f.show(), /could not be looked up/);
  await f.maybeUpload();
  assert.deepEqual(calls[calls.length - 1]!.body.profile.mcp_servers, { "(custom)": 3 });
  ok = true;
  f.observe(scanRec);
  setNow("2026-12-03T09:00:00Z");
  assert.doesNotMatch(await f.show(), /could not be looked up/);
  await f.maybeUpload();
  const profile = calls[calls.length - 1]!.body.profile;
  assert.notEqual(profile, null);
  assert.deepEqual(profile.mcp_servers, GOLDEN.expected.profile.mcp_servers);
});

test("must stay silent: counts kept before the owner turned it on are never sent", async () => {
  // An earlier version counted with feedback on by default; turning it on starts with an empty outbox.
  const { f, calls, stateDir, setNow } = setup();
  f.observe(scanRec);
  assert.notDeepEqual(f.outbox().days, {});
  writeFileSync(path.join(stateDir, "feedback", "install.json"), JSON.stringify({ install_id: null, off: false }));
  assert.equal(f.isOff(), true);
  f.setOff(false);
  assert.deepEqual(f.outbox().days, {});
  setNow("2026-12-02T08:00:00Z");
  await f.maybeUpload();
  assert.equal(calls.length, 0);
});
