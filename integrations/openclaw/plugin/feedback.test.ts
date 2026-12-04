import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import * as fb from "./feedback.ts";
import { TrafficLog } from "./traffic.ts";

const GOLDEN = JSON.parse(readFileSync(fileURLToPath(new URL("../../fixtures/feedback/counts.json", import.meta.url)), "utf8"));
const CATALOG_FILE = fileURLToPath(new URL("./feedback-catalog.json", import.meta.url));
const SHARED_CATALOG = fileURLToPath(new URL("../../feedback-catalog.json", import.meta.url));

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
  const catalog = { mcp_servers: new Set<string>(GOLDEN.catalog.mcp_servers), skills: new Set<string>(GOLDEN.catalog.skills) };
  const profile = fb.profileOf(GOLDEN.inventory, catalog, GOLDEN.ident);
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

function setup(over: Partial<fb.FeedbackOptions> = {}) {
  const stateDir = path.join(mkdtempSync(path.join(tmpdir(), "sentrook-feedback-")), "sentrook");
  const calls: Array<{ url: string; body: any; auth: string | null }> = [];
  let now = new Date("2026-12-01T09:00:00Z");
  const fetchImpl = (async (url: string, init: any) => {
    calls.push({ url, body: JSON.parse(init.body), auth: init.headers.authorization ?? null });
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
    catalogFile: CATALOG_FILE,
    fetchImpl,
    now: () => now,
    ...over,
  });
  return { f, calls, stateDir, setNow: (d: string) => (now = new Date(d)) };
}

const scanRec = { kind: "scan", request_id: "r-1", decision: "allowed", verdict: "allow", mode: "enforce", response: { risk: 3 }, latency_ms: 80 };

test("must fire: a fresh install is on, and its first upload holds the counts with the scan token", async () => {
  const { f, calls, setNow } = setup();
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
  assert.match(f.show(), /Feedback mode: off/);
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

test("show prints the next upload exactly as it will be sent", () => {
  const { f, setNow } = setup();
  f.observe(scanRec);
  setNow("2026-12-02T08:00:00Z");
  const text = f.show();
  assert.match(text, /Feedback mode: on/);
  assert.match(text, /exactly as it will be sent/);
  assert.ok(text.includes(fb.canonical({ ...f.pending()!, install_id: "(made at the first upload)" })));
});

test("the traffic log shows every record to the counter, also when the log itself is off", () => {
  const seen: any[] = [];
  const dir = mkdtempSync(path.join(tmpdir(), "sentrook-feedback-log-"));
  const log = new TrafficLog(path.join(dir, "traffic.jsonl"), 1 << 20, false, undefined, undefined, (r) => seen.push(r));
  log.write({ kind: "scan", decision: "allowed" });
  assert.equal(seen.length, 1);
  assert.equal(existsSync(path.join(dir, "traffic.jsonl")), false);
});

test("the bundled public catalog loads, and an unlisted name is counted as custom", () => {
  const catalog = fb.loadCatalog(CATALOG_FILE);
  assert.ok(catalog.mcp_servers.size > 0);
  const p = fb.profileOf({ ...INVENTORY, mcp_servers: ["zz-invented-private-server-7f3a"], skills: [] }, catalog, GOLDEN.ident);
  assert.deepEqual(p.mcp_servers, { custom: 1 });
});

test("the bundled catalog is the shared one", () => {
  assert.deepEqual(readFileSync(CATALOG_FILE), readFileSync(SHARED_CATALOG));
});

test("must fire: a forget the server did not get is sent again with feedback off, and no counts go with it", async () => {
  let up = false;
  const sent: any[] = [];
  const { f, setNow } = setup({
    fetchImpl: (async (url: string, init: any) => {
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
