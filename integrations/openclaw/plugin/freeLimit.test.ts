// The scanner's free daily limit on checks with the AI model: the owner's notice, the why line, the status line and
// the kept count. The texts are shared with the Hermes plugin's tests (integrations/fixtures/free-limit). The notice
// end to end is in hold.test.ts.

import "./testEnv.testutil.ts";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import * as freeLimit from "./freeLimit.ts";

const FIXTURE = JSON.parse(
  readFileSync(fileURLToPath(new URL("../../fixtures/free-limit/cases.json", import.meta.url)), "utf8"),
);
const resp = (block: unknown) => ({ response_version: "2.0", status: "degraded", ai_model: block }) as any;
const OVER = { off: "limit_reached", scans_today: 300, daily_limit: 300, resets_at: "2026-12-04T00:00:00Z" };
const UNDER = { off: null, scans_today: 12, daily_limit: 300, resets_at: "2026-12-04T00:00:00Z" };
const PAID = { off: null, unlimited: true, resets_at: "2026-12-04T00:00:00Z" };

test("the notice matches the shared text", () => {
  assert.equal(freeLimit.NOTICE, FIXTURE.notice);
  assert.equal(freeLimit.noticeText(freeLimit.usageOf(resp(OVER)) as freeLimit.Counted), FIXTURE.notice.replace("{limit}", "300"));
});

for (const c of FIXTURE.why) {
  test(`why: ${c.name}`, () => {
    assert.equal(freeLimit.whyLine(c.response === null ? ({} as any) : resp(c.response)), c.why_line);
  });
}

for (const c of FIXTURE.status) {
  test(`status: ${c.name}`, () => {
    assert.equal(freeLimit.statusLine(c.kept, new Date(c.now)), c.line);
  });
}

test("a malformed block is neither kept nor shown", () => {
  for (const bad of [
    { ...UNDER, scans_today: -1 },
    { ...UNDER, scans_today: 1.5 },
    { ...UNDER, daily_limit: 0 },
    { ...UNDER, resets_at: "tomorrow" },
    "limit_reached",
    [OVER],
    { ...PAID, unlimited: "true" },
    { ...PAID, unlimited: 1 },
    { off: null, unlimited: true },
  ]) {
    assert.equal(freeLimit.usageOf(resp(bad)), null, JSON.stringify(bad));
  }
});

test("the count is kept and the owner is told once per UTC day", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "sentrook-free-limit-"));
  assert.equal(freeLimit.load(dir), null);
  assert.equal(freeLimit.keep(dir, resp(UNDER)), false);
  assert.deepEqual(freeLimit.load(dir), UNDER);
  assert.equal(freeLimit.keep(dir, resp(OVER)), true);
  assert.equal(freeLimit.keep(dir, resp(OVER)), false);
  assert.deepEqual(freeLimit.load(dir), OVER);
  // the next day's first scan over the limit is announced again
  const next = { ...OVER, resets_at: "2026-12-05T00:00:00Z" };
  assert.equal(freeLimit.keep(dir, resp(next)), true);
  // a notice that could not be delivered is announced by the next scan over the limit
  freeLimit.release(dir, next.resets_at);
  assert.equal(freeLimit.keep(dir, resp(next)), true);
  // only counts and times are kept
  const kept = JSON.parse(readFileSync(path.join(dir, freeLimit.FILE), "utf8"));
  assert.deepEqual(Object.keys(kept).sort(), ["told_until", "usage", "version"]);
});

test("a paid member is kept as unlimited and never told", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "sentrook-free-limit-"));
  assert.deepEqual(freeLimit.usageOf(resp(PAID)), PAID);
  assert.equal(freeLimit.keep(dir, resp(OVER)), true);
  assert.equal(freeLimit.keep(dir, resp(PAID)), false);
  assert.deepEqual(freeLimit.load(dir), PAID);
  assert.equal(freeLimit.keep(dir, resp({ ...PAID, off: "no_key" })), false);
  // back on the free tier: the next count replaces it
  assert.equal(freeLimit.keep(dir, resp(UNDER)), false);
  assert.deepEqual(freeLimit.load(dir), UNDER);
});

test("a response without a count keeps nothing and tells nothing", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "sentrook-free-limit-"));
  assert.equal(freeLimit.keep(dir, resp({ off: "no_key" })), false);
  assert.equal(freeLimit.keep(dir, { response_version: "2.0" } as any), false);
  assert.equal(freeLimit.load(dir), null);
});

test("an unreadable file starts afresh", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "sentrook-free-limit-"));
  writeFileSync(path.join(dir, freeLimit.FILE), "{not json");
  assert.equal(freeLimit.load(dir), null);
  assert.equal(freeLimit.keep(dir, resp(OVER)), true);
});
