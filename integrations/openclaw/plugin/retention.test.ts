import "./testEnv.testutil.ts";
import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, statSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import * as alwaysAllow from "./alwaysAllow.ts";
import * as grants from "./grants.ts";
import { KEEP_DAYS, PRUNE_EVERY_MS, Store } from "./store.ts";

const GOLDEN = JSON.parse(
  readFileSync(fileURLToPath(new URL("../../fixtures/local-retention/cases.json", import.meta.url)), "utf8"),
);
const NOW = Date.parse(GOLDEN.now);
const HOUR = 3_600_000;
const FOLDERS: string[] = GOLDEN.folders.openclaw;

const stateDir = () => path.join(mkdtempSync(path.join(tmpdir(), "sentrook-retention-")), "sentrook");

function plant(file: string, ageHours: number, now = NOW, body = "{}") {
  mkdirSync(path.dirname(file), { recursive: true });
  writeFileSync(file, body);
  const t = (now - ageHours * HOUR) / 1000;
  utimesSync(file, t, t);
}

test("the golden's limits are the plugin's", () => {
  assert.equal(KEEP_DAYS, GOLDEN.keep_days);
  assert.equal(PRUNE_EVERY_MS, GOLDEN.prune_every_s * 1000);
  assert.equal(alwaysAllow.MAX_AGE_MS, GOLDEN.always_days * 24 * HOUR);
});

test("retention golden: a file not modified for more than 7 days goes from every folder, a newer one stays", () => {
  const dir = stateDir();
  for (const folder of FOLDERS) for (const f of GOLDEN.files) plant(path.join(dir, folder, f.name), f.age_hours);
  new Store(dir).prune(NOW, true);
  for (const folder of FOLDERS) {
    for (const f of GOLDEN.files) {
      assert.equal(existsSync(path.join(dir, folder, f.name)), f.kept, `${folder}/${f.name}`);
    }
  }
});

test("retention golden: expired grants and Always answers past 30 days are gone from disk", () => {
  const dir = stateDir();
  mkdirSync(dir, { recursive: true });
  writeFileSync(path.join(dir, "grants.json"), JSON.stringify(GOLDEN.grants.before));
  writeFileSync(path.join(dir, "always-allows.json"), JSON.stringify(GOLDEN.always_allows.before));
  new Store(dir).prune(NOW, true);
  assert.deepEqual(JSON.parse(readFileSync(path.join(dir, "grants.json"), "utf8")), GOLDEN.grants.after);
  assert.deepEqual(JSON.parse(readFileSync(path.join(dir, "always-allows.json"), "utf8")), GOLDEN.always_allows.after);
  // What the plugin reads back is unchanged: the dropped entries were never in force.
  assert.deepEqual(
    grants.fileGrants(grants.load(dir)).map(([e]) => e.id),
    GOLDEN.grants.after.grants.map((g: any) => g.id),
  );
});

test("a grants file with nothing expired is not rewritten", () => {
  const dir = stateDir();
  mkdirSync(dir, { recursive: true });
  const file = path.join(dir, "grants.json");
  const text = JSON.stringify(GOLDEN.grants.after, null, 1);
  writeFileSync(file, text);
  plant(file, 10, NOW, text);
  const before = statSync(file).mtimeMs;
  new Store(dir).prune(NOW, true);
  assert.equal(readFileSync(file, "utf8"), text);
  assert.equal(statSync(file).mtimeMs, before);
});

test("an unreadable grants file is left as it is", () => {
  const dir = stateDir();
  mkdirSync(dir, { recursive: true });
  writeFileSync(path.join(dir, "grants.json"), "{not json");
  new Store(dir).prune(NOW, true);
  assert.equal(readFileSync(path.join(dir, "grants.json"), "utf8"), "{not json");
});

test("a write prunes at most once an hour per process; the session it writes stays", (t) => {
  // A write reads the clock itself: hold it still, so the hour counts from a known time however slow the run.
  t.mock.timers.enable({ apis: ["Date"], now: Date.now() });
  const now = Date.now();
  const dir = stateDir();
  const store = new Store(dir);
  plant(path.join(dir, "runs", "old-1.json"), 8 * 24, now);
  store.saveSession("S1", store.loadSession("S1"), 10);
  assert.equal(existsSync(path.join(dir, "runs", "old-1.json")), false);
  assert.equal(existsSync(path.join(dir, "sessions", "S1.json")), true);
  plant(path.join(dir, "assistant", "old-2.json"), 8 * 24, now);
  t.mock.timers.tick(PRUNE_EVERY_MS - 1);
  store.mergeRun("r1", { trigger: "x" });
  assert.equal(existsSync(path.join(dir, "assistant", "old-2.json")), true, "within the hour: not pruned again");
  t.mock.timers.tick(2);
  store.mergeRun("r2", { trigger: "x" });
  assert.equal(existsSync(path.join(dir, "assistant", "old-2.json")), false, "an hour on: the next write prunes");
  assert.equal(existsSync(path.join(dir, "runs", "r1.json")), true);
  assert.equal(existsSync(path.join(dir, "runs", "r2.json")), true);
});

test("a clock that steps back does not hold the next prune back", () => {
  const dir = stateDir();
  const store = new Store(dir);
  const back = NOW - 2 * HOUR;
  store.prune(NOW);
  const old = path.join(dir, "runs", "old-1.json");
  plant(old, 8 * 24, back);
  store.prune(NOW + 10 * 60_000);
  assert.equal(existsSync(old), true, "forwards within the hour: not pruned again");
  store.prune(back);
  assert.equal(existsSync(old), false, "the clock stepped back two hours: pruned");
  const later = path.join(dir, "runs", "old-2.json");
  plant(later, 8 * 24, back);
  store.prune(back + 10 * 60_000);
  assert.equal(existsSync(later), true, "within the hour of the new time: not pruned again");
});

test("each kind of write prunes: a run, an assistant message, a session, a conversation", () => {
  for (const write of [
    (s: Store) => s.mergeRun("r1", { trigger: "x" }),
    (s: Store) => s.saveAssistant("agent:main:main", { text: "hi" }),
    (s: Store) => s.saveSession("S1", s.loadSession("S1"), 10),
    (s: Store) => s.updateConversation("r1", (es) => [...es, { role: "user", text: "hi" }]),
  ]) {
    const dir = stateDir();
    plant(path.join(dir, "sessions", "idle.json"), 8 * 24, Date.now());
    write(new Store(dir));
    assert.equal(existsSync(path.join(dir, "sessions", "idle.json")), false);
  }
});
