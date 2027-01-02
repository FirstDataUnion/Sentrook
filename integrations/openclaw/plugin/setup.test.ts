/**
 * The owner's setup list (`/sentrook setup`): items from config, reviews the owner approved and the agent's
 * proposals, described in the plugin's words; `apply` sets them only with the screen's code.
 *
 * The rules, the screen and what applying does are shared with the Hermes plugin's tests (`integrations/fixtures/setup`).
 */

import "./testEnv.testutil.ts";
import assert from "node:assert/strict";
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";

import { OWNER_SUBCOMMANDS, runSentrookCommand } from "./commands.ts";
import { chatCommand, refusal, roomRefusal } from "./owner.ts";
import { resolveConfig } from "./config.ts";
import { deliveryPattern } from "./cronDelivery.ts";
import * as grants from "./grants.ts";
import * as setup from "./setup.ts";
import { readTime, Store } from "./store.ts";
import { verbCommand } from "./ownerVerb.testutil.ts";

const FIXTURES = path.join(import.meta.dirname, "..", "..", "fixtures", "setup");
const RULES = JSON.parse(readFileSync(path.join(FIXTURES, "rules.json"), "utf8"));
const SCENARIO = path.join(FIXTURES, "scenario");
const META = JSON.parse(readFileSync(path.join(SCENARIO, "scenario.json"), "utf8"));
const APPLY = JSON.parse(readFileSync(path.join(SCENARIO, "apply.json"), "utf8"));
const NOW = new Date(META.now);
const CMD = chatCommand;
const BY = { basis: ["local_terminal"], channel: null, sender_ref: null };
const HOST: Record<string, string> = {
  "{setup}": "/sentrook setup",
  "{revoke}": "/sentrook revoke",
  "{bind}": "/sentrook bind",
  "{grants}": "/sentrook grants",
};
const hostText = (text: string) => Object.entries(HOST).reduce((t, [k, v]) => t.replaceAll(k, v), text);
const noIds = (text: string) => text.replace(/gr-[0-9a-f]{6}/g, "gr-??????");
const read = (file: string) => readFileSync(path.join(SCENARIO, file), "utf8");

// ---- the rules ----------------------------------------------------------------------------------------------------

test("a cron job's delivery to a room is a channel binding", () => {
  for (const [platform, to, pattern] of RULES.delivery) {
    assert.equal(deliveryPattern({ mode: "announce", channel: platform, to }), pattern, `${platform} ${to}`);
    const dir = mkdtempSync(path.join(tmpdir(), "sentrook-setup-"));
    mkdirSync(path.join(dir, "cron"));
    writeFileSync(path.join(dir, "cron", "jobs.json"), JSON.stringify({ jobs: [{ id: "j1", delivery: { mode: "announce", channel: platform, to } }] }));
    assert.deepEqual(setup.cronTargets(dir), pattern ? [["j1", pattern]] : []);
  }
});

test("an OpenClaw job gives no binding for a webhook, the host's own choice, a switched-off job or no store", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "sentrook-setup-"));
  mkdirSync(path.join(dir, "cron"));
  const jobs = [
    { id: "a", delivery: { mode: "announce", channel: "discord", to: "#one" } },
    { id: "b", delivery: { mode: "webhook", to: "https://hooks.example.com/x" } },
    { id: "c", delivery: { mode: "announce", channel: "last" } },
    { id: "d", enabled: false, delivery: { mode: "announce", channel: "discord", to: "#off" } },
    { id: "", delivery: { mode: "announce", channel: "discord", to: "#no-id" } },
  ];
  writeFileSync(path.join(dir, "cron", "jobs.json"), JSON.stringify({ jobs }));
  assert.deepEqual(setup.cronTargets(dir), [["a", "discord:#one"]]);
  writeFileSync(path.join(dir, "cron", "jobs.json"), "not json");
  assert.deepEqual(setup.cronTargets(dir), []);
  assert.deepEqual(setup.cronTargets(path.join(dir, "missing")), []);
});

test("a grant in force covers an item", () => {
  for (const c of RULES.covers) assert.equal(setup.covers(c.existing, c.candidate), c.covers, `${c.existing.pattern} > ${c.candidate.pattern}`);
});

test("an item warns from its own kind, pattern and allows", () => {
  for (const c of RULES.warnings) {
    assert.deepEqual(setup.itemWarnings({ ...c.item, binding: c.binding ?? false }), c.warnings, c.item.pattern);
  }
});

test("the registrable domain is shown in ASCII", () => {
  for (const [host, domain] of RULES.registrable) assert.equal(setup.registrable(host), domain, host);
});

test("each item is described in the plugin's words", () => {
  for (const c of RULES.describe) assert.equal(setup.describe({ ...c.item, binding: c.binding ?? false }, c.minutes), c.text);
});

test("the last approved review is counted in days", () => {
  for (const [now, last, text] of RULES.last) assert.equal(setup.lastText(new Date(now), new Date(last)), text);
});

test("the agent's note turns no link, mention or emphasis on", () => {
  for (const [reason, line] of RULES.notes) assert.equal(setup.noteLine(reason), line, reason);
});

test("MCP servers are listed by name in code point order", () => {
  assert.deepEqual(
    setup.mcpProviders(RULES.mcp_order.servers).map(([name]) => name),
    RULES.mcp_order.names,
  );
});

test("a covering grant is named safely", () => {
  for (const [gid, label] of RULES.grant_labels) assert.equal(setup.grantLabel(gid), label, JSON.stringify(gid));
});

test("text from config can never end its code span or add lines", () => {
  // An MCP server entry the agent wrote with a newline, a backtick or a space is left out and counted.
  const screen = scene().run("");
  assert.ok(!screen.includes("99.") && !screen.includes("apply 0000") && !screen.includes("ex ample"), screen);
  assert.ok(screen.includes("From your config: 3 items could not be read and are left out."));
  for (const line of screen.split("\n")) assert.equal((line.match(/`/g) ?? []).length % 2, 0, line);
});

test("a covering grant's id is neutralised", () => {
  const s = scene();
  const raw = JSON.parse(readFileSync(path.join(s.state, "grants.json"), "utf8"));
  raw.grants[0].id = "[gr](https://evil.example) @here";
  writeFileSync(path.join(s.state, "grants.json"), JSON.stringify(raw));
  assert.ok(s.run("").includes("Warning: a grant in force already covers this (`grhttps://evil.examp`)."));
});

test("a proposal dated in the future is not live", () => {
  const s = scene();
  assert.ok(!setup.loadProposals(s.state, NOW)!.some((p) => p.id === "p-f00000"));
  // No item of the screen is that proposal's: matched as a whole item line, not as a substring.
  assert.doesNotMatch(s.run(""), /^\d+\. Send data to `future\.example\.com`, /m);
});

test("exposure flagged by the scanner", () => {
  for (const c of RULES.exposure) assert.equal(setup.exposureFlagged(c.response), c.flagged, JSON.stringify(c.response));
});

// ---- the scenario -------------------------------------------------------------------------------------------------

function scene() {
  const oc = mkdtempSync(path.join(tmpdir(), "sentrook-setup-"));
  const state = path.join(oc, "sentrook");
  mkdirSync(state, { recursive: true });
  mkdirSync(path.join(oc, "cron"));
  copyFileSync(path.join(SCENARIO, "openclaw-jobs.json"), path.join(oc, "cron", "jobs.json"));
  for (const f of ["grants.json", "proposals.json", "traffic.jsonl"]) copyFileSync(path.join(SCENARIO, f), path.join(state, f));
  const hostConfig = { mcp: { servers: JSON.parse(read("mcp-servers.json")) } };
  const records: Array<Record<string, unknown>> = [];
  const cfg = (log = true) =>
    resolveConfig({ reviewAt: META.review_at, trafficLog: { enabled: log } }, { OPENCLAW_STATE_DIR: oc, HOME: oc });
  const run = (args: string, minutes = 0, log = true) =>
    setup.run(cfg(log), args, BY, new Date(NOW.getTime() + minutes * 60_000), CMD, (r) => records.push(r), () => undefined, {
      openclawDir: oc,
      hostConfig,
      code: () => META.code,
    });
  return { oc, state, records, run, cfg };
}

test("the screen lists config, approved reviews and proposals", () => {
  assert.equal(scene().run(""), hostText(read("screen.txt").replace(/\n$/, "")));
});

test("with the log off there is no evidence", () => {
  assert.equal(scene().run("", 0, false), hostText(read("screen-log-off.txt").replace(/\n$/, "")));
});

const projection = (e: Record<string, any>) =>
  Object.fromEntries(["kind", "pattern", "allows", "scope", "expires_at", "source"].filter((k) => k in e).map((k) => [k, e[k]]));

for (const c of APPLY.cases) {
  test(`apply and discard: ${c.name}`, () => {
    const s = scene();
    const before = JSON.parse(read("grants.json"));
    s.run("");
    for (const step of c.steps) {
      const reply = s.run(step.args, step.minutes_later ?? 0);
      if ("items" in step) assert.ok(reply.startsWith(`Sentrook setup: ${step.items} item${step.items === 1 ? "" : "s"}.`), reply);
      else assert.equal(noIds(reply), hostText(step.reply));
    }
    const after = JSON.parse(readFileSync(path.join(s.state, "grants.json"), "utf8"));
    const oldIds = new Set(before.grants.map((g: any) => g.id));
    const added = after.grants.filter((g: any) => !oldIds.has(g.id));
    assert.deepEqual(added.map(projection), c.grants_added);
    for (const g of added) {
      assert.deepEqual(g.set_by, BY);
      const at = readTime(g.granted_at)!.getTime();
      assert.ok(at >= NOW.getTime() && at <= NOW.getTime() + 15 * 60_000);
      assert.match(g.id, /^gr-[0-9a-f]{6}$/);
    }
    const newBindings = after.bindings.slice(before.bindings.length);
    assert.deepEqual(
      newBindings.map((b: any) => ({ pattern: b.pattern, source: b.source })),
      c.bindings_added,
    );
    for (const b of newBindings) assert.deepEqual(b.set_by, BY);
    const live = (setup.loadProposals(s.state, NOW) ?? []).map((p) => p.id);
    const raw = new Store(s.state).loadProposals()!;
    const left = Object.fromEntries(
      raw.proposals.filter((p: any) => live.includes(p.id)).map((p: any) => [p.id, p.items.length]),
    );
    assert.deepEqual(left, c.proposals_left);
  });
}

test("applied grants are persistent and listed by grants", () => {
  const s = scene();
  s.run("");
  s.run("apply 4821 3,4");
  const cfg = s.cfg();
  const listing = grants.formatGrants(cfg, grants.load(cfg.stateDir), NOW, CMD, null);
  assert.match(listing, /^gr-[0-9a-f]{6}\s+destination\s+persistent\s+`api\.example\.com`\s/m);
  assert.match(listing, /^gr-[0-9a-f]{6}\s+destination\s+persistent\s+`files\.example\.org`\s/m);
});

test("applying the same item twice changes nothing", () => {
  const s = scene();
  s.run("");
  s.run("apply 4821 1,3");
  const first = readFileSync(path.join(s.state, "grants.json"), "utf8");
  const screen = s.run("");
  assert.doesNotMatch(screen, /^\d+\. Send messages to the channel `discord:#daily-brief`, /m);
  assert.doesNotMatch(screen, /^\d+\. Send data to `api\.example\.com`, /m);
  const store = new Store(s.state);
  const kept = store.loadSetup();
  kept.items = [
    { binding: true, kind: "destination", pattern: "discord:#daily-brief", allows: null, minutes: null, tags: ["config"], proposals: [] },
    { binding: false, kind: "destination", pattern: "api.example.com", allows: null, minutes: null, tags: ["reviews"], proposals: [] },
  ];
  store.saveSetup(kept);
  const reply = s.run("apply 4821");
  assert.ok(reply.includes("1. Already set: channel `discord:#daily-brief`."), reply);
  assert.match(reply, /2\. Already set: destination `api\.example\.com` \(gr-[0-9a-f]{6}, until you revoke it\)\./);
  assert.equal(readFileSync(path.join(s.state, "grants.json"), "utf8"), first);
});

test("apply writes each change and the apply to the traffic log", () => {
  const s = scene();
  s.run("");
  s.run("apply 4821 1,3");
  assert.deepEqual(
    s.records.map((r) => [r.kind, r.op]),
    [
      ["setup", "open"],
      ["grants", "bind_add"],
      ["grants", "grant"],
      ["setup", "apply"],
    ],
  );
  // Opening the screen is recorded as counts only, for feedback mode's setup funnel.
  assert.deepEqual(Object.keys(s.records[0]).sort(), ["items_agent", "items_sentrook", "kind", "op"]);
  for (const r of s.records.slice(1)) assert.deepEqual(r.by, BY);
  assert.deepEqual(s.records.at(-1)!.items, [1, 3]);
});

// The owner's apply reply goes to the owner, not the agent. The agent learns what was set from the setup report, which
// counts the same items the reply listed, so it never says an item is set that the apply did not set.
for (const c of APPLY.cases) {
  test(`after an apply the report counts what the apply reply lists: ${c.name}`, () => {
    const s = scene();
    const dir = s.cfg().stateDir;
    let applied: string | null = null;
    s.run("");
    for (const step of c.steps) {
      const reply = s.run(step.args, step.minutes_later ?? 0);
      if (/^(✅|⚠️|❌) /u.test(reply)) applied = reply;
    }
    const last = setup.lastApply(dir);
    assert.deepEqual(last, c.last_apply === null ? null : { at: last?.at, ...c.last_apply });
    if (applied === null) return;
    const lines = applied.split("\n").filter((l) => /^\d+\. /.test(l));
    const already = lines.filter((l) => /^\d+\. Already set:/.test(l)).length;
    const notSet = lines.filter((l) => /^\d+\. Not set:/.test(l)).length;
    assert.equal(last!.already, already);
    assert.equal(last!.not_set, notSet);
    assert.equal(Object.values(last!.set).reduce((a, b) => a + b, 0), lines.length - already - notSet);
  });
}

test("a chat found already trusted counts as already set", () => {
  const s = scene();
  const dir = s.cfg().stateDir;
  const item = { binding: false, kind: "trusted_chat", pattern: "telegram:-100333", minutes: null, tags: ["reviews"], proposals: [] };
  let reply = "";
  for (let i = 0; i < 2; i++) {
    s.run("");
    const store = new Store(dir);
    store.saveSetup({ ...store.loadSetup(), items: [item] });
    reply = s.run("apply 4821");
  }
  assert.ok(reply.includes("is already trusted"), reply);
  const last = setup.lastApply(dir)!;
  assert.deepEqual([last.set, last.already, last.not_set], [{}, 1, 0]);
});

test("after an apply no screen waits, so the agent never asks to apply it again", () => {
  const s = scene();
  const dir = s.cfg().stateDir;
  assert.deepEqual(setup.screenWaiting(dir, NOW), { items: 0, open_until: null });
  s.run("");
  const waiting = setup.screenWaiting(dir, NOW);
  assert.ok(waiting.items > 0);
  assert.equal(readTime(waiting.open_until)!.getTime(), NOW.getTime() + setup.CODE_TTL_MS);
  s.run("apply 4821 1,2,3");
  assert.deepEqual(setup.screenWaiting(dir, NOW), { items: 0, open_until: null });
  // A screen shown again keeps what the last apply set, and its code expires unused.
  s.run("", 5);
  assert.deepEqual(setup.lastApply(dir)!.set, { destination: 1, provider: 1, "channel binding": 1 });
  assert.deepEqual(setup.screenWaiting(dir, new Date(NOW.getTime() + 40 * 60_000)), { items: 0, open_until: null });
});

test("setup counts as done once the owner applies from the screen, and stays done when it is shown again", () => {
  const s = scene();
  const cfg = s.cfg();
  assert.equal(setup.appliedAt(cfg.stateDir), null);
  assert.equal(setup.statusLine(null, CMD), "not done yet (nothing applied from /sentrook setup)");
  s.run("");
  assert.equal(setup.appliedAt(cfg.stateDir), null, "showing the screen is not setting anything");
  assert.ok(s.run("apply 0000").startsWith("That is not the code on the setup list"));
  assert.equal(setup.appliedAt(cfg.stateDir), null, "a refused apply sets nothing");
  s.run("apply 4821 1");
  assert.deepEqual(setup.appliedAt(cfg.stateDir), NOW);
  assert.equal(setup.statusLine(NOW, CMD), `done, last applied from /sentrook setup ${NOW.toISOString().slice(0, 16).replace("T", " ")} UTC`);
  s.run("");
  assert.deepEqual(setup.appliedAt(cfg.stateDir), NOW, "a later screen keeps it");
});

test("status says whether setup was done, so the agent need not ask again in another chat", async () => {
  const s = scene();
  const env = { OPENCLAW_STATE_DIR: s.oc, HOME: s.oc };
  const status = async () => runSentrookCommand("status", { pluginConfig: {}, env });
  assert.match(await status(), /^setup: not done yet \(nothing applied from \/sentrook setup\)$/m);
  s.run("");
  s.run("apply 4821 1");
  assert.match(await status(), /^setup: done, last applied from \/sentrook setup \d{4}-\d\d-\d\d \d\d:\d\d UTC$/m);
});

test("nine unapproved reviews give no evidence", () => {
  const s = scene();
  const cfg = s.cfg();
  const ev = setup.readEvidence(cfg.trafficLog.path, cfg.reviewAt, NOW);
  const counted = Object.fromEntries([...ev.approved.values()].map((e) => [e.grant.pattern, e.count]));
  assert.deepEqual(counted, { "api.example.com": 3, "files.example.org": 2 });
  assert.deepEqual([...ev.exposed], ["s_0000000000a4"]);
  assert.deepEqual(
    setup.approvedSuggestions(ev).map((e) => e.grant.pattern),
    ["api.example.com", "files.example.org"],
  );
});

test("a broader pattern never inherits the count", () => {
  const cfg = scene().cfg();
  const ev = setup.readEvidence(cfg.trafficLog.path, cfg.reviewAt, NOW);
  assert.equal(ev.backing({ kind: "destination", pattern: "files.example.org" })?.count, 2);
  assert.equal(ev.backing({ kind: "destination", pattern: "*.example.org" }), null);
  assert.equal(ev.backing({ kind: "destination", pattern: "*.example.com" }), null);
});

test("no attended item ever appears", () => {
  const screen = scene().run("").toLowerCase();
  assert.ok(!screen.includes("attended") && !screen.includes("telegram"));
});

test("nothing to set up", () => {
  const oc = mkdtempSync(path.join(tmpdir(), "sentrook-setup-"));
  const cfg = resolveConfig({}, { OPENCLAW_STATE_DIR: oc });
  const src = { openclawDir: oc, hostConfig: {} };
  assert.equal(setup.run(cfg, "", BY, NOW, CMD, () => undefined, () => undefined, src), "Sentrook setup: nothing to set up right now. Sentrook found nothing new, and the agent has added nothing for you to review.");
  assert.equal(new Store(cfg.stateDir).loadSetup().code, null);
  assert.ok(setup.run(cfg, "apply 0000", BY, NOW, CMD, () => undefined, () => undefined, src).startsWith("That is not the code on the setup list"));
});

test("each screen has a new code", () => {
  const s = scene();
  const cfg = s.cfg();
  const codes = new Set<string>();
  for (let i = 0; i < 5; i++) {
    const reply = setup.run(cfg, "", BY, NOW, CMD, () => undefined, () => undefined, { openclawDir: s.oc, hostConfig: {} });
    codes.add(/apply ([0-9]{4})\n/.exec(reply)![1]!);
    assert.ok(codes.has(new Store(cfg.stateDir).loadSetup().code));
  }
  assert.ok(codes.size > 1);
});

test("an unreadable proposals file is said", () => {
  const s = scene();
  writeFileSync(path.join(s.state, "proposals.json"), "[1, 2");
  const screen = s.run("");
  assert.ok(screen.includes("The agent's proposals could not be read, so none are shown."));
  assert.ok(!screen.includes("p-a1b2c3"));
});

test("a proposal lasts a day at most", () => {
  const s = scene();
  const raw = JSON.parse(readFileSync(path.join(s.state, "proposals.json"), "utf8"));
  for (const p of raw.proposals) p.expires_at = "2027-01-01T00:00:00Z";
  writeFileSync(path.join(s.state, "proposals.json"), JSON.stringify(raw));
  const later = new Date(NOW.getTime() + (22 * 60 + 30) * 60_000);
  assert.deepEqual(
    setup.loadProposals(s.state, later)!.map((p) => p.id),
    ["p-d4e5f6", "p-b0b0b0"],
  );
});

test("a write after the owner lost authority stops before anything changes", () => {
  const s = scene();
  s.run("");
  const before = readFileSync(path.join(s.state, "grants.json"), "utf8");
  assert.throws(
    () =>
      setup.run(s.cfg(), "apply 4821", BY, NOW, CMD, () => undefined, () => {
        throw new Error("stale_owner");
      }, { openclawDir: s.oc, hostConfig: {} }),
    /stale_owner/,
  );
  assert.equal(readFileSync(path.join(s.state, "grants.json"), "utf8"), before);
  assert.equal(new Store(s.state).loadSetup().code, META.code);
});

// ---- the command --------------------------------------------------------------------------------------------------

test("setup is an owner command, refused without the owner, on chat and the command line", async () => {
  const o = OWNER_SUBCOMMANDS.setup!;
  assert.equal(o.cliRest, true);
  assert.match(await o.run({ pluginConfig: {}, env: {} }, ""), /^Only the owner can run \/sentrook setup/);
  assert.match(await o.run({ pluginConfig: {}, env: {} }, "apply 4821"), /^Only the owner can run \/sentrook setup/);
  assert.equal(await runSentrookCommand("setup", { pluginConfig: {}, env: {} }), refusal("setup"));
  const s = scene();
  const records: unknown[] = [];
  const ctx = {
    pluginConfig: { reviewAt: 45 },
    env: { OPENCLAW_STATE_DIR: s.oc, HOME: s.oc },
    owner: { by: BY, beforeWrite: () => undefined, record: (r: unknown) => records.push(r) },
    hostConfig: {},
    openclawDir: s.oc,
  };
  const reply = await o.run(ctx, "");
  assert.ok(reply.startsWith("Sentrook setup: "), reply);
  const code = /\/sentrook setup apply ([0-9]{4})\n/.exec(reply)![1];
  const applied = await o.run(ctx, `apply ${code} 1`);
  assert.equal(applied.split("\n")[1], "1. Channel binding added: `discord:#daily-brief` (until you remove it).");
});

test("the registered /sentrook setup reads OpenClaw's MCP servers and job store, and runs from the owner's own DM", async () => {
  const { default: plugin } = await import("./index.ts");
  const s = scene();
  const saved = { OPENCLAW_STATE_DIR: process.env.OPENCLAW_STATE_DIR, HOME: process.env.HOME };
  process.env.OPENCLAW_STATE_DIR = s.oc;
  try {
    const commands: Record<string, any> = {};
    plugin.register({
      pluginConfig: { reviewAt: 45 },
      config: { mcp: { servers: JSON.parse(read("mcp-servers.json")) } },
      registrationMode: "full",
      logger: { info: () => undefined, warn: () => undefined, error: () => undefined },
      on: () => undefined,
      registerCommand: (def: any) => {
        commands[def.name] = def;
      },
    } as any);
    const def = verbCommand(commands, "setup");
    assert.deepEqual(def.requiredScopes, ["operator.admin"]);
    // A chat sender holds no gateway scopes; the host marks the owner's own DM with senderIsOwner.
    // Under OpenClaw's default `session.dmScope: "main"`, the owner's DM runs in the agent's main session.
    const dm = (args: string) => ({
      senderId: "123",
      channel: "telegram",
      sessionKey: "agent:main:main",
      senderIsOwner: true,
      assertOwnerCurrent: () => undefined,
      args,
    });
    const screen = String((await def.handler(dm(""))).text);
    assert.ok(screen.includes("1. Send messages to the channel `discord:#daily-brief`"), screen);
    assert.ok(screen.includes("From your config: MCP server `notes`."), screen);
    const code = /\/sentrook setup apply ([0-9]{4})\n/.exec(screen)![1];
    const reply = String((await def.handler(dm(`apply ${code} 2`))).text);
    assert.match(reply, /^2\. Granted gr-[0-9a-f]{6}: provider `npm:@example\/notes-mcp` \(persistent, until you revoke it\)/m);
    const added = JSON.parse(readFileSync(path.join(s.state, "grants.json"), "utf8")).grants.at(-1);
    assert.deepEqual(added.set_by.basis, ["sender_is_owner"]);
    assert.equal(added.set_by.channel, "telegram");
    const refused = String((await def.handler({ ...dm(`apply ${code} 1`), senderIsOwner: false })).text);
    assert.match(refused, /^Only the owner can run \/sentrook setup/);
    // OpenClaw marks the owner as the owner in a group room too: the list, and applying it, stay out of the room.
    const before = readFileSync(path.join(s.state, "grants.json"), "utf8");
    for (const sessionKey of ["agent:main:telegram:group:-1001234567890", "agent:main:discord:channel:123456"]) {
      for (const args of ["", `apply ${code} 1`]) {
        const reply = String((await def.handler({ ...dm(args), sessionKey })).text);
        assert.equal(reply, roomRefusal("setup"));
      }
    }
    assert.equal(readFileSync(path.join(s.state, "grants.json"), "utf8"), before);
    const log = readFileSync(path.join(s.state, "traffic.jsonl"), "utf8").trim().split("\n").map((l) => JSON.parse(l));
    assert.equal(log.filter((r) => r.kind === "command" && r.verb === "setup" && r.reason === "group_chat").length, 4);
    // The owner's own DM names itself as one.
    assert.ok(String((await def.handler({ ...dm(""), sessionKey: "agent:main:telegram:direct:123" })).text).startsWith("Sentrook setup: "));
  } finally {
    for (const [k, v] of Object.entries(saved)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  }
});

test("/sentrook setup refuses a chat it cannot tell from a room and a main session rooms share; the command line still works", async () => {
  const { default: plugin } = await import("./index.ts");
  const s = scene();
  const saved = { OPENCLAW_STATE_DIR: process.env.OPENCLAW_STATE_DIR };
  process.env.OPENCLAW_STATE_DIR = s.oc;
  try {
    const commands: Record<string, any> = {};
    // Rooms routed into the agent's main session: the main key no longer says a DM.
    plugin.register({
      pluginConfig: { reviewAt: 45 },
      config: { session: { groupScope: "main" } },
      registrationMode: "full",
      logger: { info: () => undefined, warn: () => undefined, error: () => undefined },
      on: () => undefined,
      registerCommand: (def: any) => {
        commands[def.name] = def;
      },
    } as any);
    const def = verbCommand(commands, "setup");
    const owner = { senderIsOwner: true, assertOwnerCurrent: () => undefined, args: "" };
    const text = async (ctx: Record<string, unknown>) => String((await def.handler({ ...owner, ...ctx })).text);
    // A group message on the main key, a chat channel with no session key, a reply address that names no person.
    for (const ctx of [
      { senderId: "123", channel: "telegram", sessionKey: "agent:main:main" },
      { senderId: "123", channel: "telegram" },
      { senderId: "U1", channel: "slack", to: "slack:C123" },
    ]) {
      assert.equal(await text(ctx), roomRefusal("setup"), JSON.stringify(ctx));
    }
    // The owner's own DM, by its own key, or a thread in it.
    assert.ok((await text({ senderId: "123", channel: "telegram", sessionKey: "agent:main:telegram:direct:123" })).startsWith("Sentrook setup: "));
    assert.ok((await text({ senderId: "123", channel: "telegram", sessionKey: "agent:main:telegram:direct:123:topic:7" })).startsWith("Sentrook setup: "));
    // The Control UI on the main key: its transcript is the rooms' too. A Control UI session of its own works.
    const ui = { senderId: "", channel: "webchat", sessionKey: "agent:main:main", gatewayClientScopes: ["operator.read", "operator.write", "operator.admin"] };
    assert.equal(await text(ui), roomRefusal("setup"));
    assert.equal(await text({ ...ui, gatewayClientScopes: undefined }), roomRefusal("setup"));
    assert.ok((await text({ ...ui, sessionKey: "agent:main:dashboard:abc" })).startsWith("Sentrook setup: "));
    const log = readFileSync(path.join(s.state, "traffic.jsonl"), "utf8").trim().split("\n").map((l) => JSON.parse(l));
    assert.equal(log.filter((r) => r.kind === "command" && r.verb === "setup" && r.reason === "unknown_chat").length, 5);
    // The command line has no chat: it is the machine's owner.
    const o = OWNER_SUBCOMMANDS.setup!;
    const cli = await o.run(
      {
        pluginConfig: { reviewAt: 45 },
        env: { OPENCLAW_STATE_DIR: s.oc },
        owner: { by: BY, beforeWrite: () => undefined, record: () => undefined },
        hostConfig: { session: { groupScope: "main" } },
        openclawDir: s.oc,
      },
      "",
    );
    assert.ok(cli.startsWith("Sentrook setup: "), cli);
  } finally {
    if (saved.OPENCLAW_STATE_DIR === undefined) delete process.env.OPENCLAW_STATE_DIR;
    else process.env.OPENCLAW_STATE_DIR = saved.OPENCLAW_STATE_DIR;
  }
});

test("the apply reply's first line says plainly whether it worked", () => {
  assert.equal(
    setup.applyHeadline(3, 0, 0),
    "✅ Done: Sentrook set 3 items from your setup list and will stop asking you about the work they cover.",
  );
  assert.equal(
    setup.applyHeadline(1, 1, 0),
    "✅ Done: Sentrook set 1 item from your setup list (1 was already set) and will stop asking you about the work they cover.",
  );
  assert.equal(
    setup.applyHeadline(2, 1, 2),
    "⚠️ Partly done: Sentrook set 2 of 5 items from your setup list (1 was already set); 2 could not be set, see below.",
  );
  assert.equal(setup.applyHeadline(0, 1, 0), "✅ Nothing to change: the item you chose was already set.");
  assert.equal(setup.applyHeadline(0, 3, 0), "✅ Nothing to change: every item you chose was already set.");
  assert.equal(setup.applyHeadline(0, 2, 1), "❌ Nothing was set from your setup list (2 were already set): see below for why.");
});

// ---- items a stored grant already lets through for a while --------------------------------------------------------

for (const c of JSON.parse(readFileSync(path.join(FIXTURES, "lifetimes.json"), "utf8")).cases) {
  test(`an item with a stored grant gets the lifetime applied: ${c.name}`, () => {
    const s = scene();
    const put = (file: string, text: string) => writeFileSync(path.join(s.state, file), text);
    put("traffic.jsonl", "");
    put("grants.json", JSON.stringify({ grants: c.grants, bindings: [] }));
    const proposal = {
      id: "p-a1b2c3",
      session_ref: "s_0000000000a1",
      created_at: "2026-11-24T11:00:00Z",
      expires_at: "2026-11-25T11:00:00Z",
      items: c.items,
    };
    put("proposals.json", JSON.stringify({ version: 1, proposals: c.items.length ? [proposal] : [] }));
    writeFileSync(path.join(s.oc, "cron", "jobs.json"), JSON.stringify({ jobs: [] }));
    const run = (args: string) =>
      setup.run(s.cfg(), args, BY, NOW, CMD, (r) => s.records.push(r), () => undefined, {
        openclawDir: s.oc,
        hostConfig: { mcp: { servers: c.mcp_servers ?? {} } },
        code: () => META.code,
      });
    const screen = run("");
    if (c.screen === null) {
      assert.ok(screen.includes("nothing to set up right now"), screen);
      return;
    }
    const block = screen.split("\n\n")[1]!.split("\n").filter((l) => !l.includes("could not check"));
    assert.deepEqual(block, c.screen);
    const lines = run(c.args).split("\n").filter((l) => /^\d+\. /.test(l));
    assert.deepEqual(c.reply.includes("gr-??????") ? lines.map(noIds) : lines, [c.reply]);
    const before = new Map<string, any>(c.grants.map((g: any) => [g.id, g]));
    const after: any[] = JSON.parse(readFileSync(path.join(s.state, "grants.json"), "utf8")).grants;
    assert.deepEqual(
      after.map(({ granted_at, set_by, source, ...g }) => ({ ...g, id: before.has(g.id) ? g.id : "gr-??????" })),
      c.grants_after,
    );
    // an updated grant changes its end date and nothing else
    const drop = ({ expires_at, ...g }: any) => g;
    for (const g of after) if (before.has(g.id)) assert.deepEqual(drop(g), drop(before.get(g.id)));
    const changed = JSON.stringify(after) !== JSON.stringify(c.grants);
    assert.deepEqual(
      s.records.filter((r) => r.kind === "grants").map((r) => r.op),
      changed ? [c.reply.includes("Updated") ? "extend" : "grant"] : [],
    );
    const last = setup.lastApply(s.state)!;
    const set = Object.values(last.set).reduce((a: number, b) => a + Number(b), 0);
    assert.deepEqual([set, last.already], changed ? [1, 0] : [0, 1]);
  });
}
