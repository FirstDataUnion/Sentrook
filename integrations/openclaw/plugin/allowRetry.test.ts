/**
 * Allow on a call held with no cron job or source tells the agent in the held session that it may retry.
 *
 * Such a hold offers `allow` alone: a one-use pass for the exact call, from any unattended run with no job or source.
 * The hold keeps the session key and agent id of the session it was held in (in holds.json only), and
 * `/sentrook allow <id>` also posts a short note there through `runtime.system.enqueueSessionEvent` (OpenClaw 2026.11.5
 * and newer). Older OpenClaw has no way to start a turn in the session that the pass would cover, so nothing is posted
 * there. When the note cannot be posted, only the pass is set and the reply says the agent was not told. A hold on a cron job or with a source, a
 * sub-agent's or heartbeat's hold, `deny` and older holds post nothing. The note's text is shared with the Hermes
 * plugin (`integrations/fixtures/hold/cases.json`, `retry`).
 */

import "./testEnv.testutil.ts";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, beforeEach, test } from "node:test";

import { clearScanTokenCache } from "./auth.ts";
import * as hold from "./hold.ts";
import plugin from "./index.ts";
import { chatCommand } from "./owner.ts";
import * as passes from "./passes.ts";
import { readTime, Store } from "./store.ts";

const FIXTURES = JSON.parse(readFileSync(fileURLToPath(new URL("../../fixtures/hold/cases.json", import.meta.url)), "utf8"));
const RETRY = FIXTURES.retry;
const SEND = FIXTURES.notices[0];
const HELD = { block: true, blockReason: FIXTURES.held_text };
const ONCE = {
  risk: 47,
  enforced: null,
  owner_pass: "once",
  approval_fingerprint: "afp1:message_send|ch:discord:#ops-reports",
  reasons: [{ code: "trigger.scheduled" }, { code: "send.unbound_channel", subject: "E1" }],
};
/** The session key of the webhook run a call is held in, and the conversation it runs. */
const KEY = "agent:main:hook:retry-7f3a";
const SID = "hook-session-1";

const ENV_KEYS = ["OPENCLAW_STATE_DIR", "SENTROOK_DEV_ENDPOINTS", "SENTROOK_SCAN_URL", "SENTROOK_OIDC_ISSUER", "SENTROOK_SCAN_CLIENT_ID", "SENTROOK_SCAN_CLIENT_SECRET", "SENTROOK_MODE"];
const savedEnv: Record<string, string | undefined> = {};
const realFetch = globalThis.fetch;
let stateDir = "";

beforeEach(() => {
  for (const k of ENV_KEYS) savedEnv[k] = process.env[k];
  const dir = mkdtempSync(path.join(tmpdir(), "sentrook-retry-"));
  Object.assign(process.env, {
    OPENCLAW_STATE_DIR: dir,
    SENTROOK_DEV_ENDPOINTS: "1",
    SENTROOK_SCAN_URL: "http://scan.test",
    SENTROOK_OIDC_ISSUER: "http://idp.test",
    SENTROOK_SCAN_CLIENT_ID: "client",
    SENTROOK_SCAN_CLIENT_SECRET: "secret-value",
  });
  delete process.env.SENTROOK_MODE;
  stateDir = path.join(dir, "sentrook");
  clearScanTokenCache();
  globalThis.fetch = (async (input: any, init?: RequestInit) => {
    const url = String(input);
    const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
    if (url.endsWith("/.well-known/openid-configuration")) return json(200, { token_endpoint: "http://idp.test/oauth/token" });
    if (url.endsWith("/oauth/token")) return json(200, { access_token: "tok", expires_in: 600 });
    if (url === "http://scan.test/scan") {
      const planir = JSON.parse(String(init?.body));
      return json(200, { ...SEND.response, ...ONCE, request_id: planir.request_id, state: `state-${planir.session.step}` });
    }
    throw new Error(`unexpected fetch ${url}`);
  }) as typeof fetch;
});
afterEach(() => {
  for (const k of ENV_KEYS) {
    if (savedEnv[k] === undefined) delete process.env[k];
    else process.env[k] = savedEnv[k];
  }
  globalThis.fetch = realFetch;
});

const DM = {
  senderId: "100200300",
  channel: "telegram",
  accountId: "default",
  senderIsOwner: true,
  assertOwnerCurrent: () => undefined,
  sessionKey: "agent:main:telegram:direct:100200300",
  sessionId: "D1",
};

/** What a fake `runtime.system` was asked, in order. */
type Calls = Array<[string, ...unknown[]]>;

/** OpenClaw 2026.12's `enqueueSessionEvent`: a receipt at once, admission later. */
function sessionEvents(calls: Calls, admit: () => Promise<{ ok: boolean; error?: string }> = async () => ({ ok: true })) {
  return {
    enqueueSessionEvent: (text: string, opts: unknown) => {
      calls.push(["enqueueSessionEvent", text, opts]);
      return { id: "ev-1", cancel: () => undefined, accepted: admit(), settled: new Promise(() => undefined) };
    },
    // present on 2026.12 too, and passive there: never used when the session-event method exists
    enqueueSystemEvent: (...args: unknown[]) => {
      calls.push(["enqueueSystemEvent", ...args]);
      return true;
    },
  };
}

/** OpenClaw 2026.9's system events and heartbeat wake, which the plugin never uses for the note. */
function systemEvents(calls: Calls, queued = true, wake: "requestHeartbeat" | "requestHeartbeatNow" | null = "requestHeartbeat") {
  const system: Record<string, unknown> = {
    enqueueSystemEvent: (...args: unknown[]) => {
      calls.push(["enqueueSystemEvent", ...args]);
      return queued;
    },
  };
  if (wake) system[wake] = (opts: unknown) => calls.push([wake, opts]);
  return system;
}

function registered(system: unknown = undefined) {
  const on: Record<string, any[]> = {};
  const commands: Record<string, any> = {};
  const sent: any[] = [];
  plugin.register({
    pluginConfig: {},
    registrationMode: "full",
    config: { tools: { exec: { mode: "full" } } },
    logger: { info: () => undefined, warn: () => undefined, error: () => undefined },
    on: (hook: string, h: any) => (on[hook] ??= []).push(h),
    registerCommand: (def: any) => {
      commands[def.name] = def;
    },
    runtime: {
      channel: { outbound: { loadAdapter: async (channel: string) => ({ sendText: async (req: any) => sent.push({ channel, ...req }) }) } },
      ...(system === undefined ? {} : { system }),
    },
  } as any);
  const fire = async (hook: string, event: any, ctx: any) => {
    let out: any;
    for (const h of on[hook] ?? []) out = await h(event, ctx);
    return out;
  };
  const records = (kind: string) => traffic().filter((r) => r.kind === kind);
  let calls = 0;
  /** One send in a run with `ctx`, after the agent hooks OpenClaw fires before it. */
  const send = async (ctx: Record<string, unknown>) => {
    const id = `c${++calls}`;
    await fire("before_prompt_build", { runId: ctx.runId, prompt: "post the brief" }, ctx);
    await fire("before_agent_run", { runId: ctx.runId, prompt: "post the brief" }, ctx);
    const out = await fire(
      "before_tool_call",
      { toolName: "message", toolCallId: id, runId: ctx.runId, params: { action: "send", channel: "discord", target: "#ops-reports", message: "Daily brief" } },
      { sessionKey: ctx.sessionKey, sessionId: ctx.sessionId, agentId: ctx.agentId, runId: ctx.runId },
    );
    await hold.waitForNotices();
    return { out, rec: records("scan").at(-1) };
  };
  /** A webhook run (trigger `event`, no source OpenClaw names) in session `key`, conversation `sid`. */
  const hook = (n: number, key = KEY, sid = SID, extra: Record<string, unknown> = {}) =>
    send({ sessionKey: key, sessionId: sid, agentId: "main", runId: `r-hook-${n}`, trigger: "event", ...extra });
  const command = async (name: string, args: string) => (await commands[name].handler({ ...DM, args })).text as string;
  return { fire, sent, records, send, hook, command };
}

const traffic = (): any[] =>
  readFileSync(path.join(stateDir, "traffic.jsonl"), "utf8")
    .trim()
    .split("\n")
    .map((l) => JSON.parse(l));
const holds = () => JSON.parse(readFileSync(path.join(stateDir, "holds.json"), "utf8")).holds;
const stored = () => {
  const file = path.join(stateDir, "passes.json");
  return existsSync(file) ? JSON.parse(readFileSync(file, "utf8")).passes : [];
};
const noteFor = (h: any) => passes.fill(RETRY.note, { tool: h.tool, what: h.description ? ` (${h.description})` : "" });
const replyOf = (outcome: string, p: any) =>
  passes.fill(hold.RETRY_REPLIES[outcome]!, { until: passes.show(readTime(p.expires_at)!), passes: "/sentrook passes", allow: "/sentrook allow", pass: p.id });

async function withNotify(system: unknown = undefined) {
  const r = registered(system);
  await r.command("sentrook", "notify here");
  return r;
}

// ---- the shared note -------------------------------------------------------------------------------------------

test("the retry note: the shared texts, the tool and description cleaned of chat markup and capped", () => {
  for (const c of RETRY.cases) assert.equal(hold.retryNoteText({ tool: c.tool, description: c.description }), c.note, c.tool);
  assert.equal(hold.RETRY_NOTE, RETRY.note);
  const long = hold.retryNoteText({ tool: "t".repeat(80), description: "d".repeat(200) });
  assert.ok(long.includes(` ${"t".repeat(60)} call `) && !long.includes("t".repeat(61)), long);
  assert.ok(long.includes(`(${"d".repeat(160)})`) && !long.includes("d".repeat(161)), long);
});

// ---- must fire ---------------------------------------------------------------------------------------------------

test("OpenClaw 2026.11.5 and newer: allow posts one note into the held session; the retry passes once and the next call is held", async () => {
  const calls: Calls = [];
  const r = await withNotify(sessionEvents(calls));
  let { out, rec } = await r.hook(1);
  assert.deepEqual(out, HELD);
  assert.deepEqual(rec.hold.offers, ["allow"]);
  const [entry] = holds();
  assert.deepEqual([entry.session_key, entry.agent_id, entry.session_id], [KEY, "main", SID]);
  const answer = await r.command("sentrook", `allow ${rec.hold.id}`);
  const [p] = stored();
  assert.equal(answer, replyOf("posted", p));
  assert.doesNotMatch(answer, /from that session|bound to/, "the pass is not bound to the session");
  assert.deepEqual(calls, [["enqueueSessionEvent", noteFor(entry), { agentId: "main", sessionKey: KEY }]]);
  assert.deepEqual(
    r.records("retry_note").map(({ ts: _ts, ...x }) => x),
    [{ kind: "retry_note", hold_id: rec.hold.id, pass_id: p.id, outcome: "posted", by: r.records("retry_note")[0].by }],
  );
  assert.equal(r.records("retry_note")[0].by.channel, "telegram");
  // The note starts an event turn in the same session: the agent makes the call again, unchanged.
  ({ out, rec } = await r.hook(2));
  assert.equal(out, undefined);
  assert.equal(rec.decision, "allowed_by_pass");
  assert.deepEqual(stored(), [], "used up");
  ({ out } = await r.hook(3));
  assert.deepEqual(out, HELD);
  assert.equal(calls.length, 1, "nothing more is posted");
});

test("OpenClaw before session events: nothing is posted, the reply says so, and the pass still works", async () => {
  // A queued system line and a heartbeat wake would run the retry as a heartbeat, which the exact pass does not cover.
  const systems: Array<[string, unknown]> = [
    ["system events and heartbeat wake (2026.9)", "events"],
    ["no session-event or system-event method", {}],
    ["no runtime.system at all", undefined],
  ];
  for (const [name, given] of systems) {
    const calls: Calls = [];
    const system = given === "events" ? systemEvents(calls, true, "requestHeartbeat") : given;
    const r = await withNotify(system);
    const { rec } = await r.hook(1, `${KEY}-${name.length}`);
    const answer = await r.command("sentrook", `allow ${rec.hold.id}`);
    const p = stored().at(-1);
    assert.equal(answer, replyOf("unsupported", p), name);
    assert.deepEqual(calls, [], name);
    assert.equal(r.records("retry_note").at(-1).outcome, "unsupported", name);
    assert.equal((await r.hook(2, `${KEY}-${name.length}`)).out, undefined, name);
  }
});

test("the agent id comes from the session key when the hook context has none", async () => {
  const calls: Calls = [];
  const r = await withNotify(sessionEvents(calls));
  const { rec } = await r.send({ sessionKey: "agent:ops:hook:x1", sessionId: "s-ops", runId: "r-ops", trigger: "event" });
  assert.equal(holds()[0].agent_id, "ops");
  await r.command("sentrook", `allow ${rec.hold.id}`);
  assert.deepEqual((calls[0]![2] as any), { agentId: "ops", sessionKey: "agent:ops:hook:x1" });
});

// ---- must stay silent --------------------------------------------------------------------------------------------

test("a note OpenClaw does not take: the pass is set and the reply says the agent was not told", async () => {
  const systems: Array<[string, unknown]> = [
    ["admission refused", sessionEvents([], async () => ({ ok: false, error: "Session event origin is missing" }))],
    ["admission rejects", sessionEvents([], () => Promise.reject(new Error("gone")))],
    [
      "enqueue throws",
      {
        enqueueSessionEvent: () => {
          throw new Error("Plugin system owner is no longer active.");
        },
      },
    ],
  ];
  for (const [name, system] of systems) {
    const r = await withNotify(system);
    const { rec } = await r.hook(1, `${KEY}-${name.length}`);
    const answer = await r.command("sentrook", `allow ${rec.hold.id}`);
    const p = stored().at(-1);
    assert.equal(answer, replyOf("refused", p), name);
    assert.deepEqual([p.kind, p.uses, p.job_ref, p.source_ref], ["allow", "once", null, null], name);
    assert.equal(r.records("retry_note").at(-1).outcome, "refused", name);
    // the pass works as before
    assert.equal((await r.hook(2, `${KEY}-${name.length}`)).out, undefined, name);
  }
});

test("a hold that kept no session key (an earlier version's): the old reply and no record", async () => {
  const calls: Calls = [];
  const r = await withNotify(sessionEvents(calls));
  const { rec } = await r.hook(1);
  const file = path.join(stateDir, "holds.json");
  const data = JSON.parse(readFileSync(file, "utf8"));
  for (const h of data.holds) {
    delete h.session_key;
    delete h.agent_id;
    delete h.session_id;
  }
  writeFileSync(file, JSON.stringify(data));
  const answer = await r.command("sentrook", `allow ${rec.hold.id}`);
  const [p] = stored();
  assert.equal(
    answer,
    `The next identical call from an unattended run may go through once, until ${passes.show(readTime(p.expires_at)!)}. Sentrook does not run the held call itself. Undo: /sentrook passes revoke ${p.id}.`,
  );
  assert.equal(answer, replyOf("none", p));
  assert.deepEqual(calls, []);
  assert.deepEqual(r.records("retry_note"), []);
});

test("the chat has started another conversation since: no note, and the reply says so", async () => {
  const calls: Calls = [];
  const r = await withNotify(sessionEvents(calls));
  const { rec } = await r.hook(1);
  // a turn of the same session key in another conversation (after /new or a reset)
  await r.fire("before_agent_run", { runId: "r-new", prompt: "hello" }, { sessionKey: KEY, sessionId: "hook-session-2", agentId: "main", runId: "r-new", trigger: "event" });
  const answer = await r.command("sentrook", `allow ${rec.hold.id}`);
  const [p] = stored();
  assert.equal(answer, replyOf("moved", p));
  assert.deepEqual(calls, []);
  assert.equal(r.records("retry_note")[0].outcome, "moved");
});

test("a key whose conversation is unknown, or the same, is posted to", async () => {
  const calls: Calls = [];
  const r = await withNotify(sessionEvents(calls));
  const { rec } = await r.hook(1);
  await r.fire("before_agent_run", { runId: "r-same", prompt: "hi" }, { sessionKey: KEY, sessionId: SID, agentId: "main", runId: "r-same" });
  assert.equal(new Store(stateDir).sessionOfKey(KEY), SID);
  assert.equal(new Store(stateDir).sessionOfKey("agent:main:never"), null);
  await r.command("sentrook", `allow ${rec.hold.id}`);
  assert.equal(calls.length, 1);
});

test("answered from the command line: the pass is set, and the reply says only a chat answer tells the agent", async () => {
  const calls: Calls = [];
  const r = await withNotify(sessionEvents(calls));
  const { rec } = await r.hook(1);
  const by = { basis: ["local_terminal"], channel: null, sender_ref: null };
  const done = await hold.answer(stateDir, "allow", rec.hold.id, by, new Date(), chatCommand, () => undefined, () => undefined, null, null);
  const [p] = stored();
  assert.equal(done.reply, replyOf("no_route", p));
  assert.match(done.reply, /openclaw sentrook allow/);
  assert.deepEqual(calls, []);
});

test("holds on a cron job, a cron run with no job id, a heartbeat or a sub-agent keep no session key and post nothing", async () => {
  const calls: Calls = [];
  const r = await withNotify(sessionEvents(calls));
  const cron = await r.send({ sessionKey: "agent:main:cron:c1", sessionId: "cron-1", agentId: "main", runId: "r-cron", trigger: "cron", inputProvenance: { kind: "cron", jobId: "job-j" } });
  const beat = await r.send({ sessionKey: "agent:main:main", sessionId: "beat-1", agentId: "main", runId: "r-beat", trigger: "heartbeat" });
  // a cron run whose job id OpenClaw did not give: no job to bind to, but still a cron run, never a session to post into
  const nojob = await r.send({ sessionKey: "agent:main:cron:c2", sessionId: "cron-2", agentId: "main", runId: "r-cron-2", trigger: "cron" });
  // a sub-agent whose spawn OpenClaw did not report: no source either, but its session is not its own agent's
  const sub = await r.send({
    sessionKey: "agent:main:subagent:none-1",
    sessionId: "sub-1",
    agentId: "main",
    runId: "r-sub",
    trigger: "user",
    inputProvenance: { kind: "inter_session", sourceRole: "subagent" },
  });
  for (const made of [cron, beat, nojob, sub]) assert.deepEqual(made.out, HELD);
  assert.deepEqual(sub.rec.hold.offers, ["allow"]);
  for (const h of holds()) assert.deepEqual([h.session_key, h.agent_id, h.session_id], [undefined, undefined, undefined], h.where);
  for (const made of [cron, beat, nojob, sub]) await r.command("sentrook", `allow ${made.rec.hold.id}`);
  assert.deepEqual(calls, []);
  assert.deepEqual(r.records("retry_note"), []);
});

test("deny and allow always on a hold with no job or source are refused and post nothing", async () => {
  const calls: Calls = [];
  const r = await withNotify(sessionEvents(calls));
  const { rec } = await r.hook(1);
  assert.match(await r.command("sentrook", `deny ${rec.hold.id}`), /no cron job or other source/);
  assert.match(await r.command("sentrook", `allow ${rec.hold.id} always`), /no cron job or other source/);
  assert.deepEqual(calls, []);
  assert.equal(holds().length, 1, "still waiting");
});

test("the session key never reaches the traffic log, why, status or the passes list", async () => {
  const calls: Calls = [];
  const r = await withNotify(sessionEvents(calls));
  const { rec } = await r.hook(1);
  const why = await r.command("sentrook", `why ${rec.hold.id}`);
  const status = await r.command("sentrook", "status");
  await r.command("sentrook", `allow ${rec.hold.id}`);
  const listed = await r.command("sentrook", "passes");
  const log = readFileSync(path.join(stateDir, "traffic.jsonl"), "utf8");
  for (const [name, text] of [["traffic log", log], ["why", why], ["status", status], ["passes", listed], ["passes file", JSON.stringify(stored())]]) {
    assert.ok(!text!.includes(KEY) && !text!.includes("retry-7f3a"), `${name} names the session key`);
    assert.ok(!text!.includes("session_key") && !text!.includes(SID), `${name} carries the hold's session fields`);
  }
  assert.deepEqual(Object.keys(r.records("retry_note")[0]).sort(), ["by", "hold_id", "kind", "outcome", "pass_id", "ts"]);
  assert.equal(calls.length, 1);
});

// ---- the host call itself ------------------------------------------------------------------------------------------

test("postNote: an admission still pending after the wait counts as posted; a receipt with no admission does not", async () => {
  const pending = { enqueueSessionEvent: () => ({ accepted: new Promise(() => undefined), settled: new Promise(() => undefined) }) };
  assert.equal(await hold.postNote(pending, { sessionKey: KEY, agentId: "main" }, "note", 20), "posted");
  const odd = { enqueueSessionEvent: () => ({}) };
  assert.equal(await hold.postNote(odd, { sessionKey: KEY, agentId: "main" }, "note", 20), "refused");
  assert.equal(await hold.postNote(null, { sessionKey: KEY, agentId: "main" }, "note", 20), "unsupported");
  // a host that returns a promise of the receipt: still read; one that rejects is refused, never left unhandled
  const later = { enqueueSessionEvent: async () => ({ accepted: Promise.resolve({ ok: true }), settled: new Promise(() => undefined) }) };
  assert.equal(await hold.postNote(later, { sessionKey: KEY, agentId: "main" }, "note", 20), "posted");
  const rejects = { enqueueSessionEvent: () => Promise.reject(new Error("replaced")) };
  assert.equal(await hold.postNote(rejects, { sessionKey: KEY, agentId: "main" }, "note", 20), "refused");
});
