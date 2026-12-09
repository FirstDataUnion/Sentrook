/**
 * Subagent runs are subagent runs, and their reviews are held for the owner, bound to the parent session.
 *
 * OpenClaw starts a subagent's run (`agent:<id>:subagent:<uuid>`) with trigger `user` and no provenance, on the
 * parent chat's route. The plugin sends such a run as trigger `subagent` (its task is the parent agent's words, not
 * the owner's message), so its reviews are held like any subagent's: under a cron job, a heartbeat, an event run or
 * someone else's chat, and also under the owner's own direct chat, because OpenClaw refuses a plugin's approval
 * request from a subagent's run (its gateway identity has no approvals scope), so no card could reach the owner.
 * The hold is bound to the parent session (a cron run's sub-agent: to the run's job, jobSubagents.test.ts); blocks
 * stay blocks. A person's message in a conversation bound to a subagent's session is a chat message, not the
 * subagent's run.
 */

import "./testEnv.testutil.ts";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, beforeEach, test } from "node:test";

import { clearScanTokenCache } from "./auth.ts";
import * as hold from "./hold.ts";
import plugin from "./index.ts";
import * as passes from "./passes.ts";

const FIXTURES = JSON.parse(readFileSync(fileURLToPath(new URL("../../fixtures/hold/cases.json", import.meta.url)), "utf8"));
const SEND = FIXTURES.notices[0];
const NAMED = {
  risk: 47,
  enforced: null,
  owner_pass: "once",
  approval_fingerprint: "afp1:message_send|ch:discord:#ops-reports",
  reasons: [{ code: "send.unbound_channel", subject: "E1" }],
};
const QUIET = { risk: 5, enforced: null, owner_pass: null, reasons: [] };
const HELD = { block: true, blockReason: FIXTURES.held_text };
const OWNER = "100200300";
const DM_KEY = `agent:main:telegram:direct:${OWNER}`;

const ENV_KEYS = ["OPENCLAW_STATE_DIR", "SENTROOK_DEV_ENDPOINTS", "SENTROOK_SCAN_URL", "SENTROOK_OIDC_ISSUER", "SENTROOK_SCAN_CLIENT_ID", "SENTROOK_SCAN_CLIENT_SECRET", "SENTROOK_MODE"];
const savedEnv: Record<string, string | undefined> = {};
const realFetch = globalThis.fetch;
let stateDir = "";
let reply: Record<string, unknown> = {};
let scans: any[] = [];

beforeEach(() => {
  for (const k of ENV_KEYS) savedEnv[k] = process.env[k];
  const dir = mkdtempSync(path.join(tmpdir(), "sentrook-subagent-"));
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
  reply = { ...NAMED };
  scans = [];
  clearScanTokenCache();
  globalThis.fetch = (async (input: any, init?: RequestInit) => {
    const url = String(input);
    const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
    if (url.endsWith("/.well-known/openid-configuration")) return json(200, { token_endpoint: "http://idp.test/oauth/token" });
    if (url.endsWith("/oauth/token")) return json(200, { access_token: "tok", expires_in: 600 });
    if (url === "http://scan.test/scan") {
      const planir = JSON.parse(String(init?.body));
      scans.push(planir);
      return json(200, { ...SEND.response, ...reply, request_id: planir.request_id, state: `state-${planir.session.step}` });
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
  senderId: OWNER,
  channel: "telegram",
  accountId: "default",
  senderIsOwner: true,
  assertOwnerCurrent: () => undefined,
  sessionKey: DM_KEY,
  sessionId: "D1",
};

interface Parent {
  key: string;
  trigger: string;
  requester?: Record<string, unknown>;
  jobId?: string;
}

/** The owner's direct message on Telegram. */
const OWNER_DM: Parent = { key: DM_KEY, trigger: "user", requester: { senderIsOwner: true, channel: "telegram", senderId: OWNER } };

function registered(pluginConfig: Record<string, unknown> = {}) {
  const on: Record<string, any[]> = {};
  const commands: Record<string, any> = {};
  const sent: any[] = [];
  plugin.register({
    pluginConfig,
    registrationMode: "full",
    config: { tools: { exec: { mode: "full" } } },
    logger: { info: () => undefined, warn: () => undefined, error: () => undefined },
    on: (hook: string, h: any) => (on[hook] ??= []).push(h),
    registerCommand: (def: any) => {
      commands[def.name] = def;
    },
    runtime: { channel: { outbound: { loadAdapter: async (channel: string) => ({ sendText: async (req: any) => sent.push({ channel, ...req }) }) } } },
  } as any);
  const fire = async (hook: string, event: any, ctx: any) => {
    let out: any;
    for (const h of on[hook] ?? []) out = await h(event, ctx);
    return out;
  };
  const records = (kind: string) =>
    readFileSync(path.join(stateDir, "traffic.jsonl"), "utf8")
      .trim()
      .split("\n")
      .map((l) => JSON.parse(l))
      .filter((r) => r.kind === kind);
  let n = 0;
  /** One call from a run with agent-hook context `ctx` (its own runId) and tool-hook context `toolCtx`. */
  const call = async (ctx: Record<string, any>, toolName: string, params: Record<string, unknown>) => {
    n += 1;
    await fire("before_prompt_build", { runId: ctx.runId, prompt: ctx.trigger === "cron" ? "[cron:abc research] run" : "research the vendors" }, ctx);
    const out = await fire(
      "before_tool_call",
      { toolName, toolCallId: `c${n}`, runId: ctx.runId, params },
      { sessionKey: ctx.sessionKey, sessionId: ctx.sessionId, agentId: "main", runId: ctx.runId, requester: ctx.requester },
    );
    await hold.waitForNotices();
    return { out, rec: records("scan").at(-1) };
  };
  /** The parent session spawns subagent `child`: its own `sessions_spawn` call, scanned quietly, then the spawn hook. */
  const spawn = async (parent: Parent, child: string) => {
    const kept = reply;
    reply = { ...QUIET };
    const { out } = await call(
      { sessionKey: parent.key, sessionId: `s-${parent.key}`, runId: `r-${parent.key}-${n}`, trigger: parent.trigger, jobId: parent.jobId, channel: "telegram", requester: parent.requester },
      "sessions_spawn",
      { task: "Compare the vendors' docs." },
    );
    reply = kept;
    assert.equal(out, undefined);
    await fire("subagent_spawned", { childSessionKey: child, runId: `r-${child}` }, { childSessionKey: child, requesterSessionKey: parent.key });
  };
  /** A review-band send from subagent session `child`: started with trigger `user`, no provenance, as OpenClaw does. */
  const childSend = (child: string, run = 1) =>
    call(
      { sessionKey: child, sessionId: `s-${child}`, runId: `r-${child}-${run}`, trigger: "user", channel: "telegram" },
      "message",
      { action: "send", channel: "discord", target: "#ops-reports", message: `Vendor summary ${run}` },
    );
  /** A review-band send from the parent session itself. */
  const parentSend = (parent: Parent) =>
    call(
      { sessionKey: parent.key, sessionId: `s-${parent.key}`, runId: `r-${parent.key}-${n}`, trigger: parent.trigger, channel: "telegram", requester: parent.requester },
      "message",
      { action: "send", channel: "discord", target: "#ops-reports", message: "Vendor summary" },
    );
  /**
   * One call with OpenClaw's own field shapes: the run's agent-hook context `agent` (with its `runId`) and
   * `before_agent_run` event fields `agentEvent`, then the tool-hook context `tool`.
   */
  const hostCall = async (
    agent: Record<string, any>,
    agentEvent: Record<string, any>,
    tool: Record<string, any>,
    toolName: string,
    params: Record<string, unknown>,
  ) => {
    n += 1;
    await fire("before_agent_run", { runId: agent.runId, ...agentEvent }, agent);
    await fire("before_prompt_build", { runId: agent.runId, prompt: agentEvent.prompt }, agent);
    const out = await fire(
      "before_tool_call",
      { toolName, toolCallId: `c${n}`, runId: agent.runId, params },
      { agentId: "main", sessionId: agent.sessionId, sessionKey: agent.sessionKey, runId: agent.runId, ...tool },
    );
    await hold.waitForNotices();
    return { out, rec: records("scan").at(-1) };
  };
  const command = async (name: string, args: string) => (await commands[name].handler({ ...DM, args })).text as string;
  return { fire, sent, records, spawn, childSend, parentSend, hostCall, command };
}

const holds = () => {
  const file = path.join(stateDir, "holds.json");
  return existsSync(file) ? JSON.parse(readFileSync(file, "utf8")).holds : [];
};

async function withNotify() {
  const r = registered();
  await r.command("sentrook", "notify here");
  return r;
}

const CHILD = "agent:main:subagent:5b1e-1";

// ---- must fire (held, bound to the parent session) ------------------------------------------------------------

const PARENTS: [string, Parent][] = [
  ["the owner's direct chat (OpenClaw cannot show a subagent's prompt)", OWNER_DM],
  ["a cron job", { key: "agent:main:cron:job-1", trigger: "cron", jobId: "job-1" }],
  ["a heartbeat", { key: "agent:main:main", trigger: "heartbeat" }],
  ["a webhook or event run", { key: "agent:main:hook:gh-1", trigger: "event" }],
  ["someone else's chat", { key: "agent:main:telegram:direct:555", trigger: "user", requester: { senderIsOwner: false, channel: "telegram", senderId: "555" } }],
  ["a shared room", { key: "agent:main:telegram:group:-100", trigger: "user", requester: { senderIsOwner: true, channel: "telegram", senderId: OWNER } }],
];
for (const [what, parent] of PARENTS) {
  test(`a subagent of ${what} is sent as trigger subagent and its review is held, bound to the parent session`, async () => {
    const r = await withNotify();
    await r.spawn(parent, CHILD);
    const before = r.sent.length;
    const { out, rec } = await r.childSend(CHILD);
    assert.deepEqual(out, HELD, "never a prompt");
    assert.equal(rec.decision, "held");
    assert.equal(scans.at(-1).trigger.kind, "subagent");
    assert.equal(scans.at(-1).session.agent_role, "subagent");
    const [entry] = holds();
    if (parent.trigger === "cron") {
      // a cron run's sub-agent belongs to its job (jobSubagents.test.ts)
      assert.equal(entry.job_ref, passes.jobRef(parent.jobId));
      assert.equal(entry.source, null);
    } else {
      assert.equal(entry.source.kind, "subagent");
      assert.equal(entry.source.ref, passes.sourceRef("subagent", scans.at(-1).session.parent_session_ref));
    }
    assert.equal(r.sent.length, before + 1, "the owner is told");
  });
}

test("the owner's allow on such a hold lets the next matching call from a subagent of the same chat through once", async () => {
  const r = await withNotify();
  await r.spawn(OWNER_DM, CHILD);
  const { rec } = await r.childSend(CHILD);
  await r.command("sentrook", `allow ${rec.hold.id}`);
  await r.spawn(OWNER_DM, "agent:main:subagent:5b1e-2");
  const next = await r.childSend("agent:main:subagent:5b1e-2", 2);
  assert.equal(next.out, undefined);
  assert.equal(next.rec.decision, "allowed_by_pass");
  assert.deepEqual((await r.childSend(CHILD, 3)).out, HELD, "used up");
});

test("a strong signal with no owner pass is held with no pass offered, not asked", async () => {
  reply = { ...NAMED, owner_pass: null };
  const r = await withNotify();
  await r.spawn(OWNER_DM, CHILD);
  const { out, rec } = await r.childSend(CHILD);
  assert.deepEqual(out, HELD);
  assert.equal(rec.decision, "held");
});

test("a subagent is held even when approval.scheduledIntentKinds leaves subagents out", async () => {
  const r = registered({ approval: { scheduledIntentKinds: ["cron"] } });
  await r.command("sentrook", "notify here");
  await r.spawn(OWNER_DM, CHILD);
  const { out, rec } = await r.childSend(CHILD);
  assert.deepEqual(out, HELD);
  assert.equal(rec.decision, "held");
});

test("a subagent whose spawn OpenClaw never reported is held with no source", async () => {
  const r = await withNotify();
  const { out } = await r.childSend(CHILD);
  assert.deepEqual(out, HELD);
  assert.equal(holds()[0].source ?? null, null);
});

for (const [what, extra] of [
  ["over the block line", { risk: 95 }],
  ["an enforced block", { risk: 40, enforced: "block" }],
] as const) {
  test(`${what} in a subagent stays a block`, async () => {
    const r = await withNotify();
    await r.spawn(OWNER_DM, CHILD);
    reply = { ...NAMED, ...extra };
    const { out, rec } = await r.childSend(CHILD);
    assert.equal(out.block, true);
    assert.equal(rec.decision, "blocked");
  });
}

// ---- must stay silent ------------------------------------------------------------------------------------------

test("the owner's own direct chat still asks", async () => {
  const r = await withNotify();
  const { out, rec } = await r.parentSend(OWNER_DM);
  assert.ok(out.requireApproval);
  assert.equal(rec.decision, "review_timed_out");
  assert.equal(scans.at(-1).trigger.kind, "message");
});

// ---- a conversation bound to a subagent's session ---------------------------------------------------------------
//
// `sessions_spawn` with `thread: true` can bind the conversation the owner is in to the child session; the owner's
// later messages there run under the child's key. Field shapes as OpenClaw 2026.9.5 and 2026.12.3 send them.

const BOUND = "agent:main:subagent:8d63f60a-b73e-46ae-9c22-d59666303f96";
const TG_OWNER = "424242";
const WEBHOOK_SEND = { action: "send", channel: "discord", target: "#ops-reports", message: "Vendor summary" };

/** A message someone sent in the bound conversation: a person's inbound message carries their sender id. */
function boundTurn(senderId: string, isOwner: boolean, withToolTrigger: boolean) {
  const runId = `r-bound-${senderId}-${withToolTrigger ? 12 : 9}`;
  return [
    { sessionKey: BOUND, sessionId: "s-bound", runId, trigger: "user", channel: "telegram", messageProvider: "telegram", senderId },
    { senderIsOwner: isOwner, prompt: "Post the vendor summary to the team webhook." },
    {
      channelId: `telegram:${TG_OWNER}`,
      requester: { channel: "telegram", accountId: "default", senderId, senderIsOwner: isOwner },
      ...(withToolTrigger ? { trigger: "user" } : {}),
    },
  ] as const;
}

/** The spawned child's own run: no sender id; the owner flag differs between OpenClaw releases. */
function childRun(release: "2026.9.5" | "2026.12.3") {
  const late = release === "2026.12.3";
  const task = "[Subagent Context] You are running as a subagent (depth 1/5). Complete the current [Subagent Task].";
  return [
    { sessionKey: BOUND, sessionId: "s-bound", runId: `r-child-${release}`, trigger: "user", channel: "telegram", messageProvider: "telegram" },
    { senderIsOwner: late, prompt: late ? `<<<BEGIN_OPENCLAW_INTERNAL_CONTEXT>>>\n\n${task}` : task },
    {
      channelId: `telegram:${TG_OWNER}`,
      requester: { channel: "telegram", accountId: "default", senderIsOwner: late },
      ...(late ? { trigger: "user" } : {}),
    },
  ] as const;
}

for (const [release, toolTrigger] of [["2026.9.5", false], ["2026.12.3", true]] as const) {
  test(`the owner's message in a conversation bound to a subagent asks, as a chat message (OpenClaw ${release})`, async () => {
    const r = await withNotify();
    const [agent, agentEvent, tool] = boundTurn(TG_OWNER, true, toolTrigger);
    const { out, rec } = await r.hostCall(agent, agentEvent, tool, "message", WEBHOOK_SEND);
    assert.ok(out?.requireApproval, "asked, not held");
    assert.equal(rec.decision, "review_timed_out");
    assert.equal(scans.at(-1).trigger.kind, "message");
    assert.equal(scans.at(-1).trigger.sender.relation, "owner");
    assert.deepEqual(holds(), []);
  });

  test(`a spawned child's own run in a bound conversation is still held (OpenClaw ${release})`, async () => {
    const r = await withNotify();
    const [agent, agentEvent, tool] = childRun(release);
    const before = r.sent.length;
    const { out, rec } = await r.hostCall(agent, agentEvent, tool, "message", WEBHOOK_SEND);
    assert.deepEqual(out, HELD, "never a prompt");
    assert.equal(rec.decision, "held");
    assert.equal(scans.at(-1).trigger.kind, "subagent");
    assert.equal(holds().length, 1);
    assert.equal(r.sent.length, before + 1, "the owner is told");
  });
}

test("a bound conversation is in the chat that started the subagent: the owner's direct chat says so", async () => {
  const r = await withNotify();
  await r.spawn({ key: DM_KEY, trigger: "user", requester: { senderIsOwner: true, channel: "telegram", senderId: TG_OWNER } }, BOUND);
  const [agent, agentEvent, tool] = boundTurn(TG_OWNER, true, true);
  const { out } = await r.hostCall(agent, agentEvent, tool, "message", WEBHOOK_SEND);
  assert.ok(out?.requireApproval);
  assert.deepEqual(scans.at(-1).trigger.sender, { relation: "owner", basis: ["host_owner_flag"] });
  assert.equal(scans.at(-1).trigger.channel, "telegram");
});

test("in a bound thread of a group room, someone else's message is a group message of that room", async () => {
  const r = await withNotify();
  const room = "agent:main:discord:channel:1234567890";
  await r.spawn({ key: room, trigger: "user", requester: { senderIsOwner: true, channel: "discord", senderId: OWNER } }, BOUND);
  const [agent, agentEvent, tool] = boundTurn("555", false, true);
  const { out, rec } = await r.hostCall({ ...agent, channel: "discord", messageProvider: "discord" }, agentEvent, { ...tool, requester: { ...tool.requester, channel: "discord" } }, "message", WEBHOOK_SEND);
  assert.ok(out?.requireApproval);
  assert.deepEqual(scans.at(-1).trigger.sender, { relation: "other", basis: ["group_chat"] });
  assert.equal(rec.group.chat, "discord:1234567890");
});

test("someone else's message in a bound conversation follows the sender rules: a chat message, not the owner's", async () => {
  const r = await withNotify();
  const [agent, agentEvent, tool] = boundTurn("555", false, true);
  const { out } = await r.hostCall(agent, agentEvent, tool, "message", WEBHOOK_SEND);
  assert.ok(out?.requireApproval);
  assert.equal(scans.at(-1).trigger.kind, "message");
  assert.equal(scans.at(-1).trigger.sender.relation, "other");
});

test("a message another session sent into a subagent's session stays a subagent's, whatever sender it names", async () => {
  const r = await withNotify();
  const [agent, agentEvent, tool] = boundTurn(TG_OWNER, true, true);
  const provenance = { kind: "inter_session", sourceSessionKey: "agent:main:main", sourceChannel: "internal", sourceTool: "sessions_send" };
  const { out } = await r.hostCall({ ...agent, inputProvenance: provenance }, agentEvent, tool, "message", WEBHOOK_SEND);
  assert.deepEqual(out, HELD);
  assert.equal(scans.at(-1).trigger.kind, "subagent");
});

test("a subagent's hand-back turn in the parent session is unchanged: asked as the host's own turn", async () => {
  const r = await withNotify();
  const runId = `announce:v1:${BOUND}:r-child-1`;
  const { out } = await r.hostCall(
    {
      sessionKey: "agent:main:main",
      sessionId: "s-main",
      runId,
      trigger: "user",
      channel: "telegram",
      messageProvider: "telegram",
      inputProvenance: { kind: "inter_session", sourceSessionKey: BOUND, sourceChannel: "internal", sourceTool: "subagent_announce" },
    },
    { senderIsOwner: false, prompt: "A background task completed. Use this result to reply to the user." },
    { channelId: `telegram:${TG_OWNER}`, requester: { channel: "telegram", accountId: "default", senderIsOwner: false } },
    "message",
    WEBHOOK_SEND,
  );
  assert.ok(out?.requireApproval);
  assert.equal(scans.at(-1).trigger.kind, "system");
});
