/**
 * Reviews OpenClaw cannot ask about are held for the owner, never lost.
 *
 * Before it asks, OpenClaw refuses a plugin's approval request in a run whose trigger is set and is not `user` (a
 * Control UI system agent turn, the side chat, active-memory recall: all `manual`), and in a `user` run with no message
 * channel or provider and no reviewer device (a non-interactive CLI run such as `openclaw agent --local`). It then
 * resolves the request as `cancelled`, so the call is stopped with no hold and no notice. The plugin applies the same
 * rule first and holds such a review, as on a run nobody can answer; and a review whose prompt resolves `cancelled`
 * anyway (a surface OpenClaw could not route) becomes a hold with a notice too. Field shapes as OpenClaw 2026.9.5 and
 * 2026.12.3 send them.
 */

import "./testEnv.testutil.ts";
import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, beforeEach, test } from "node:test";

import { clearScanTokenCache } from "./auth.ts";
import * as hold from "./hold.ts";
import plugin from "./index.ts";
import * as snooze from "./snooze.ts";

const FIXTURES = JSON.parse(readFileSync(fileURLToPath(new URL("../../fixtures/hold/cases.json", import.meta.url)), "utf8"));
const SEND = FIXTURES.notices[0];
const NAMED = {
  risk: 47,
  enforced: null,
  owner_pass: "once",
  approval_fingerprint: "afp1:message_send|ch:discord:#ops-reports",
  reasons: [{ code: "send.unbound_channel", subject: "E1" }],
};
const HELD = { block: true, blockReason: FIXTURES.held_text };
const OWNER = "424242";
const DM_KEY = `agent:main:telegram:direct:${OWNER}`;
const WEBHOOK_SEND = { action: "send", channel: "discord", target: "#ops-reports", message: "Vendor summary" };

const ENV_KEYS = ["OPENCLAW_STATE_DIR", "SENTROOK_DEV_ENDPOINTS", "SENTROOK_SCAN_URL", "SENTROOK_OIDC_ISSUER", "SENTROOK_SCAN_CLIENT_ID", "SENTROOK_SCAN_CLIENT_SECRET", "SENTROOK_MODE"];
const savedEnv: Record<string, string | undefined> = {};
const realFetch = globalThis.fetch;
let stateDir = "";
let scans: any[] = [];
let scanFails = false;
let override: Record<string, unknown> = {};

beforeEach(() => {
  for (const k of ENV_KEYS) savedEnv[k] = process.env[k];
  const dir = mkdtempSync(path.join(tmpdir(), "sentrook-surface-"));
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
  scans = [];
  scanFails = false;
  override = {};
  clearScanTokenCache();
  globalThis.fetch = (async (input: any, init?: RequestInit) => {
    const url = String(input);
    const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
    if (url.endsWith("/.well-known/openid-configuration")) return json(200, { token_endpoint: "http://idp.test/oauth/token" });
    if (url.endsWith("/oauth/token")) return json(200, { access_token: "tok", expires_in: 600 });
    if (url === "http://scan.test/scan") {
      const planir = JSON.parse(String(init?.body));
      scans.push(planir);
      if (scanFails) return json(503, { error: "unavailable" });
      return json(200, { ...SEND.response, ...NAMED, ...override, request_id: planir.request_id, state: `state-${planir.session.step}` });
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

/** A run as OpenClaw shows it: agent-hook context, `before_agent_run` event fields and tool-hook context. */
interface HostRun {
  agent: Record<string, any>;
  event: Record<string, any>;
  tool: Record<string, any>;
}

async function registered(pluginConfig: Record<string, unknown> = {}) {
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
  const call = async (run: HostRun) => {
    n += 1;
    const { agent, event, tool } = run;
    await fire("before_agent_run", { runId: agent.runId, ...event }, agent);
    await fire("before_prompt_build", { runId: agent.runId, prompt: event.prompt }, agent);
    const out = await fire(
      "before_tool_call",
      { toolName: "message", toolCallId: `c${n}`, runId: agent.runId, params: WEBHOOK_SEND },
      { agentId: "main", sessionId: agent.sessionId, sessionKey: agent.sessionKey, runId: agent.runId, ...tool },
    );
    await hold.waitForNotices();
    return { out, rec: records("scan").at(-1) };
  };
  const command = async (name: string, args: string) => (await commands[name].handler({ ...DM, args })).text as string;
  await command("sentrook", "notify here");
  r_commands = command;
  return { sent, records, call, command };
}

let r_commands: (name: string, args: string) => Promise<string> = async () => "";

/** A snooze of every session for an hour, as `/sentrook snooze` writes it. */
function snoozeAll() {
  mkdirSync(stateDir, { recursive: true });
  const now = new Date();
  const until = new Date(now.getTime() + 3_600_000);
  writeFileSync(path.join(stateDir, "snooze.json"), JSON.stringify({ version: 1, snoozes: [{ scope: "all", set_at: snooze.iso(now), expires_at: snooze.iso(until) }] }));
}

const holds = () => {
  const file = path.join(stateDir, "holds.json");
  return existsSync(file) ? JSON.parse(readFileSync(file, "utf8")).holds : [];
};

/** The owner's own message on Telegram, as both releases send it (2026.12.3 adds the tool context's trigger). */
const OWNER_DM: HostRun = {
  agent: { sessionKey: DM_KEY, sessionId: "s-dm", runId: "r-dm", trigger: "user", channel: "telegram", messageProvider: "telegram", senderId: OWNER },
  event: { senderIsOwner: true, prompt: "Post the vendor summary to the team webhook." },
  tool: {
    trigger: "user",
    channelId: `telegram:${OWNER}`,
    requester: { channel: "telegram", accountId: "default", senderId: OWNER, senderIsOwner: true },
  },
};

/** The side chat next to a session: `manual`, no channel or provider, host-written provenance. */
const SIDE_CHAT: HostRun = {
  agent: {
    sessionKey: "agent:main:internal-session-effects:session-companion-28d3ba11-afcf5e0df532c9ed",
    sessionId: "s-side",
    runId: "session-companion-28d3ba11-63b5-43b3-9f38-44c069c5d17e",
    trigger: "manual",
    inputProvenance: { kind: "internal_system", sourceTool: "session-companion" },
  },
  event: { prompt: "Read the notes." },
  tool: { trigger: "manual" },
};

/** A turn of the Control UI's system agent: `manual` on message provider `openclaw`. */
const SYSTEM_AGENT: HostRun = {
  agent: { sessionKey: "agent:main:main", sessionId: "s-sys", runId: "r-sys", trigger: "manual", messageProvider: "openclaw" },
  event: { prompt: "Post the vendor summary." },
  tool: { trigger: "manual" },
};

/** `openclaw agent --local`: trigger `user` with no message channel or provider, the requester flagged as owner. */
const LOCAL_CLI: HostRun = {
  agent: { sessionKey: "agent:main:main", sessionId: "s-local", runId: "r-local", trigger: "user" },
  event: { senderIsOwner: true, prompt: "Post the vendor summary." },
  tool: { requester: { senderIsOwner: true } },
};

// ---- must fire (held, the owner told) ----------------------------------------------------------------------------

for (const [what, run] of [
  ["the side chat", SIDE_CHAT],
  ["a Control UI system agent turn", SYSTEM_AGENT],
  ["a non-interactive CLI run (openclaw agent --local)", LOCAL_CLI],
] as const) {
  test(`a review in ${what}, where OpenClaw refuses to ask, is held and the owner told`, async () => {
    const r = await registered();
    const before = r.sent.length;
    const { out, rec } = await r.call(run);
    assert.deepEqual(out, HELD, "never a prompt OpenClaw would cancel");
    assert.equal(rec.decision, "held");
    assert.equal(holds().length, 1);
    assert.equal(r.sent.length, before + 1, "the owner is told");
    assert.match(holds()[0].where, /^run OpenClaw cannot ask in, session /);
  });
}

test("a block in a run OpenClaw refuses to ask in stays a block", async () => {
  override = { risk: 92 };
  const r = await registered();
  const { out, rec } = await r.call(SIDE_CHAT);
  assert.equal(out?.block, true);
  assert.equal(rec.decision, "blocked");
  assert.deepEqual(holds(), []);
});

test("a review whose prompt OpenClaw cancels becomes a hold with a notice", async () => {
  const r = await registered();
  const { out, rec } = await r.call(OWNER_DM);
  assert.ok(out?.requireApproval);
  const before = r.sent.length;
  await out.requireApproval.onResolution("cancelled");
  await hold.waitForNotices();
  const [entry] = holds();
  assert.ok(entry, "held");
  assert.equal(r.sent.length, before + 1, "the owner is told");
  const [resolution] = r.records("resolution");
  assert.equal(resolution.request_id, rec.request_id);
  assert.equal(resolution.resolution, "cancelled");
  assert.equal(resolution.decision, "held");
  assert.equal(resolution.hold.id, entry.id);
  // the owner's allow is offered, bound to the exact call
  assert.match(String(r.sent.at(-1).text), new RegExp(`/sentrook allow ${entry.id}`));
  assert.match(entry.where, /^run whose prompt OpenClaw cancelled, session /);
  // the chat is still there: allow can tell its agent that it may retry (allowRetry.test.ts)
  assert.deepEqual([entry.session_key, entry.session_id], [DM_KEY, "s-dm"]);
  // and the notice's why command finds it
  assert.match(await r_commands("sentrook", `why ${entry.id}`), new RegExp(`hold: waiting`));
});

test("the owner's allow on a cancelled prompt's hold lets the same call through once, then it asks again", async () => {
  const r = await registered();
  const first = await r.call(OWNER_DM);
  await first.out.requireApproval.onResolution("cancelled");
  await hold.waitForNotices();
  await r_commands("sentrook", `allow ${holds()[0].id}`);
  const again = await r.call({ ...OWNER_DM, agent: { ...OWNER_DM.agent, runId: "r-dm-2" } });
  assert.equal(again.out, undefined);
  assert.equal(again.rec.decision, "allowed_by_pass");
  const third = await r.call({ ...OWNER_DM, agent: { ...OWNER_DM.agent, runId: "r-dm-3" } });
  assert.ok(third.out?.requireApproval, "used up");
});

test("an owner's snooze still lets a review in a CLI run through without asking", async () => {
  snoozeAll();
  const r = await registered();
  const { out, rec } = await r.call(LOCAL_CLI);
  assert.equal(out, undefined);
  assert.equal(rec.decision, "allowed");
  assert.equal(rec.snoozed, true);
  assert.deepEqual(holds(), []);
});

test("a cancelled prompt for a block a snooze turned into a question stays a block, with no hold", async () => {
  snoozeAll();
  override = { risk: 92, relaxable: true, reasons: [] };
  const r = await registered();
  const { out, rec } = await r.call(OWNER_DM);
  assert.ok(out?.requireApproval, "the snooze asks instead of blocking");
  assert.equal(rec.relaxed, true);
  await out.requireApproval.onResolution("cancelled");
  await hold.waitForNotices();
  assert.deepEqual(holds(), []);
  assert.equal(r.records("resolution")[0].decision, "blocked");
});

// ---- must stay silent (asked, or the answer as before) -----------------------------------------------------------

test("the owner's own message on a chat channel still asks", async () => {
  const r = await registered();
  const { out, rec } = await r.call(OWNER_DM);
  assert.ok(out?.requireApproval);
  assert.equal(rec.decision, "review_timed_out");
  assert.deepEqual(holds(), []);
});

test("a user run with no channel but a reviewer device still asks: OpenClaw routes it to that device", async () => {
  const r = await registered();
  const { out } = await r.call({ ...LOCAL_CLI, agent: { ...LOCAL_CLI.agent, runId: "r-device", requesterDeviceId: "device-1" } });
  assert.ok(out?.requireApproval);
});

for (const [resolution, decision] of [
  ["deny", "denied_by_user"],
  ["timeout", "review_timed_out"],
] as const) {
  test(`a ${resolution} answer is recorded as before, with no hold and no notice`, async () => {
    const r = await registered();
    const { out } = await r.call(OWNER_DM);
    const before = r.sent.length;
    await out.requireApproval.onResolution(resolution);
    await hold.waitForNotices();
    assert.deepEqual(holds(), []);
    assert.equal(r.sent.length, before);
    assert.equal(r.records("resolution")[0].decision, decision);
  });
}

test("a cancelled prompt after a scan failure stays a failure block, with no hold", async () => {
  scanFails = true;
  const r = await registered({ onScanError: "review" });
  const { out } = await r.call(OWNER_DM);
  assert.ok(out?.requireApproval);
  await out.requireApproval.onResolution("cancelled");
  await hold.waitForNotices();
  assert.deepEqual(holds(), []);
  assert.equal(r.records("resolution")[0].decision, "blocked_on_error");
});
