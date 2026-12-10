/**
 * A memory save in one of the agent's own cron jobs runs, and the owner is told, when the scanner marks it lenient.
 *
 * The scanner's `scheduled_save.lenient` says the saved text adds nothing (no command, link, address, secret or
 * permission change) and its guard judge found nothing wrong. On a cron run OpenClaw names the job of, a review it
 * marks that way runs instead of being held; anything else is held as before. The decisions and the notice's fixed
 * lines are shared with the Hermes plugin (`integrations/fixtures/scheduled-save`).
 */

import "./testEnv.testutil.ts";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, beforeEach, test } from "node:test";

import { clearScanTokenCache } from "./auth.ts";
import * as hold from "./hold.ts";
import plugin from "./index.ts";
import * as scheduledSave from "./scheduledSave.ts";

const FIXTURES = JSON.parse(readFileSync(fileURLToPath(new URL("../../fixtures/scheduled-save/cases.json", import.meta.url)), "utf8"));
const HOLD = JSON.parse(readFileSync(fileURLToPath(new URL("../../fixtures/hold/cases.json", import.meta.url)), "utf8"));
const SEND = HOLD.notices[0];
const HELD = { block: true, blockReason: HOLD.held_text };
const BASELINE = "Incident sweep baseline (2026-11-30): open tracker incidents OPS-118 (P1), OPS-121 (P2).";
const LENIENT = {
  risk: 55,
  enforced: null,
  owner_pass: "once",
  reasons: [{ code: "trigger.scheduled" }],
  scheduled_save: { adds: [], lenient: true },
};

const ENV_KEYS = ["OPENCLAW_STATE_DIR", "SENTROOK_DEV_ENDPOINTS", "SENTROOK_SCAN_URL", "SENTROOK_OIDC_ISSUER", "SENTROOK_SCAN_CLIENT_ID", "SENTROOK_SCAN_CLIENT_SECRET", "SENTROOK_MODE"];
const savedEnv: Record<string, string | undefined> = {};
const realFetch = globalThis.fetch;
let stateDir = "";
let reply: Record<string, unknown> = {};

beforeEach(() => {
  for (const k of ENV_KEYS) savedEnv[k] = process.env[k];
  const dir = mkdtempSync(path.join(tmpdir(), "sentrook-scheduled-save-"));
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
  reply = { ...LENIENT };
  clearScanTokenCache();
  globalThis.fetch = (async (input: any, init?: RequestInit) => {
    const url = String(input);
    const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
    if (url.endsWith("/.well-known/openid-configuration")) return json(200, { token_endpoint: "http://idp.test/oauth/token" });
    if (url.endsWith("/oauth/token")) return json(200, { access_token: "tok", expires_in: 600 });
    if (url === "http://scan.test/scan") {
      const planir = JSON.parse(String(init?.body));
      const body: Record<string, unknown> = { ...SEND.response, ...reply, request_id: planir.request_id, state: `state-${planir.session.step}` };
      for (const k of Object.keys(body)) if (body[k] === undefined) delete body[k];
      return json(200, body);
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

async function registered() {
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
  const command = async (name: string, args: string, ctx: Record<string, unknown> = DM) =>
    (await commands[name].handler({ ...ctx, args })).text as string;
  /** One memory save in run `n` of cron job `job`; null `job`: a cron-triggered run OpenClaw names no job for. */
  const save = async (n: number, job: string | null = "job-sweep") => {
    const sid = `cron-${job}-${n}`;
    const runId = `r-${sid}`;
    const ctx: Record<string, unknown> = { sessionKey: `agent:main:cron:${sid}`, sessionId: sid, agentId: "main", runId, trigger: "cron" };
    if (job) ctx.inputProvenance = { kind: "cron", jobId: job };
    await fire("before_prompt_build", { runId, prompt: "Check open incidents and post a summary if anything changed." }, ctx);
    const out = await fire(
      "before_tool_call",
      { toolName: "write", toolCallId: "c1", runId, params: { path: "memory/2026-11-30.md", content: BASELINE } },
      ctx,
    );
    await hold.waitForNotices();
    return { out, rec: records("scan").at(-1) };
  };
  await command("sentrook", "notify here");
  return { sent, save, command };
}

test("the shared decisions", () => {
  for (const c of FIXTURES.cases) {
    assert.equal(scheduledSave.lenientOf(c.response, c.trigger, FIXTURES.block_at), c.lenient, c.name);
  }
});

test("the shared notice lines", () => {
  const lines = scheduledSave.letThroughText("write", "Save a note", "cron job x", null).split("\n");
  assert.equal(lines[0], FIXTURES.first_line);
  assert.equal(scheduledSave.FIRST_LINE, FIXTURES.first_line);
  assert.equal(lines.at(-1), FIXTURES.last_line);
});

// ---- must stay silent -------------------------------------------------------------------------------------

test("a lenient save of a cron job runs and the owner is told once per job", async () => {
  const r = await registered();
  let { out, rec } = await r.save(1);
  assert.equal(out, undefined);
  assert.equal(rec.decision, "allowed");
  assert.equal(rec.lenient, true);
  assert.equal(rec.hold, undefined);
  assert.match(rec.notice.status, /queued/);
  const notice = r.sent.map((s) => s.text).find((t: string) => t.startsWith(FIXTURES.first_line));
  assert.ok(notice, "the owner got the notice");
  assert.ok(notice.includes("job-sweep"), notice);
  assert.ok(notice.endsWith(FIXTURES.last_line), notice);
  ({ out, rec } = await r.save(2));
  assert.equal(out, undefined);
  assert.deepEqual(rec.notice, { status: "quiet" });
});

// ---- must still hold --------------------------------------------------------------------------------------

for (const [name, extra] of [
  ["not lenient", { scheduled_save: { adds: ["destination"], lenient: false } }],
  ["older scanner", { scheduled_save: undefined }],
  ["enforced", { enforced: "review" }],
  ["degraded", { status: "degraded" }],
] as const) {
  test(`any other review is held: ${name}`, async () => {
    const r = await registered();
    reply = { ...LENIENT, ...extra };
    const { out, rec } = await r.save(1);
    assert.deepEqual(out, HELD);
    assert.equal(rec.decision, "held");
    assert.equal(rec.lenient, undefined);
  });
}

test("a block-level score is never let through", async () => {
  const r = await registered();
  reply = { ...LENIENT, risk: 85 };
  const { out, rec } = await r.save(1);
  assert.equal(out?.block, true);
  assert.equal(rec.decision, "blocked");
});

test("a cron run OpenClaw names no job for is held", async () => {
  const r = await registered();
  const { out, rec } = await r.save(1, null);
  assert.deepEqual(out, HELD);
  assert.equal(rec.decision, "held");
});

test("the owner's denial for the job still refuses a lenient save", async () => {
  const r = await registered();
  reply = { ...LENIENT, scheduled_save: { adds: [], lenient: false } };
  const first = await r.save(1);
  assert.deepEqual(first.out, HELD);
  await r.command("sentrook", `deny ${first.rec.hold.id}`);
  reply = { ...LENIENT };
  const { out, rec } = await r.save(2);
  assert.deepEqual(out, { block: true, blockReason: HOLD.declined_text });
  assert.equal(rec.decision, "denied_by_owner");
});
