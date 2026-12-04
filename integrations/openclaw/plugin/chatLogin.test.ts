/**
 * `/sentrook-login`: sign in from the owner's own direct message. Must answer: the owner's DM gets the link, the
 * credentials are saved and used without a restart, and the owner is told in the same DM with the approving account;
 * the Control UI is pointed to status. Must stay silent: anyone but the owner, a group or channel room, a chat Sentrook
 * cannot tell from a room, and `/sentrook login` (open to everyone) start no sign-in and never show a link.
 */

import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterEach, test } from "node:test";
import { fileURLToPath } from "node:url";

import { CLIENT_ID_VAR, CLIENT_SECRET_VAR } from "./auth.ts";
import { applyToGateway, CANCELLED, NOTHING_WAITING, resetChatLogin, USAGE, waitForChatLogins } from "./chatLogin.ts";
import { type CommandContext, OWNER_SUBCOMMANDS, runSentrookCommand } from "./commands.ts";
import { DEVICE_ID_FILE, deviceId, loadAccount, type LoginDeps } from "./login.ts";
import { roomRefusal, refusal } from "./owner.ts";

const FIXTURE = JSON.parse(
  readFileSync(fileURLToPath(new URL("../../fixtures/login/cases.json", import.meta.url)), "utf8"),
);
const ISSUER: string = FIXTURE.issuer;
const CODE = FIXTURE.code_response;
const LINK: string = CODE.verification_uri_complete;
const ID = "sentrook-scan-abc-0001";
const SECRET = "not-a-real-secret-aaaaaaaaaaaaaaaa";
const approved = (extra: Record<string, unknown> = {}) => ({
  status: 200,
  body: { client_id: ID, client_secret: SECRET, name: "x", replaced: false, ...extra },
});
const pendingPoll = { status: 400, body: { error: "authorization_pending" } };

afterEach(() => resetChatLogin());

/** A stand-in identity service: discovery, the device code, then `polls` in order. */
function identity(polls: any[], code: Record<string, unknown> = CODE) {
  const requests: string[] = [];
  const fetchImpl = (async (input: string) => {
    const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status });
    if (input === `${ISSUER}/.well-known/openid-configuration`) {
      requests.push("discovery");
      return json(200, FIXTURE.discovery);
    }
    if (input === FIXTURE.discovery.device_authorization_endpoint) {
      requests.push("code");
      return json(200, code);
    }
    if (input === FIXTURE.credentials_endpoint) {
      requests.push("poll");
      const a = polls.shift() ?? pendingPoll;
      return json(a.status, a.body);
    }
    throw new Error(`unexpected request to ${input}`);
  }) as typeof fetch;
  return { fetchImpl, requests };
}

/** The state folder, OpenClaw's folder (for `.env`) and a chat context for the owner, ready for `/sentrook-login`. */
function harness(polls: any[], opts: { chat?: Record<string, unknown>; send?: boolean; gate?: Promise<void>; code?: any } = {}) {
  const oc = mkdtempSync(path.join(tmpdir(), "sentrook-chat-login-"));
  const stateDir = path.join(oc, "sentrook");
  deviceId(stateDir);
  writeFileSync(path.join(stateDir, DEVICE_ID_FILE), `${FIXTURE.device_id}\n`);
  const id = identity(polls, opts.code);
  let t = 0;
  const saved: Record<string, string>[] = [];
  const applied: Record<string, string>[] = [];
  const sent: { target: any; text: string }[] = [];
  const records: Record<string, unknown>[] = [];
  const deps: LoginDeps = {
    fetchImpl: id.fetchImpl,
    sleep: async (s) => {
      if (opts.gate) await opts.gate;
      t += s;
    },
    now: () => t,
    out: () => assert.fail("nothing is printed"),
    hostname: () => "vps-1",
    save: (v) => {
      saved.push({ ...v });
      return { where: "to .env", replacedEarlier: false };
    },
    timeoutMs: 1000,
  };
  const processEnv: NodeJS.ProcessEnv = { OPENCLAW_STATE_DIR: oc };
  const ctx: CommandContext = {
    pluginConfig: { stateDir },
    env: processEnv,
    chat: opts.chat ?? { channel: "discord", senderId: "123", sessionKey: "agent:main:discord:direct:123" },
    ...(opts.send === false ? {} : { send: (target, text) => sent.push({ target, text }) }),
    loginDeps: deps,
    applyCredentials: (v) => applied.push({ ...v }),
    owner: {
      by: { basis: ["sender_is_owner"], channel: "discord", sender_ref: "u_1" },
      beforeWrite: () => undefined,
      record: (r) => records.push(r),
    },
  };
  const login = (rest = "") => OWNER_SUBCOMMANDS.login!.run(ctx, rest) as Promise<string>;
  return { ctx, login, stateDir, requests: id.requests, saved, applied, sent, records };
}

test("the owner's DM gets the link; once approved the credentials are saved and used, and the DM names the account", async () => {
  const h = harness([pendingPoll, approved({ account: "m…@example.com" })]);
  const reply = await h.login();
  assert.ok(reply.includes(LINK), reply);
  assert.ok(reply.includes(CODE.user_code), reply);
  assert.ok(reply.includes("Sentrook says here when it is connected."), reply);
  assert.ok(reply.includes("/sentrook-login cancel"), reply);
  await waitForChatLogins();
  const values = { [CLIENT_ID_VAR]: ID, [CLIENT_SECRET_VAR]: SECRET };
  assert.deepEqual(h.saved, [values]);
  assert.deepEqual(h.applied, [values], "the running gateway gets the new credentials");
  assert.equal(h.sent.length, 1);
  assert.deepEqual(h.sent[0]!.target, { channel: "discord", to: "user:123", set_at: h.sent[0]!.target.set_at, set_by: h.ctx.owner!.by });
  const done = h.sent[0]!.text;
  assert.ok(done.startsWith('Sentrook is connected as "OpenClaw on vps-1" to the FIDU account m…@example.com.'), done);
  assert.ok(done.includes("no restart is needed"), done);
  assert.ok(!done.includes(SECRET) && !reply.includes(SECRET), "the secret is never shown");
  assert.equal(loadAccount(h.stateDir)?.account, "m…@example.com");
  assert.deepEqual(
    h.records.map((r) => r.outcome),
    ["started", "connected"],
  );
  assert.ok(h.records.every((r) => !JSON.stringify(r).includes("example.com") && !JSON.stringify(r).includes(LINK)));
});

test("an answer without an account signs in all the same and names none", async () => {
  const h = harness([approved()]);
  await h.login();
  await waitForChatLogins();
  assert.equal(h.saved.length, 1);
  assert.ok(h.sent[0]!.text.startsWith('Sentrook is connected as "OpenClaw on vps-1". '), h.sent[0]!.text);
  assert.equal(loadAccount(h.stateDir), null);
});

test("full status names the recorded account", async () => {
  const h = harness([approved({ account: "m…@example.com" })]);
  await h.login();
  await waitForChatLogins();
  const status = await runSentrookCommand("status", {
    ...h.ctx,
    env: { ...h.ctx.env, [CLIENT_ID_VAR]: ID, [CLIENT_SECRET_VAR]: SECRET },
  });
  assert.match(status, /^credentials: yes, FIDU account m…@example\.com \(signed in \d{4}-\d{2}-\d{2}\)$/m);
});

test("one sign-in at a time: asking again while it waits shows the same link and starts nothing", async () => {
  let release!: () => void;
  const gate = new Promise<void>((r) => (release = r));
  const h = harness([approved()], { gate });
  await h.login();
  const again = await h.login();
  assert.ok(again.startsWith("A sign-in is already waiting for approval."), again);
  assert.ok(again.includes(LINK));
  assert.deepEqual(h.requests, ["discovery", "code"], "no second device code");
  release();
  await waitForChatLogins();
  assert.equal(h.saved.length, 1);
});

test("cancel stops a waiting sign-in: nothing is saved and nothing is sent", async () => {
  let release!: () => void;
  const gate = new Promise<void>((r) => (release = r));
  const h = harness([approved()], { gate });
  await h.login();
  assert.equal(await h.login("cancel"), CANCELLED);
  release();
  await waitForChatLogins();
  assert.deepEqual(h.saved, []);
  assert.deepEqual(h.applied, []);
  assert.deepEqual(h.sent, []);
  assert.equal(await h.login("cancel"), NOTHING_WAITING);
  assert.equal(await h.login("now"), USAGE);
});

test("a code that expires is reported in the DM, with nothing saved", async () => {
  const h = harness([], { code: { ...CODE, expires_in: 10 } });
  await h.login();
  await waitForChatLogins();
  assert.deepEqual(h.saved, []);
  assert.equal(h.sent[0]!.text, "The code expired before it was approved. Send /sentrook-login again.");
  // the next /sentrook-login starts a new sign-in
  await h.login();
  assert.deepEqual(h.requests.filter((r) => r === "code").length, 2);
});

test("denied in the browser: the DM says so and nothing is saved", async () => {
  const h = harness([{ status: 400, body: { error: "access_denied" } }]);
  await h.login();
  await waitForChatLogins();
  assert.deepEqual(h.saved, []);
  assert.equal(h.sent[0]!.text, "Sign-in was denied in the browser. Nothing was changed.");
});

test("from the Control UI, which Sentrook cannot send to, the reply points to status", async () => {
  const h = harness([approved()], { chat: { channel: "webchat", senderId: "" } });
  const reply = await h.login();
  assert.ok(reply.includes("Once you have approved, send /sentrook status here to check it is connected."), reply);
  await waitForChatLogins();
  assert.equal(h.saved.length, 1);
  assert.deepEqual(h.sent, []);
});

test("credentials set where they would win start no sign-in", async () => {
  const h = harness([approved()]);
  h.ctx.pluginConfig.clientId = "set-by-hand";
  const reply = await h.login();
  assert.ok(reply.startsWith("Sentrook's credentials are already set in OpenClaw's plugin config"), reply);
  assert.deepEqual(h.requests, []);
});

test("without the owner, /sentrook-login is refused and starts nothing", async () => {
  const h = harness([approved()]);
  delete (h.ctx as any).owner;
  assert.equal(await h.login(), refusal("login"));
  assert.deepEqual(h.requests, []);
});

test("/sentrook login, open to everyone, points to the owner command and starts nothing", async () => {
  const h = harness([approved()]);
  const reply = await runSentrookCommand("login", { pluginConfig: h.ctx.pluginConfig, env: h.ctx.env });
  assert.equal(reply, "/sentrook login is for the owner only: use /sentrook-login [cancel].");
  assert.deepEqual(h.requests, []);
});

test("the new credentials go into the gateway's environment, where they win over .env", () => {
  const env: NodeJS.ProcessEnv = { [CLIENT_ID_VAR]: "old-id", OTHER: "kept" };
  applyToGateway({ [CLIENT_ID_VAR]: ID, [CLIENT_SECRET_VAR]: SECRET }, env);
  assert.deepEqual(env, { [CLIENT_ID_VAR]: ID, [CLIENT_SECRET_VAR]: SECRET, OTHER: "kept" });
});

// ---- through the registered command: OpenClaw's owner check -----------------------------------------------------

async function registered() {
  const { default: plugin } = await import("./index.ts");
  const oc = mkdtempSync(path.join(tmpdir(), "sentrook-chat-login-reg-"));
  mkdirSync(path.join(oc, "sentrook"), { recursive: true });
  const saved = process.env.OPENCLAW_STATE_DIR;
  process.env.OPENCLAW_STATE_DIR = oc;
  const realFetch = globalThis.fetch;
  const calls: string[] = [];
  globalThis.fetch = (async (input: any) => {
    calls.push(String(input));
    throw new TypeError("no network in tests");
  }) as typeof fetch;
  const commands: Record<string, any> = {};
  plugin.register({
    pluginConfig: {},
    config: {},
    registrationMode: "full",
    logger: { info: () => undefined, warn: () => undefined, error: () => undefined },
    on: () => undefined,
    registerCommand: (def: any) => {
      commands[def.name] = def;
    },
  } as any);
  const restore = () => {
    globalThis.fetch = realFetch;
    if (saved === undefined) delete process.env.OPENCLAW_STATE_DIR;
    else process.env.OPENCLAW_STATE_DIR = saved;
  };
  return { def: commands["sentrook-login"], calls, restore };
}

const owner = (extra: Record<string, unknown>) => ({
  senderId: "123",
  channel: "discord",
  senderIsOwner: true,
  assertOwnerCurrent: () => undefined,
  args: "",
  ...extra,
});

test("the owner in a group or channel room is refused and no sign-in starts", async () => {
  const h = await registered();
  try {
    assert.deepEqual(h.def.requiredScopes, ["operator.admin"]);
    for (const room of [
      { sessionKey: "agent:main:discord:channel:1498333845953712258" },
      { channel: "telegram", sessionKey: "agent:main:telegram:group:-1001234567890" },
      { channel: "slack", senderId: "U1", sessionKey: "agent:main:main", to: "channel:C123" },
    ]) {
      const reply = String((await h.def.handler(owner(room))).text);
      assert.equal(reply, roomRefusal("login"));
      assert.ok(!reply.includes("http"), "no link in a room");
    }
    assert.deepEqual(h.calls, [], "the identity service is never asked");
  } finally {
    h.restore();
  }
});

test("anyone but the owner is refused and no sign-in starts", async () => {
  const h = await registered();
  try {
    for (const extra of [{ senderIsOwner: false }, { senderIsOwner: undefined, assertOwnerCurrent: undefined }]) {
      const reply = String((await h.def.handler(owner({ sessionKey: "agent:main:discord:direct:123", ...extra }))).text);
      assert.equal(reply, refusal("login"));
    }
    assert.deepEqual(h.calls, []);
  } finally {
    h.restore();
  }
});

test("the owner's DM reaches the identity service", async () => {
  const h = await registered();
  try {
    const reply = String((await h.def.handler(owner({ sessionKey: "agent:main:discord:direct:123" }))).text);
    assert.equal(reply, "Sign-in failed: could not reach the identity service (TypeError). Try again later.");
    assert.deepEqual(h.calls, [`${ISSUER}/.well-known/openid-configuration`]);
  } finally {
    h.restore();
  }
});
