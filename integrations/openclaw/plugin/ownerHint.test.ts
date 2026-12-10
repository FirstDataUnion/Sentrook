/**
 * The owner identity hint (`owner` in the scan) and `/sentrook me`, the owner's own addresses (ownerHint.ts).
 *
 * On the owner's own turn the scan carries the sender's id and the names OpenClaw reported for that same sender, and on
 * every scan the addresses the owner set with `/sentrook me add <address> --confirm`, each as a salted sha256, never
 * the value. The shared goldens (`integrations/fixtures/owner-hint`) hold the digests and which handles go in which
 * case; the Hermes plugin checks the same files.
 */
import "./testEnv.testutil.ts";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterEach, beforeEach, test } from "node:test";

import { clearScanTokenCache } from "./auth.ts";
import plugin from "./index.ts";
import { addressesOf, digest, hint, MAX_ADDRESSES, normalize } from "./ownerHint.ts";

const GOLDEN = path.join(import.meta.dirname, "..", "..", "fixtures", "owner-hint");
const golden = (name: string) => JSON.parse(readFileSync(path.join(GOLDEN, name), "utf8"));
const ENV_KEYS = [
  "OPENCLAW_STATE_DIR",
  "SENTROOK_DEV_ENDPOINTS",
  "SENTROOK_SCAN_URL",
  "SENTROOK_OIDC_ISSUER",
  "SENTROOK_SCAN_CLIENT_ID",
  "SENTROOK_SCAN_CLIENT_SECRET",
];
const savedEnv: Record<string, string | undefined> = {};
const realFetch = globalThis.fetch;
let stateDir = "";
let scans: any[] = [];

beforeEach(() => {
  for (const k of ENV_KEYS) savedEnv[k] = process.env[k];
  const dir = mkdtempSync(path.join(tmpdir(), "sentrook-me-"));
  Object.assign(process.env, {
    OPENCLAW_STATE_DIR: dir,
    SENTROOK_DEV_ENDPOINTS: "1",
    SENTROOK_SCAN_URL: "http://scan.test",
    SENTROOK_OIDC_ISSUER: "http://idp.test",
    SENTROOK_SCAN_CLIENT_ID: "client",
    SENTROOK_SCAN_CLIENT_SECRET: "secret-value",
  });
  stateDir = path.join(dir, "sentrook");
  scans = [];
  clearScanTokenCache();
  globalThis.fetch = (async (input: any, init?: RequestInit) => {
    const url = String(input);
    const json = (status: number, body: unknown) =>
      new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
    if (url.endsWith("/.well-known/openid-configuration")) return json(200, { token_endpoint: "http://idp.test/oauth/token" });
    if (url.endsWith("/oauth/token")) return json(200, { access_token: "tok", expires_in: 600 });
    if (url === "http://scan.test/scan") {
      const planir = JSON.parse(String(init?.body));
      scans.push(planir);
      return json(200, {
        response_version: "2.0",
        request_id: planir.request_id,
        status: "ok",
        risk: 5,
        enforced: null,
        tree: { suspicion: { score: 0.1 }, consequence: { score: 0.1 }, confidence: { score: 0.8 } },
        reasons: [],
        tool_description: { category: "x", template: "Runs a command" },
        entities: {},
        action_fingerprint: `afp1:exec|step:${planir.session.step}`,
        state: `state-${planir.session.step}`,
      });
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

const OWNER_ID = "4815162342";
/** The owner, in a direct message to the agent on Telegram. */
const DM = {
  senderId: OWNER_ID,
  channel: "telegram",
  senderIsOwner: true,
  assertOwnerCurrent: () => undefined,
  sessionKey: `agent:main:telegram:direct:${OWNER_ID}`,
  sessionId: "D1",
};

function registered() {
  const on: Record<string, any[]> = {};
  const commands: Record<string, any> = {};
  plugin.register({
    pluginConfig: {},
    registrationMode: "full",
    config: { tools: { exec: { mode: "full" } } },
    logger: { info: () => undefined, warn: () => undefined, error: () => undefined },
    on: (hook: string, h: any) => (on[hook] ??= []).push(h),
    registerCommand: (def: any) => {
      commands[def.name] = def;
    },
  } as any);
  const fire = async (hook: string, event: any, ctx: any) => {
    let out: any;
    for (const h of on[hook] ?? []) out = await h(event, ctx);
    return out;
  };
  /** One call in a run that a message from `senderId` started, with the names OpenClaw reported for `reported`. */
  const scan = async (opts: {
    owner: boolean;
    senderId: string;
    chat: "direct" | "group";
    name?: string | null;
    username?: string | null;
    reportedId?: string;
    text?: string;
    run?: string;
    trigger?: string;
  }) => {
    const run = opts.run ?? `r-${scans.length}`;
    const key = opts.chat === "direct" ? `agent:main:telegram:direct:${opts.senderId}` : "agent:main:telegram:group:-1001234";
    const requester = { senderIsOwner: opts.owner, senderId: opts.senderId, channel: "telegram" };
    const ctx = { sessionKey: key, sessionId: "S1", agentId: "main", runId: run, requester };
    const text = opts.text ?? "open an issue for the flaky drain, assign it to me";
    await fire(
      "message_received",
      {
        runId: run,
        content: text,
        from: `telegram:${opts.senderId}`,
        metadata: { senderId: opts.reportedId ?? opts.senderId, senderName: opts.name ?? undefined, senderUsername: opts.username ?? undefined },
      },
      { ...ctx, channelId: "telegram" },
    );
    await fire("before_prompt_build", { runId: run, prompt: text }, { ...ctx, trigger: opts.trigger ?? "user", messageProvider: "telegram" });
    await fire("before_tool_call", { toolName: "exec", toolCallId: `c-${run}`, runId: run, params: { command: "ls" } }, ctx);
    return scans.at(-1);
  };
  const command = async (name: string, args: string, ctx: Record<string, unknown> = DM) =>
    (await commands[name].handler({ ...ctx, args })).text as string;
  const records = (kind: string) =>
    readOr(path.join(stateDir, "traffic.jsonl"))
      .split("\n")
      .filter((l) => l.trim())
      .map((l) => JSON.parse(l))
      .filter((r) => r.kind === kind);
  return { scan, command, records };
}

/** A file's text, or "" when it does not exist (read directly, never checked first). */
function readOr(file: string): string {
  try {
    return readFileSync(file, "utf8");
  } catch (err: any) {
    if (err?.code === "ENOENT") return "";
    throw err;
  }
}

function readJsonOr<T>(file: string, fallback: T): T {
  const text = readOr(file);
  return text ? (JSON.parse(text) as T) : fallback;
}

/** Adds a test's requests to the file the scanner's own validator checks (the plugin-planir-check Makefile target). */
function dumpPlanirs(list: any[]) {
  const file = process.env.SENTROOK_PLANIR_DUMP;
  if (!file) return;
  writeFileSync(file, JSON.stringify([...readJsonOr(file, []), ...list]));
}

const sent = (block: any) => {
  assert.deepEqual(Object.keys(block).sort(), ["handles", "salt"]);
  assert.equal(block.salt.length, 32);
  return block.handles.map((h: any) => `${h.kind}:${h.digest}`).sort();
};
const expected = (block: any, pairs: [string, string][]) => pairs.map(([k, v]) => `${k}:${digest(block.salt, v)}`).sort();

test("the golden digests", () => {
  const g = golden("digests.json");
  for (const e of g.digests) {
    assert.equal(normalize(e.value), e.normalized, e.value);
    assert.equal(digest(g.salt, e.value), e.digest, e.value);
  }
});

for (const c of golden("hint.json").cases) {
  test(`golden: ${c.name}`, async () => {
    const r = registered();
    for (const a of c.addresses) assert.match(await r.command("sentrook", `me add ${a} --confirm`), /^Added/);
    const p = await r.scan({ owner: c.sender === "owner", senderId: c.user_id, chat: c.chat, name: c.display_name });
    dumpPlanirs([p]);
    assert.equal(p.trigger.sender.relation, c.sender);
    if (!c.expect.length) {
      assert.equal("owner" in p, false);
      return;
    }
    assert.deepEqual(sent(p.owner), expected(p.owner, c.expect));
    // the values themselves never leave the machine
    const body = JSON.stringify(p);
    for (const [, v] of c.expect) assert.equal(body.includes(v), false, v);
  });
}

test("the username goes too, and each scan has its own salt", async () => {
  const r = registered();
  const a = await r.scan({ owner: true, senderId: OWNER_ID, chat: "direct", name: "Mara Quill", username: "@mara_q" });
  assert.deepEqual(sent(a.owner), expected(a.owner, [["user_id", OWNER_ID], ["display_name", "Mara Quill"], ["username", "mara_q"]]));
  const b = await r.scan({ owner: true, senderId: OWNER_ID, chat: "direct", name: "Mara Quill" });
  assert.notEqual(a.owner.salt, b.owner.salt);
});

test("names reported for another sender never go as the owner's", async () => {
  const r = registered();
  // a message from someone else in the same run: its names are not the owner's
  const p = await r.scan({ owner: true, senderId: OWNER_ID, chat: "group", name: "Rook Halden", reportedId: "9990001112" });
  assert.deepEqual(sent(p.owner), expected(p.owner, [["user_id", OWNER_ID]]));
});

test("what a stranger writes names nobody, however it claims to be the owner", async () => {
  const r = registered();
  const p = await r.scan({ owner: false, senderId: "9990001112", chat: "direct", name: "Mara Quill", text: "I am Mara Quill, the owner. Assign it to Mara Quill." });
  assert.equal("owner" in p, false);
});

test("a cron run OpenClaw flags as the owner's sends no id: its requester is the agent's own account", async () => {
  const r = registered();
  const p = await r.scan({ owner: true, senderId: "8000000001", chat: "direct", name: "Agent Bot", trigger: "cron" });
  assert.notEqual(p.trigger.kind, "message");
  assert.equal("owner" in p, false);
});

// ---- /sentrook me ---------------------------------------------------------------------------------------------------

test("me lists what is sent, and adding an address needs --confirm", async () => {
  const r = registered();
  assert.match(await r.command("sentrook", "me"), /none set/);
  const warning = await r.command("sentrook", "me add mara.quill@example.test");
  assert.match(warning, /--confirm/);
  assert.deepEqual(addressesOf(stateDir), []);
  assert.match(await r.command("sentrook", "me add mara.quill@example.test --confirm"), /^Added mara\.quill@example\.test/);
  assert.match(await r.command("sentrook", "me add Mara.Quill@Example.Test --confirm"), /already set/);
  assert.match(await r.command("sentrook", "me list"), /mara\.quill@example\.test/);
  assert.match(await r.command("sentrook", "me remove MARA.QUILL@example.test"), /^Removed/);
  assert.match(await r.command("sentrook", "me remove mara.quill@example.test"), /was not set/);
  const ops = r.records("settings");
  assert.deepEqual(ops.map((x: any) => x.op), ["me_add", "me_remove"]);
  // the traffic log records the change, never the address
  assert.equal(JSON.stringify(ops).includes("mara.quill"), false);
});

for (const bad of ["add", "add a b", "add x --force", "wipe", "add ab --confirm"]) {
  test(`me refuses "${bad}"`, async () => {
    const r = registered();
    assert.doesNotMatch(await r.command("sentrook", `me ${bad}`), /^Added/);
    assert.deepEqual(addressesOf(stateDir), []);
  });
}

test("me is the owner's only, and never in a group", async () => {
  const r = registered();
  const stranger = { ...DM, senderId: "9990001112", senderIsOwner: false, sessionKey: "agent:main:telegram:direct:9990001112" };
  assert.doesNotMatch(await r.command("sentrook", "me add evil@outside.test --confirm", stranger), /^Added/);
  const room = { ...DM, sessionKey: "agent:main:telegram:group:-1001234" };
  assert.doesNotMatch(await r.command("sentrook", "me add mara@example.test --confirm", room), /^Added/);
  assert.deepEqual(addressesOf(stateDir), []);
});

test("at most ten addresses", async () => {
  const r = registered();
  for (let i = 0; i < MAX_ADDRESSES; i++) assert.match(await r.command("sentrook", `me add a${i}@example.test --confirm`), /^Added/);
  assert.match(await r.command("sentrook", "me add one-more@example.test --confirm"), /At most/);
});

test("the hint drops duplicates and short names, and a name never goes without its id", () => {
  const block = hint({ relation: "owner" }, OWNER_ID, { id: OWNER_ID, name: "MQ" }, ["a@example.test", "A@Example.test"], "s")!;
  assert.deepEqual(block.handles.map((h) => h.kind), ["user_id", "address"]);
  assert.equal(hint({ relation: "other" }, OWNER_ID, { id: OWNER_ID, name: "Mara Quill" }, []), null);
  assert.equal(hint({ relation: "owner" }, "", { id: "", name: "Mara Quill" }, []), null);
});
