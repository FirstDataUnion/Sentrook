import "./testEnv.testutil.ts";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { fileURLToPath, pathToFileURL } from "node:url";
import { afterEach, beforeEach, test } from "node:test";

import { clearScanTokenCache } from "./auth.ts";
import { helpText } from "./commands.ts";
import { scanModel } from "./dashboard.ts";
import { actionOf, recentScans, reviewOf } from "./history.ts";
import plugin from "./index.ts";
import { chatCommand, refusal } from "./owner.ts";
import * as setupWindow from "./setupWindow.ts";
import * as snooze from "./snooze.ts";
import { readTime, Store } from "./store.ts";
import { verbCommand } from "./ownerVerb.testutil.ts";

/**
 * Snooze: owner-only relief from review prompts, kept in `<state>/sentrook/snooze.json`.
 *
 * A snooze turns an attended review into an allow, for one session (the default) or every session,
 * for at most 24 hours. It never touches a block, a review the scanner enforces, or an unattended run.
 *
 * The fixture is shared with the Hermes plugin's tests: both hosts print the same text for the same
 * state. Its times are read at NOW; `S1` is the session its first entry belongs to.
 */
const FIXTURES = fileURLToPath(new URL("../../fixtures/snooze/", import.meta.url));
const NOW = new Date("2026-10-29T12:00:00Z");
/** The install salt each test pins (the id-refs fixture's), so the session refs below, and the fixtures', are known. */
const TEST_SALT = "golden-salt";
const S1 = snooze.sessionRef("S1", TEST_SALT);
const golden = (name: string) => readFileSync(path.join(FIXTURES, name), "utf8").replace(/\n+$/, "");

const ENV_KEYS = [
  "OPENCLAW_STATE_DIR",
  "SENTROOK_DEV_ENDPOINTS",
  "SENTROOK_SCAN_URL",
  "SENTROOK_OIDC_ISSUER",
  "SENTROOK_SCAN_CLIENT_ID",
  "SENTROOK_SCAN_CLIENT_SECRET",
  "SENTROOK_MODE",
  "SENTROOK_SETUP_WINDOW",
];
const savedEnv: Record<string, string | undefined> = {};
const realFetch = globalThis.fetch;
let stateDir = "";
let file = "";
let scans: any[] = [];
/** Fields a test sets on top of the marker scanner's reply. */
let override: Record<string, unknown> = {};

/** A fake scanner: risk from markers in the command; 500 on FAIL; ENFORCE enforces a review below the line. */
beforeEach(() => {
  for (const k of ENV_KEYS) savedEnv[k] = process.env[k];
  const dir = mkdtempSync(path.join(tmpdir(), "sentrook-snooze-"));
  mkdirSync(path.join(dir, "sentrook"), { recursive: true });
  writeFileSync(path.join(dir, "sentrook", "salt"), TEST_SALT);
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
  file = path.join(stateDir, "snooze.json");
  scans = [];
  override = {};
  clearScanTokenCache();
  globalThis.fetch = (async (input: any, init?: RequestInit) => {
    const url = String(input);
    const reply = (status: number, body: unknown) =>
      new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
    if (url.endsWith("/.well-known/openid-configuration")) return reply(200, { token_endpoint: "http://idp.test/oauth/token" });
    if (url.endsWith("/oauth/token")) return reply(200, { access_token: "tok", expires_in: 600 });
    const planir = JSON.parse(String(init?.body));
    scans.push(planir);
    const cmd = String(planir.pending_call.arguments.command ?? "");
    if (cmd.includes("FAIL")) return reply(500, { error: { code: "boom" } });
    const risk = cmd.includes("EXFIL") ? 92 : cmd.includes("REVIEW") ? 55 : 5;
    return reply(200, {
      response_version: "2.0",
      request_id: planir.request_id,
      status: "ok",
      risk,
      enforced: cmd.includes("ENFORCE") ? "review" : null,
      ceiling: cmd.includes("CEILING") ? "review" : null,
      reasons: [],
      state: "s",
      ...override,
    });
  }) as typeof fetch;
});
afterEach(() => {
  for (const k of ENV_KEYS) {
    if (savedEnv[k] === undefined) delete process.env[k];
    else process.env[k] = savedEnv[k];
  }
  globalThis.fetch = realFetch;
});

/** Registers the plugin with fake host registrars: its chat commands, CLI actions and hooks. */
async function registered(pluginConfig: Record<string, unknown> = {}, host: Record<string, unknown> = {}) {
  const commands: Record<string, any> = {};
  const cliActions: Record<string, (...args: unknown[]) => Promise<void> | void> = {};
  const on: Record<string, Array<(e: any, c: any) => any>> = {};
  const node = (prefix: string): any => {
    const self: any = {
      description: () => self,
      option: () => self,
      allowUnknownOption: () => self,
      command: (name: string) => node(`${prefix}${name} `),
      action: (fn: () => Promise<void>) => {
        cliActions[prefix.trim()] = fn;
        return self;
      },
    };
    return self;
  };
  let cliRegistrar: ((ctx: { program: any }) => Promise<void> | void) | undefined;
  plugin.register({
    pluginConfig,
    registrationMode: "full",
    config: { tools: { exec: { mode: "full" } }, ...host },
    logger: { info: () => undefined, warn: () => undefined, error: () => undefined },
    on: (hook: string, h: any) => (on[hook] ??= []).push(h),
    registerCli: (r: any) => {
      cliRegistrar = r;
    },
    registerCommand: (def: any) => {
      commands[def.name] = def;
    },
  } as any);
  await cliRegistrar!({ program: node("") });
  const fire = async (hook: string, event: any, ctx: any) => {
    let out: any;
    for (const h of on[hook] ?? []) out = await h(event, ctx);
    return out;
  };
  /**
   * One scan of `command` in session `sid`, from a run with `trigger` (null: not recorded) and
   * `extra` run context: the hook's result and the scan's traffic record. A user turn is the owner's own (the host's
   * owner flag on the requester) unless `extra` says who sent it: a snooze relaxes only the owner's own turns.
   */
  const scan = async (command: string, sid = "S1", trigger: string | null = "user", extra: Record<string, unknown> = {}) => {
    const runId = `r-${sid}`;
    const owner = trigger === "user" && !("requester" in extra) ? { requester: { senderIsOwner: true, channel: "webchat" } } : {};
    const ctx = { sessionKey: `agent:main:${sid}`, sessionId: sid, agentId: "main", runId, ...(trigger ? { trigger } : {}), ...owner, ...extra };
    await fire("before_prompt_build", { runId, prompt: trigger === "cron" ? "[cron:abc nightly] run" : "tidy up" }, ctx);
    const out = await fire("before_tool_call", { toolName: "exec", toolCallId: `c${scans.length}`, runId, params: { command } }, ctx);
    return { out, rec: records("scan").at(-1) };
  };
  return { commands, cliActions, scan, fire };
}

type Registered = Awaited<ReturnType<typeof registered>>;

/** What the host passes an admitted owner on a Control UI connection, sent from session `S1`. */
function ownerCtx(args: string, extra: Record<string, unknown> = {}) {
  return {
    senderId: "",
    channel: "webchat",
    senderIsOwner: true,
    gatewayClientScopes: ["operator.read", "operator.write", "operator.admin"],
    assertOwnerCurrent: () => undefined,
    sessionKey: "agent:main:S1",
    sessionId: "S1",
    args,
    ...extra,
  };
}

async function run(r: Registered, args: string, extra: Record<string, unknown> = {}) {
  return (await verbCommand(r.commands, "snooze").handler(ownerCtx(args, extra))).text as string;
}

async function cli(r: Registered, ...args: string[]): Promise<string> {
  const lines: string[] = [];
  const real = console.log;
  console.log = (...a: unknown[]) => void lines.push(a.map(String).join(" "));
  try {
    await r.cliActions["sentrook snooze [args...]"]!(args);
  } finally {
    console.log = real;
  }
  return lines.join("\n");
}

function records(kind: string): any[] {
  const log = path.join(stateDir, "traffic.jsonl");
  if (!existsSync(log)) return [];
  return readFileSync(log, "utf8")
    .trim()
    .split("\n")
    .map((l) => JSON.parse(l))
    .filter((rec) => rec.kind === kind);
}

const stored = () => JSON.parse(readFileSync(file, "utf8"));

function put(...entries: unknown[]) {
  mkdirSync(stateDir, { recursive: true });
  writeFileSync(file, JSON.stringify({ version: 1, snoozes: entries }));
}

function entry(scope = "session", ref = S1, minutes = 60) {
  const now = new Date();
  return {
    scope,
    ...(scope === "session" ? { session_ref: ref } : {}),
    set_at: snooze.iso(now),
    expires_at: snooze.iso(new Date(now.getTime() + minutes * 60_000)),
  };
}

// ---- the shared fixture ----------------------------------------------------------------------------

test("the fixture renders", () => {
  mkdirSync(stateDir, { recursive: true });
  copyFileSync(path.join(FIXTURES, "snooze.json"), file);
  const data = snooze.load(stateDir);
  assert.equal(S1, "s_45843758e038");
  assert.equal(snooze.formatStatus(data, S1, NOW), golden("status-session.txt"));
  assert.equal(snooze.formatStatus(data, null, NOW), golden("status-no-session.txt"));
  assert.equal(snooze.statusLine(data, NOW), golden("status-line.txt"));
});

test("the setup window's fixture renders: status and the status line show setup mode", () => {
  mkdirSync(stateDir, { recursive: true });
  copyFileSync(path.join(FIXTURES, "snooze-setup.json"), file);
  const data = snooze.load(stateDir);
  assert.equal(snooze.formatStatus(data, S1, NOW), golden("status-setup.txt"));
  assert.equal(snooze.statusLine(data, NOW), golden("status-setup-line.txt"));
  // the window is not a snooze the owner set: it never counts as one
  assert.equal(snooze.active(data, snooze.sessionRef("S2", TEST_SALT), NOW), false);
  assert.equal(setupWindow.until(data, NOW)?.toISOString(), "2026-10-29T12:45:00.000Z");
});

test("entries that must never apply: expired, too far away, no or unreadable expiry, unknown scope", () => {
  const raw = JSON.parse(readFileSync(path.join(FIXTURES, "snooze.json"), "utf8"));
  raw.snoozes = raw.snoozes.filter((e: any) => typeof e !== "object" || e.scope !== "all");
  mkdirSync(stateDir, { recursive: true });
  writeFileSync(file, JSON.stringify(raw));
  const data = snooze.load(stateDir);
  assert.ok(snooze.active(data, S1, NOW));
  assert.ok(snooze.active(data, "s_0d75998eb339", NOW));
  for (const ref of [1, 2, 3, 4, 5, 6, 7, 8].map((i) => `s_00000000000${i}`).concat("s_x")) {
    assert.ok(!snooze.active(data, ref, NOW), ref);
  }
  assert.ok(!snooze.active(data, S1, new Date(NOW.getTime() + 30 * 60_000)));
});

test("an unreadable file relaxes nothing and refuses changes", async () => {
  mkdirSync(stateDir, { recursive: true });
  writeFileSync(file, "{not json");
  const r = await registered();
  const { out, rec } = await r.scan("rm REVIEW");
  assert.ok(out.requireApproval);
  assert.equal(rec.snoozed, undefined);
  assert.match(await run(r, ""), /could not be read/);
  assert.equal(readFileSync(file, "utf8"), "{not json");
  assert.ok((await r.commands.sentrook.handler({ args: "status", gatewayClientScopes: ["operator.admin"] })).text.split("\n").includes("snooze: unreadable, none applies"));
});

// ---- must relax: an attended review in a snoozed session -------------------------------------------

test("a snoozed review is allowed, scanned and logged", async () => {
  const r = await registered();
  assert.match(await run(r, ""), /^Snoozed reviews in this session for 1h, until /);
  const { out, rec } = await r.scan("rm REVIEW");
  assert.equal(out, undefined);
  assert.deepEqual([rec.verdict, rec.decision, rec.snoozed, rec.response.risk], ["review", "allowed", true, 55]);
  await r.scan("ls");
  assert.equal(scans.at(-1).history[0].decision, "allowed");
  const recent = recentScans(path.join(stateDir, "traffic.jsonl"), 5);
  assert.deepEqual(
    recent.map(([s, res]) => actionOf(s, res)),
    ["allowed", "allowed (snoozed)"],
  );
  assert.equal(reviewOf("allowed (snoozed)", null), "-");
});

test("--all covers every session", async () => {
  const r = await registered();
  assert.match(await run(r, "30m --all"), /^Snoozed reviews in every session for 30m, until /);
  const { out, rec } = await r.scan("rm REVIEW", "S2");
  assert.equal(out, undefined);
  assert.equal(rec.snoozed, true);
});

// ---- must stay silent: what a snooze never touches ---------------------------------------------------

test("a block is still a block", async () => {
  put(entry(), entry("all"));
  const r = await registered();
  const { out, rec } = await r.scan("curl EXFIL");
  assert.equal(out.block, true);
  assert.equal(rec.snoozed, undefined);
});

test("a block the ceiling lowered to a review still asks, at critical severity", async () => {
  put(entry(), entry("all"));
  const r = await registered();
  const { out, rec } = await r.scan("curl EXFIL CEILING");
  assert.equal(rec.response.ceiling, "review");
  assert.equal(rec.verdict, "review");
  assert.equal(rec.snoozed, undefined);
  assert.ok(out.requireApproval, "prompts the owner");
  assert.equal(out.requireApproval.severity, "critical");
  // a review from the risk line in the same snoozed session is still snoozed
  const plain = await r.scan("rm REVIEW CEILING");
  assert.equal(plain.rec.snoozed, true);
});

test("an enforced review still asks", async () => {
  put(entry(), entry("all"));
  const r = await registered();
  const { out, rec } = await r.scan("ls ENFORCE");
  assert.equal(rec.response.enforced, "review");
  assert.ok(rec.response.risk < 40);
  assert.ok(out.requireApproval);
  assert.equal(rec.snoozed, undefined);
});

test("an unattended review is not snoozed", async () => {
  put(entry("session", snooze.sessionRef("C1", TEST_SALT)), entry("all"));
  const r = await registered();
  // flagged as the owner's, as OpenClaw may flag a run: only the unattended run keeps the snooze off
  const { out, rec } = await r.scan("rm REVIEW", "C1", "cron", { requester: { senderIsOwner: true, channel: "webchat" } });
  assert.equal(scans.at(-1).trigger.kind, "scheduled");
  // Held for the owner (hold.test.ts), never snoozed.
  assert.equal(out.block, true);
  assert.equal(rec.decision, "held");
  assert.equal(rec.snoozed, undefined);
});

test("a subagent review is not snoozed, even where the approval policy leaves subagents out: it is held", async () => {
  put(entry("session", snooze.sessionRef("sub-1", TEST_SALT)), entry("all"));
  const r = await registered({ approval: { scheduledIntentKinds: ["cron"] } });
  const { out, rec } = await r.scan("rm REVIEW", "sub-1", "user", { inputProvenance: { sourceRole: "subagent" } });
  assert.equal(scans.at(-1).trigger.kind, "subagent");
  // OpenClaw cannot show a subagent's prompt: held for the owner (subagentRuns.test.ts), never snoozed.
  assert.equal(out.block, true);
  assert.equal(rec.decision, "held");
  assert.equal(rec.snoozed, undefined);
});

test("a run whose trigger was not recorded is not snoozed", async () => {
  put(entry(), entry("all"));
  const r = await registered();
  // the owner's flag on it: only the missing trigger keeps the snooze off
  const { out, rec } = await r.scan("rm REVIEW", "S1", null, { requester: { senderIsOwner: true, channel: "webchat" } });
  assert.equal(scans.at(-1).trigger.kind, "unknown");
  assert.ok(out.requireApproval);
  assert.equal(rec.snoozed, undefined);
});

test("a time with a field out of range is unreadable, not rolled forward", () => {
  for (const raw of [
    "2026-10-29T24:00Z",
    "2026-10-29T12:60Z",
    "2026-10-29T12:30:60Z",
    "2026-02-30T00:00Z",
    "2025-02-29T00:00Z",
    "2026-13-01T00:00Z",
    "2026-00-01T00:00Z",
    "2026-10-00T00:00Z",
    "0000-01-01T00:00Z",
    "2026-10-29T12:00+24:00",
    "2026-10-29T12:00+01:60",
    "2026-10-29 12:00Z",
    "0001-01-01T00:00+01:00",
    "9999-12-31T23:59-01:00",
    "\u00852026-10-29T12:00Z",
    "\ufeff2026-10-29T12:00Z",
    "tomorrow",
    42,
  ]) {
    assert.equal(readTime(raw), null, String(raw));
  }
  assert.equal(readTime("2026-10-29T12:30:59.5+01:00")?.toISOString(), "2026-10-29T11:30:59.500Z");
  assert.equal(readTime("2028-02-29T00:00")?.toISOString(), "2028-02-29T00:00:00.000Z");
  assert.equal(readTime(" 2026-10-29T23:59:59-23:59 ")?.toISOString(), "2026-10-30T23:58:59.000Z");
  assert.equal(readTime("\t2026-10-29T12:00Z\r\n")?.toISOString(), "2026-10-29T12:00:00.000Z");
});

test("an expired snooze no longer applies", async () => {
  put(entry("session", S1, -1), entry("all", S1, -1));
  const r = await registered();
  const { out, rec } = await r.scan("rm REVIEW");
  assert.ok(out.requireApproval);
  assert.equal(rec.snoozed, undefined);
  assert.equal((await run(r, "status")).split("\n")[0], "Snooze: off");
});

test("a session snooze does not leak into other sessions", async () => {
  const r = await registered();
  await run(r, "2h");
  const other = await r.scan("rm REVIEW", "S2");
  assert.ok(other.out.requireApproval);
  assert.equal(other.rec.snoozed, undefined);
  assert.equal((await r.scan("rm REVIEW", "S1")).out, undefined);
});

test("scan errors and observe mode are not snoozed", async () => {
  put(entry(), entry("all"));
  const r = await registered();
  const failed = await r.scan("FAIL");
  assert.ok(failed.out.requireApproval);
  assert.equal(failed.rec.decision, "blocked_on_error");
  assert.equal(failed.rec.snoozed, undefined);
  process.env.SENTROOK_MODE = "observe";
  const observed = await r.scan("rm REVIEW");
  assert.equal(observed.out, undefined);
  assert.equal(observed.rec.snoozed, undefined);
});

// ---- a snooze in a chat the owner attends: a relaxable block asks instead ---------------------------------

const RELAX_DOC = JSON.parse(readFileSync(path.join(FIXTURES, "relax.json"), "utf8"));
const NOTE = RELAX_DOC.relaxed_note as string;
const STRONG_NOTE = RELAX_DOC.strong_note as string;
const STRONG_BECAUSE = RELAX_DOC.strong_because as string;
const RELAX = RELAX_DOC.cases as {
  name: string;
  response: Record<string, unknown>;
  attended: boolean;
  snoozed: boolean;
  sender: "owner" | "other" | "owner_in_group" | "other_in_group" | "unknown" | "owner_email";
  snooze_scope?: "all" | "setup";
  mode?: "observe";
  outcome: "allow" | "snoozed" | "review" | "block" | "held" | "observed";
  severity?: "warning" | "critical";
  warning?: "relaxed" | "strong";
  then?: Outcome & { answer: "once" | "always"; response: Record<string, unknown> };
}[];
/** Each fixture sender as OpenClaw reports it on an attended turn: the session key and the requester. */
const SENDERS: Record<string, Record<string, unknown>> = {
  owner: { sessionKey: "agent:main:direct:owner", requester: { senderIsOwner: true, channel: "webchat" } },
  other: { sessionKey: "agent:main:direct:someone", requester: { senderIsOwner: false, channel: "telegram" } },
  owner_in_group: { sessionKey: "agent:main:telegram:group:g1", requester: { senderIsOwner: true, channel: "telegram" } },
  other_in_group: { sessionKey: "agent:main:telegram:group:g1", requester: { senderIsOwner: false, channel: "telegram" } },
  // a message turn the host names no sender for: no requester and no owner flag on the run (on a chat channel, where
  // OpenClaw can ask)
  unknown: { sessionKey: "agent:main:direct:someone", requester: undefined, channel: "telegram" },
  owner_email: { sessionKey: "agent:main:email:direct:owner", requester: { senderIsOwner: true, channel: "email" } },
};
const WANT_SENDER: Record<string, unknown> = {
  owner: { relation: "owner", basis: ["host_owner_flag"] },
  other: { relation: "other", basis: ["none"] },
  owner_in_group: { relation: "owner", basis: ["group_chat"] },
  other_in_group: { relation: "other", basis: ["group_chat"] },
  unknown: { relation: "unknown", basis: ["none"] },
  owner_email: { relation: "owner", basis: ["host_owner_flag"] },
};

type Outcome = {
  outcome: "allow" | "snoozed" | "review" | "block" | "held" | "observed";
  severity?: "warning" | "critical";
  warning?: "relaxed" | "strong";
};

function assertOutcome(out: any, rec: any, c: Outcome, name: string) {
  if (c.outcome === "allow") {
    assert.equal(out, undefined, name);
    assert.equal(rec.decision, "allowed");
    assert.equal(rec.snoozed, undefined);
  } else if (c.outcome === "snoozed") {
    assert.equal(out, undefined, name);
    assert.equal(rec.decision, "allowed");
    assert.equal(rec.snoozed, true);
  } else if (c.outcome === "observed") {
    assert.equal(out, undefined, name);
    assert.equal(rec.mode, "observe");
    assert.equal(rec.snoozed, undefined);
  } else if (c.outcome === "review") {
    assert.ok(out?.requireApproval, `prompts the owner: ${name}`);
    assert.deepEqual([rec.verdict, rec.decision, rec.snoozed], ["review", "review_timed_out", undefined]);
    assert.equal(out.requireApproval.severity, c.severity);
  } else if (c.outcome === "block") {
    assert.equal(out?.block, true, name);
    assert.match(out.blockReason, /^Sentrook security block:/);
    assert.deepEqual([rec.verdict, rec.decision], ["block", "blocked"]);
  } else {
    assert.equal(out.block, true, name);
    assert.equal(rec.decision, "held");
  }
  assert.equal(rec.relaxed, c.warning ? true : undefined, name);
  assert.equal(rec.relaxed_strong, c.warning === "strong" ? true : undefined, name);
  if (c.outcome === "review") {
    // the owner is told why a block asks: the shared line is on the card, and only then
    const lines = out.requireApproval.description.split("\n");
    assert.equal(lines.includes(NOTE), c.warning === "relaxed");
    assert.equal(lines.includes(STRONG_NOTE), c.warning === "strong");
    assert.equal(lines.some((l: string) => l.startsWith(STRONG_BECAUSE)), c.warning === "strong");
    // a block a snooze turned into a question offers Allow once and Deny only
    if (c.warning) assert.deepEqual(out.requireApproval.allowedDecisions, ["allow-once", "deny"]);
  }
}

/** The fixture's answers as OpenClaw's approval resolves them. */
const ANSWERS: Record<string, string> = { once: "allow-once", always: "allow-always" };

for (const c of RELAX) {
  test(`snooze outcome: ${c.name}`, async () => {
    const sid = c.attended ? "S1" : "C1";
    if (c.snoozed) {
      put(c.snooze_scope ? entry(c.snooze_scope) : entry("session", snooze.sessionRef(sid, TEST_SALT)));
    }
    if (c.mode === "observe") process.env.SENTROOK_MODE = "observe";
    override = { ceiling: null, ...c.response };
    const r = await registered();
    const extra = c.attended ? SENDERS[c.sender] : {};
    const trigger = c.attended ? "user" : "cron";
    const { out, rec } = await r.scan("run it", sid, trigger, extra);
    if (c.attended) assert.deepEqual(rec.planir.trigger.sender, WANT_SENDER[c.sender]);
    assertOutcome(out, rec, c, c.name);
    // only a review the setup window alone let through says so
    assert.equal(rec.snooze_scope, c.outcome === "snoozed" && c.snooze_scope === "setup" ? "setup" : undefined, c.name);
    if (c.then) {
      await out.requireApproval.onResolution(ANSWERS[c.then.answer]);
      override = { ceiling: null, ...c.then.response };
      const again = await r.scan("run it", sid, trigger, extra);
      assertOutcome(again.out, again.rec, c.then, `${c.name} (then)`);
    }
  });
}

test("a relaxed block asks every time and keeps its score", async () => {
  const r = await registered();
  await run(r, "");
  override = { risk: 92, relaxable: true };
  for (let i = 0; i < 2; i++) {
    const { out, rec } = await r.scan("openclaw cron edit nightly --every 6h");
    assert.equal(out.requireApproval.severity, "critical");
    assert.ok(out.requireApproval.description.split("\n").includes(NOTE));
    assert.deepEqual([rec.verdict, rec.relaxed, rec.snoozed, rec.response.risk], ["review", true, undefined, 92]);
  }
});

// ---- beta: a snooze in the owner's own chat turns every block into a question, with a warning --------------

const FLOOR_BLOCK = RELAX.find((c) => c.name.includes("sensitive-data floor block asks"))!.response;
const OWNER = SENDERS.owner;

test("a strong block asks every time, Allow once and Deny only, and suggests no grant", async () => {
  const r = await registered();
  await run(r, "");
  // a relaxed block of the same reply would suggest the grant
  override = { risk: 92, relaxable: true, grant_hints: [{ kind: "destination", pattern: "paste.example.net", risk: 20 }] };
  const control = await r.scan("run it", "S1", "user", OWNER);
  assert.ok(control.out.requireApproval.description.includes("/sentrook grant"), control.out.requireApproval.description);
  override = {
    ...FLOOR_BLOCK,
    grant_hints: [{ kind: "destination", pattern: "paste.example.net", risk: 20 }],
    action_fingerprint: "afp1:exec|F",
  };
  const ids = new Set<string>();
  for (let i = 0; i < 3; i++) {
    const { out, rec } = await r.scan("run it", "S1", "user", OWNER);
    const ask = out.requireApproval;
    assert.equal(ask.severity, "critical");
    assert.deepEqual(ask.allowedDecisions, ["allow-once", "deny"]);
    assert.ok(ask.description.split("\n").includes(STRONG_NOTE));
    assert.ok(!ask.description.includes("/sentrook grant") && !ask.description.includes("revoke"), ask.description);
    assert.deepEqual([rec.verdict, rec.relaxed, rec.relaxed_strong, rec.response.risk], ["review", true, true, 92]);
    // the owner allows this call once; the next identical call asks again
    await ask.onResolution("allow-once");
    ids.add(rec.request_id);
  }
  assert.equal(ids.size, 3);
  assert.equal(records("grants").length, 0);
});

test("a strong block where the host still answers allow-always sets nothing and the next call asks", async () => {
  const r = await registered();
  await run(r, "");
  override = { ...FLOOR_BLOCK, grant_hints: [{ kind: "destination", pattern: "paste.example.net", risk: 20 }] };
  const first = await r.scan("run it", "S1", "user", OWNER);
  await first.out.requireApproval.onResolution("allow-always");
  assert.equal(records("grants").length, 0);
  const again = await r.scan("run it", "S1", "user", OWNER);
  assert.ok(again.out.requireApproval, "asks again");
});

test("a strong block without a snooze, in a cron, subagent, heartbeat or webhook run stays a block", async () => {
  put(entry("all"));
  override = { ...FLOOR_BLOCK };
  const r = await registered();
  for (const [sid, trigger] of [["C1", "cron"], ["SUB", "subagent"], ["H1", "heartbeat"], ["W1", "event"]] as const) {
    // the owner's own requester, as OpenClaw may attach to a run it starts: the run is still not attended
    const { out, rec } = await r.scan("run it", sid, trigger, { requester: { senderIsOwner: true, channel: "webchat" } });
    assert.equal(out.block, true, trigger);
    assert.equal(rec.relaxed, undefined, trigger);
  }
  put();
  const { out, rec } = await r.scan("run it", "S1", "user", OWNER);
  assert.equal(out.block, true);
  assert.equal(rec.relaxed, undefined);
});

test("a message another session sent into the owner's chat never reaches a snooze prompt", async () => {
  put(entry());
  override = { ...FLOOR_BLOCK };
  const r = await registered();
  for (const kind of ["inter_session", "internal_system"]) {
    // trigger user, the owner's flag on the requester: only the provenance says another session wrote it
    const { out, rec } = await r.scan("run it", "S1", "user", { ...OWNER, inputProvenance: { kind } });
    assert.equal(rec.planir.trigger.kind, "system", kind);
    assert.equal(out.block, true, kind);
    assert.equal(rec.relaxed, undefined, kind);
  }
  // nor is its review snoozed: it asks
  override = { risk: 55, enforced: null, status: "ok" };
  const { out, rec } = await r.scan("run it", "S1", "user", { ...OWNER, inputProvenance: { kind: "inter_session" } });
  assert.ok(out.requireApproval, "a review asks");
  assert.equal(rec.snoozed, undefined);
});

test("observe mode asks nothing of a strong block", async () => {
  put(entry());
  process.env.SENTROOK_MODE = "observe";
  override = { ...FLOOR_BLOCK };
  const r = await registered();
  const { out, rec } = await r.scan("run it", "S1", "user", OWNER);
  assert.equal(out, undefined);
  assert.equal(rec.verdict, "block");
  assert.equal(rec.relaxed, undefined);
});

test("the beta switch: off, only a relaxable block asks", () => {
  const owner = { trigger: { kind: "message", sender: { relation: "owner", basis: ["host_owner_flag"] } }, session: { agent_role: "main" }, self_edit: null };
  assert.equal(snooze.asks(FLOOR_BLOCK, "block", owner, { blocksAsk: true }), "strong");
  assert.equal(snooze.asks(FLOOR_BLOCK, "block", owner, { blocksAsk: false }), null);
  assert.equal(snooze.asks({ risk: 92, relaxable: true }, "block", owner, { blocksAsk: false }), "relaxed");
  assert.equal(snooze.asks(FLOOR_BLOCK, "review", owner, { blocksAsk: true }), null);
});

test("ownerAttends reads the request as the scanner's attended-owner check does", () => {
  const p = (sender: unknown, extra: Record<string, unknown> = {}) => ({ trigger: { kind: "message", sender }, session: { agent_role: "main" }, ...extra });
  assert.equal(snooze.ownerAttends(p({ relation: "owner", basis: ["host_owner_flag"] })), true);
  assert.equal(snooze.ownerAttends(p({ relation: "owner", basis: ["local_terminal"] }, { self_edit: null })), true);
  assert.equal(snooze.ownerAttends(p({ relation: "owner", basis: ["none"] })), false);
  assert.equal(snooze.ownerAttends(p({ relation: "owner", basis: ["host_owner_flag", "group_chat"] })), false);
  assert.equal(snooze.ownerAttends(p({ relation: "owner", basis: ["host_open_access"] })), false);
  assert.equal(snooze.ownerAttends(p({ relation: "trusted", basis: ["plugin_allowlist:sender"] })), false);
  assert.equal(snooze.ownerAttends(p({ relation: "owner", basis: ["host_owner_flag"] }, { session: { agent_role: "subagent" } })), false);
  assert.equal(snooze.ownerAttends(p({ relation: "owner", basis: ["host_owner_flag"] }, { self_edit: { kind: "x" } })), false);
  assert.equal(snooze.ownerAttends({ trigger: { kind: "scheduled", sender: { relation: "owner", basis: ["host_owner_flag"] } }, session: { agent_role: "main" } }), false);
  assert.equal(snooze.ownerAttends({}), false);
});

test("the asked list keeps each action once, newest last, at most ASKED_MAX, and survives a save and load", () => {
  const sess: { snoozeAsked?: string[] } = {};
  for (let i = 0; i < 3; i++) snooze.noteAsked(sess, { action_fingerprint: `afp1:x|${i}` });
  snooze.noteAsked(sess, { action_fingerprint: "afp1:x|0" });
  assert.deepEqual(sess.snoozeAsked, ["afp1:x|1", "afp1:x|2", "afp1:x|0"]);
  snooze.noteAsked(sess, { action_fingerprint: null });
  snooze.noteAsked(sess, {});
  assert.equal(sess.snoozeAsked!.length, 3);
  for (let i = 3; i < 3 + snooze.ASKED_MAX; i++) snooze.noteAsked(sess, { action_fingerprint: `afp1:x|${i}` });
  assert.equal(sess.snoozeAsked!.length, snooze.ASKED_MAX);
  const newest = `afp1:x|${2 + snooze.ASKED_MAX}`;
  assert.equal(sess.snoozeAsked!.at(-1), newest);
  assert.ok(!snooze.askedBefore(sess, { action_fingerprint: "afp1:x|0" }));
  assert.ok(snooze.askedBefore(sess, { action_fingerprint: newest }));
  assert.ok(!snooze.askedBefore(sess, {}));
  // the session file keeps it
  const store = new Store(stateDir);
  const saved = store.loadSession("S9");
  saved.snoozeAsked = sess.snoozeAsked;
  store.saveSession("S9", saved, 100);
  const loaded = new Store(stateDir).loadSession("S9");
  assert.deepEqual(loaded.snoozeAsked, sess.snoozeAsked);
  assert.ok(snooze.askedBefore(loaded, { action_fingerprint: newest }));
});

test("a channel whose senders anyone can claim keeps a strong block, not a relaxable one", () => {
  const owner = { trigger: { kind: "message", sender: { relation: "owner", basis: ["host_owner_flag"] } }, session: { agent_role: "main" }, self_edit: null };
  for (const channel of ["email", "SMS", "irc", "ntfy"]) {
    assert.equal(snooze.asks(FLOOR_BLOCK, "block", owner, { channel }), null, channel);
    assert.equal(snooze.asks({ risk: 92, relaxable: true }, "block", owner, { channel }), "relaxed", channel);
  }
  for (const channel of ["telegram", "webchat", null]) assert.equal(snooze.asks(FLOOR_BLOCK, "block", owner, { channel }), "strong");
});

test("observe mode relaxes nothing", async () => {
  put(entry());
  process.env.SENTROOK_MODE = "observe";
  override = { risk: 92, relaxable: true };
  const r = await registered();
  const { out, rec } = await r.scan("run it");
  assert.equal(out, undefined);
  assert.equal(rec.verdict, "block");
  assert.equal(rec.relaxed, undefined);
});

test("a run whose trigger was not recorded is never relaxed", async () => {
  put(entry(), entry("all"));
  override = { risk: 92, relaxable: true };
  const r = await registered();
  const { out, rec } = await r.scan("run it", "S1", null);
  assert.equal(out.block, true);
  assert.equal(rec.relaxed, undefined);
});

// ---- the commands ------------------------------------------------------------------------------------

test("only the owner may snooze", async () => {
  const r = await registered();
  assert.deepEqual(verbCommand(r.commands, "snooze").requiredScopes, ["operator.admin"]);
  assert.equal(await run(r, "--all", { senderIsOwner: false }), refusal("snooze"));
  assert.equal(await run(r, "status", { senderIsOwner: false }), refusal("snooze"));
  assert.ok(!existsSync(file));
  const audit = records("command").at(-1);
  assert.deepEqual([audit.verb, audit.outcome], ["snooze", "refused"]);
  assert.equal((await r.commands.sentrook.handler({ args: "snooze", senderIsOwner: false })).text, refusal("snooze"));
});

test("an owner demoted before the write changes nothing", async () => {
  const r = await registered();
  let calls = 0;
  const assertOwnerCurrent = () => {
    if (++calls > 1) throw new Error("owner authority changed");
  };
  assert.equal(await run(r, "--all", { assertOwnerCurrent }), refusal("snooze"));
  assert.ok(!existsSync(file));
  assert.deepEqual(records("snooze"), []);
});

test("duration: default, limits and refusals", async () => {
  const r = await registered();
  const now = Date.now();
  await run(r, "");
  const exp = readTime(stored().snoozes[0].expires_at)!.getTime() - now;
  assert.ok(exp > 59 * 60_000 && exp <= 3600_000 + 5_000);
  assert.match(await run(r, "24h"), /^Snoozed reviews in this session for 24h/);
  for (const tooLong of ["25h", "1441m", "2d"]) {
    assert.ok((await run(r, tooLong)).startsWith(`Unknown duration "${tooLong}": use a number with m or h, from 1m to 24h.`));
  }
  assert.ok((await run(r, "0m")).startsWith('Unknown duration "0m"'));
  assert.ok((await run(r, "--forever")).startsWith("Unknown option --forever."));
  assert.ok((await run(r, "1h 2h")).startsWith("usage: /sentrook snooze"));
  // A later snooze for the same session replaces the earlier one.
  assert.equal(stored().snoozes.length, 1);
});

test("a snooze needs a session unless --all", async () => {
  const r = await registered();
  const reply = await run(r, "1h", { sessionId: undefined, sessionKey: undefined });
  assert.equal(
    reply,
    "There is no current session here, so a snooze cannot be bound to one; use /sentrook snooze --all to snooze every session.",
  );
  assert.equal(await cli(r, "2h"), reply);
  assert.ok(!existsSync(file));
  assert.match(await cli(r, "2h", "--all"), /^Snoozed reviews in every session/);
  assert.match(await cli(r, "--all"), /^Snoozed reviews in every session for 1h/);
  assert.deepEqual(
    stored().snoozes.map((e: any) => e.scope),
    ["all"],
  );
  assert.deepEqual(stored().snoozes[0].set_by, { basis: ["local_terminal"], channel: null, sender_ref: null });
});

test("off ends what applies here, and --all ends everything", async () => {
  const S2 = snooze.sessionRef("S2", TEST_SALT);
  put(entry(), entry("session", S2), entry("all"));
  const r = await registered();
  assert.equal(await run(r, "off"), "Snooze off: ended 2 snoozes.");
  assert.deepEqual(
    stored().snoozes.map((e: any) => e.session_ref),
    [S2],
  );
  assert.equal(await run(r, "off"), "No snooze was on.");
  assert.equal(await cli(r, "off"), "Snooze off: ended 1 snooze.");
  assert.deepEqual(stored().snoozes, []);
  put(entry(), entry("session", S2));
  assert.equal(await run(r, "off --all"), "Snooze off: ended 2 snoozes.");
});

test("status and the traffic log", async () => {
  const r = await registered();
  await run(r, "90m");
  const lines = (await run(r, "status")).split("\n");
  assert.match(lines[0]!, /^Snooze: on in this session until .*\(1h 30m left\)$/);
  assert.deepEqual((await run(r, "status", { sessionId: "S2", sessionKey: "agent:main:S2" })).split("\n").slice(0, 2), [
    "Snooze: off",
    "Other sessions snoozed: 1",
  ]);
  const status = async () => (await r.commands.sentrook.handler({ args: "status", gatewayClientScopes: ["operator.admin"] })).text.split("\n");
  assert.ok((await status()).includes("snooze: 1 session"));
  await run(r, "off");
  assert.ok((await status()).includes("snooze: off"));
  const changes = records("snooze");
  assert.deepEqual(
    changes.map((c) => c.op),
    ["set", "off"],
  );
  assert.equal(changes[0].entry.session_ref, S1);
  assert.deepEqual(changes[0].by, { basis: ["operator.admin"], channel: "webchat", sender_ref: null });
  assert.equal(changes[1].entries[0].session_ref, S1);
  assert.deepEqual(stored().snoozes, []);
});

test("a write drops expired entries", async () => {
  const S2 = snooze.sessionRef("S2", TEST_SALT);
  put(entry("session", "s_old", -5), entry("session", S2));
  const r = await registered();
  await run(r, "");
  assert.deepEqual(
    stored().snoozes.map((e: any) => e.session_ref),
    [S2, S1],
  );
});

test("help lists /sentrook snooze", () => {
  const line = helpText()
    .split("\n")
    .find((l) => l.trim().startsWith("/sentrook snooze"));
  assert.ok(line?.includes("For an hour"), line);
});

// ---- two processes at once ------------------------------------------------------------------------------

/** Runs a snooze child in a separate node process; resolves when it exits 0. */
function snoozeInChild(script: string, args: string[]): Promise<void> {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ["--experimental-strip-types", "--no-warnings", script, ...args], {
      stdio: ["ignore", "ignore", "pipe"],
    });
    let err = "";
    child.stderr.on("data", (d) => (err += String(d)));
    child.on("exit", (code) => (code === 0 ? resolve() : reject(new Error(`child exited ${code}: ${err}`))));
  });
}

test("two processes setting and clearing snoozes at the same time lose no change", async () => {
  // The gateway and the `openclaw sentrook` command line are separate processes: the in-process order alone
  // would let one write undo another's snooze or bring back one it ended.
  const dir = mkdtempSync(path.join(tmpdir(), "sentrook-snooze-race-"));
  const script = path.join(dir, "child.ts");
  writeFileSync(
    script,
    `import * as snooze from ${JSON.stringify(pathToFileURL(path.resolve("snooze.ts")).href)};
const [dir, label, count, startAt] = process.argv.slice(2);
const cmd = (sub) => "/sentrook_" + sub;
while (Date.now() < Number(startAt)) {}
for (let i = 0; i < Number(count); i++) {
  const r = snooze.run(dir, "1h", "s_" + label + "_" + i, {}, new Date(), cmd, () => {});
  if (!r.change) throw new Error(r.reply);
}
for (let i = 0; i < Number(count); i += 2) {
  const r = snooze.run(dir, "off", "s_" + label + "_" + i, {}, new Date(), cmd, () => {});
  if (!r.change) throw new Error(r.reply);
}
`,
  );
  const startAt = Date.now() + 800;
  await Promise.all(["a", "b"].map((l) => snoozeInChild(script, [dir, l, "30", String(startAt)])));
  const kept = JSON.parse(readFileSync(path.join(dir, "snooze.json"), "utf8")).snoozes.map((e: any) => e.session_ref).sort();
  const want = ["a", "b"].flatMap((l) => Array.from({ length: 15 }, (_, i) => `s_${l}_${2 * i + 1}`)).sort();
  assert.deepEqual(kept, want);
});

/** Holds `file`'s lock through a separate connection, as another process would, while `fn` runs. */
function heldElsewhere<T>(file: string, fn: () => T): T {
  mkdirSync(path.dirname(file), { recursive: true });
  const other = new DatabaseSync(`${file}.lockdb`);
  other.exec("BEGIN EXCLUSIVE");
  try {
    return fn();
  } finally {
    other.exec("ROLLBACK");
    other.close();
  }
}

const cmdOf = chatCommand;

test("a snooze whose file stays locked is not set", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "sentrook-snooze-locked-"));
  const file = path.join(dir, "snooze.json");
  let wrote = false;
  const r = heldElsewhere(file, () => snooze.run(dir, "2h --all", null, {}, NOW, cmdOf, () => (wrote = true)));
  assert.equal(r.change, null);
  assert.equal(r.reply, `The snooze file ${file} is locked by another process; no snooze was changed. Try again.`);
  assert.equal(wrote, false);
  assert.equal(existsSync(file), false);
  assert.equal(snooze.active(snooze.load(dir), S1, NOW), false);
});

test("a snooze off whose file stays locked says so and changes nothing", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "sentrook-snooze-locked-off-"));
  const file = path.join(dir, "snooze.json");
  snooze.run(dir, "2h --all", null, {}, NOW, cmdOf, () => {});
  const before = readFileSync(file, "utf8");
  const r = heldElsewhere(file, () => snooze.run(dir, "off --all", null, {}, NOW, cmdOf, () => {}));
  assert.equal(r.change, null);
  assert.match(r.reply, /is locked by another process; no snooze was changed/);
  assert.equal(readFileSync(file, "utf8"), before);
});

// ---- the setup window (setupWindow.ts) ------------------------------------------------------------------------------

const scanFlags = (rec: any): string[] => scanModel(rec, null).flags;
const windowFile = () => path.join(stateDir, setupWindow.FILE);
const marker = () => JSON.parse(readFileSync(windowFile(), "utf8"));
/** The owner's direct chat on Telegram, as OpenClaw names it to the agent run and to a message it sends there. */
const OWNER_DM = { sessionKey: "agent:main:telegram:direct:424242", channelId: "telegram", senderId: "424242" };
const OWNER_ROOM = { sessionKey: "agent:main:telegram:group:-100777", channelId: "telegram", senderId: "424242" };

/** The owner's turn in `chat`, as OpenClaw starts the agent run for it. */
async function ownerTurn(r: Registered, chat: Record<string, string>) {
  await r.fire("before_agent_run", { runId: "r-turn", senderIsOwner: true, prompt: "hi" }, { ...chat, runId: "r-turn", trigger: "user" });
}

/** The agent's reply to `target`: the text the chat would show. */
async function send(r: Registered, target: Record<string, string>, text = "Done.") {
  const conv = (target.sessionKey.split(":").pop() ?? "").replace(/^/, `${target.channelId}:`);
  const out = await r.fire(
    "message_sending",
    { to: conv, content: text },
    { channelId: target.channelId, conversationId: conv, sessionKey: target.sessionKey },
  );
  return out?.content ?? text;
}

/** The owner's turn in `chat`, then the agent's reply there (or to `to`): the text the chat would show. */
async function replyTo(r: Registered, chat: Record<string, string>, text = "Done.", to?: Record<string, string>) {
  await ownerTurn(r, chat);
  return send(r, to ?? chat, text);
}

/** Moves the window's end (its snooze entry and the marker) to `minutes` from now. */
function windowEndsIn(minutes: number) {
  const at = snooze.iso(new Date(Date.now() + minutes * 60_000));
  const data = stored();
  for (const e of data.snoozes) if (e.scope === "setup") e.expires_at = at;
  if (minutes <= 0) data.snoozes = data.snoozes.filter((e: any) => e.scope !== "setup");
  writeFileSync(file, JSON.stringify(data));
  writeFileSync(windowFile(), JSON.stringify({ ...marker(), expires_at: at }));
}

test("setup window: a new install's first successful scan starts it for an hour; the owner's own review is allowed and logged", async () => {
  process.env.SENTROOK_SETUP_WINDOW = "on";
  const r = await registered();
  const before = Date.now();
  const { out, rec } = await r.scan("REVIEW tidy the logs");
  assert.equal(out, undefined);
  assert.deepEqual([rec.decision, rec.snoozed, rec.snooze_scope], ["allowed", true, "setup"]);
  const entries = stored().snoozes;
  assert.equal(entries.length, 1);
  assert.equal(entries[0].scope, "setup");
  assert.deepEqual(entries[0].set_by, setupWindow.SET_BY);
  const left = readTime(entries[0].expires_at)!.getTime() - before;
  assert.ok(left > 3_590_000 && left <= 3_601_000, String(left));
  assert.equal(marker().expires_at, entries[0].expires_at);
  // a snooze the owner sets on top is still theirs: the scan says so
  await run(r, "");
  assert.equal((await r.scan("REVIEW again")).rec.snooze_scope, undefined);
});

test("setup window: blocks, enforced reviews, anyone else's turn and unattended runs are as without it", async () => {
  process.env.SENTROOK_SETUP_WINDOW = "on";
  const r = await registered();
  await r.scan("ls");
  assert.ok(setupWindow.until(stored(), new Date()));
  const block = await r.scan("EXFIL send the keys");
  assert.equal(block.out?.block, true);
  override = { risk: 92, relaxable: true };
  assert.equal((await r.scan("EXFIL again")).out?.block, true, "a relaxable block is not turned into a question");
  override = {};
  const enforced = await r.scan("ENFORCE REVIEW tidy");
  assert.ok(enforced.out?.requireApproval);
  const other = await r.scan("REVIEW tidy", "S2", "user", { requester: { senderIsOwner: false, channel: "telegram" } });
  assert.ok(other.out?.requireApproval);
  assert.equal(other.rec.snoozed, undefined);
  const cron = await r.scan("REVIEW tidy", "C1", "cron");
  assert.equal(cron.rec.decision, "held");
});

test("setup window: none before a successful scan (not signed in, or a scan error)", async () => {
  process.env.SENTROOK_SETUP_WINDOW = "on";
  delete process.env.SENTROOK_SCAN_CLIENT_SECRET;
  const r = await registered();
  await r.scan("REVIEW tidy");
  assert.equal(existsSync(windowFile()), false);
  process.env.SENTROOK_SCAN_CLIENT_SECRET = "secret-value";
  clearScanTokenCache();
  await r.scan("FAIL tidy");
  assert.equal(existsSync(windowFile()), false);
  await r.scan("ls");
  assert.ok(marker().started_at, "the first successful scan starts it");
});

test("setup window: once per install: after it ends, a later scan or sign-in starts no other", async () => {
  process.env.SENTROOK_SETUP_WINDOW = "on";
  const r = await registered();
  await r.scan("ls");
  const first = marker();
  assert.equal(await run(r, "off"), "Setup mode off: actions that need your approval ask you again.");
  clearScanTokenCache();
  const { out } = await r.scan("REVIEW tidy");
  assert.ok(out?.requireApproval);
  assert.deepEqual(stored().snoozes, []);
  assert.equal(marker().started_at, first.started_at);
});

test("setup window: an install that has scanned before (an upgrade) gets none", async () => {
  process.env.SENTROOK_SETUP_WINDOW = "off";
  const r = await registered();
  await r.scan("ls");
  process.env.SENTROOK_SETUP_WINDOW = "on";
  const { out } = await r.scan("REVIEW tidy");
  assert.ok(out?.requireApproval);
  assert.equal(marker().started_at, undefined);
  assert.equal(marker().skipped, "used_before");
  assert.equal(existsSync(file), false);
});

test("setup window: other signs of earlier use also make it an upgrade, after the sessions are pruned", () => {
  const signs: Array<[string, string, string]> = [
    ["grants", "grants.json", JSON.stringify({ version: 1, grants: [{ kind: "destination", pattern: "api.example.com" }], bindings: [] })],
    ["a binding", "grants.json", JSON.stringify({ version: 1, grants: [], bindings: [{ channel: "telegram" }] })],
    ["an Always answer", "always-allows.json", JSON.stringify({ version: 1, allows: [{ tool: "x" }] })],
    ["the setup list applied", "setup.json", JSON.stringify({ version: 1, applied_at: "2026-10-01T00:00:00Z" })],
    ["a notice target", "notify.json", JSON.stringify({ version: 1, target: { channel: "telegram", to: "424242" } })],
    ["a scored scan in the traffic log", "traffic.jsonl", '{"kind": "command"}\n{"kind": "scan", "request_id": "x", "response": {"risk": 5}}\n'],
    ["an unreadable grants file", "grants.json", "{not json"],
  ];
  for (const [what, name, body] of signs) {
    const dir = mkdtempSync(path.join(tmpdir(), "sentrook-window-upgrade-"));
    writeFileSync(path.join(dir, name), body);
    assert.equal(setupWindow.begin(dir, NOW, { trafficLog: path.join(dir, "traffic.jsonl") }), null, what);
    assert.equal(setupWindow.load(dir)?.skipped, "used_before", what);
  }
  // what a new install may already have: empty files, and only commands in the traffic log
  const dir = mkdtempSync(path.join(tmpdir(), "sentrook-window-new-"));
  writeFileSync(path.join(dir, "grants.json"), JSON.stringify({ version: 1, grants: [], bindings: [] }));
  writeFileSync(path.join(dir, "always-allows.json"), JSON.stringify({ version: 1, allows: [] }));
  writeFileSync(path.join(dir, "notify.json"), JSON.stringify({ version: 1, target: null }));
  writeFileSync(path.join(dir, "traffic.jsonl"), '{"kind": "command", "note": "kind: scan"}\n{"kind": "scan", "response": null, "failure": {"kind": "auth"}}\n');
  assert.ok(setupWindow.begin(dir, NOW, { trafficLog: path.join(dir, "traffic.jsonl") }));
});

test("setup window: SENTROOK_SETUP_WINDOW=off starts none", async () => {
  process.env.SENTROOK_SETUP_WINDOW = "off";
  const r = await registered();
  assert.ok((await r.scan("REVIEW tidy")).out?.requireApproval);
  assert.equal(existsSync(windowFile()), false);
});

test("setup window: snooze off ends it with the owner's other snoozes, and status shows it while on", async () => {
  process.env.SENTROOK_SETUP_WINDOW = "on";
  const r = await registered();
  await r.scan("ls");
  const status = await run(r, "status");
  assert.match(status, /^Snooze: off\nSetup mode: on until \d{4}-\d\d-\d\d \d\d:\d\d UTC \((1h|59m)\b/);
  assert.ok(status.includes(snooze.SETUP_RULE));
  assert.match(snooze.statusLine(stored(), new Date()), /^setup mode until /);
  await run(r, "");
  assert.equal(await run(r, "off"), "Snooze off: ended 1 snooze and setup mode.");
  assert.ok((await r.scan("REVIEW tidy")).out?.requireApproval);
});

test("setup window: ends as soon as setup is complete (an owner command sets the last missing piece)", async () => {
  process.env.SENTROOK_SETUP_WINDOW = "on";
  const r = await registered();
  await r.scan("ls");
  // nothing else is missing here: signed in, enforce mode, and no chat app without approval cards
  const DM = { ...ownerCtx("here"), channel: "telegram", senderId: "424242", accountId: "default", sessionKey: OWNER_DM.sessionKey };
  const reply = (await verbCommand(r.commands, "notify").handler(DM)).text as string;
  assert.match(reply, /^Held-call notices now go to you/);
  assert.equal(setupWindow.until(stored(), new Date()), null);
  assert.equal(marker().end_reason, "complete");
  assert.ok((await r.scan("REVIEW tidy")).out?.requireApproval);
  // and the owner is told once, on their next reply
  const shown = await replyTo(r, OWNER_DM);
  assert.match(shown, /\n\n🪶 Setup mode ended: setup is complete, so actions that need your approval ask you again\.$/);
  assert.equal(await replyTo(r, OWNER_DM), "Done.");
});

test("setup window: a chat app without approval cards keeps it open", async () => {
  process.env.SENTROOK_SETUP_WINDOW = "on";
  const r = await registered({}, { channels: { telegram: { enabled: true } } });
  await r.scan("ls");
  const DM = { ...ownerCtx("here"), channel: "telegram", senderId: "424242", accountId: "default", sessionKey: OWNER_DM.sessionKey };
  await verbCommand(r.commands, "notify").handler(DM);
  assert.ok(setupWindow.until(stored(), new Date()));
});

test("setup window: the start line goes on the owner's next reply in their direct chat, once", async () => {
  process.env.SENTROOK_SETUP_WINDOW = "on";
  const r = await registered();
  await r.scan("ls");
  const ends = setupWindow.clock(setupWindow.until(stored(), new Date())!);
  // a reply to someone else's chat gets nothing
  assert.equal(await replyTo(r, OWNER_DM, "Sent.", { sessionKey: "agent:main:telegram:direct:999", channelId: "telegram" }), "Sent.");
  assert.equal(
    await replyTo(r, OWNER_DM),
    `Done.\n\n🪶 Sentrook is connected. Setup mode until ${ends}: actions you ask for that would need your approval ` +
      "are allowed and logged; blocks still stop. End it now: /sentrook snooze off.",
  );
  assert.equal(await replyTo(r, OWNER_DM), "Done.");
  assert.equal(marker().start_shown, true);
});

test("setup window: in a room the lines say only that Sentrook is connected, and that setup mode ended; the detail still reaches the owner's direct chat", async () => {
  process.env.SENTROOK_SETUP_WINDOW = "on";
  const r = await registered();
  await r.scan("ls");
  assert.equal(await replyTo(r, OWNER_ROOM), "Done.\n\n🪶 Sentrook is connected.");
  assert.equal(await replyTo(r, OWNER_ROOM), "Done.");
  assert.match(await replyTo(r, OWNER_DM), /^Done\.\n\n🪶 Sentrook is connected\. Setup mode until \d\d:\d\d UTC: .+ End it now: \/sentrook snooze off\.$/);
  windowEndsIn(0);
  assert.equal(await replyTo(r, OWNER_ROOM), "Done.\n\n🪶 Sentrook setup mode has ended.");
  assert.equal(await replyTo(r, OWNER_ROOM), "Done.");
  assert.match(await replyTo(r, OWNER_DM), /^Done\.\n\n🪶 Setup mode ended: actions that need your approval ask you again\./);
  assert.equal(await replyTo(r, OWNER_DM), "Done.");
  // once the owner has the detail, a room hears nothing more
  assert.equal(await replyTo(r, OWNER_ROOM), "Done.");
});

test("setup window: lines reach the owner with the run context OpenClaw really gives (the chat id in channelId, the platform in messageProvider)", async () => {
  // OpenClaw 2026.11: at before_agent_run, ctx.channelId is the chat (the owner's id in a DM routed to the main
  // session, the group id in a room) and the platform is messageProvider / channel; at message_sending, channelId is
  // the platform and conversationId the chat.
  process.env.SENTROOK_SETUP_WINDOW = "on";
  const r = await registered();
  await r.scan("ls");
  const turn = async (ctx: Record<string, string>) =>
    r.fire("before_agent_run", { runId: "r-real", senderIsOwner: true, prompt: "hi" }, { ...ctx, runId: "r-real", trigger: "user" });
  const reply = async (sessionKey: string, conversationId: string) =>
    (await r.fire("message_sending", { to: conversationId, content: "Done." }, { channelId: "telegram", conversationId, sessionKey }))
      ?.content ?? "Done.";
  const room = { sessionKey: "agent:main:telegram:group:-100777", channelId: "-100777", senderId: "424242", messageProvider: "telegram", channel: "telegram" };
  const dm = { sessionKey: "agent:main:main", channelId: "424242", senderId: "424242", messageProvider: "telegram", channel: "telegram" };
  await turn(room);
  assert.equal(await reply(room.sessionKey, "-100777"), "Done.\n\n🪶 Sentrook is connected.");
  await turn(dm);
  assert.match(await reply(dm.sessionKey, "424242"), /^Done\.\n\n🪶 Sentrook is connected\. Setup mode until \d\d:\d\d UTC: .+ End it now: \/sentrook snooze off\.$/);
  assert.equal(marker().start_shown, true);
});

test("setup window: a Discord direct chat routed to the main session gets the line, though its chat id is not the owner's id", async () => {
  process.env.SENTROOK_SETUP_WINDOW = "on";
  const r = await registered();
  await r.scan("ls");
  await r.fire(
    "before_agent_run",
    { runId: "r-dc", senderIsOwner: true, prompt: "hi" },
    { sessionKey: "agent:main:main", channelId: "1400000000000000001", senderId: "1300000000000000002", messageProvider: "discord", runId: "r-dc", trigger: "user" },
  );
  const out = await r.fire(
    "message_sending",
    { to: "channel:1400000000000000001", content: "Done." },
    { channelId: "discord", conversationId: "channel:1400000000000000001", sessionKey: "agent:main:main" },
  );
  assert.match(out?.content ?? "Done.", /^Done\.\n\n🪶 Sentrook is connected\. Setup mode until /);
});

test("setup window: after the detailed line, a room gets no short one", async () => {
  process.env.SENTROOK_SETUP_WINDOW = "on";
  const r = await registered();
  await r.scan("ls");
  await replyTo(r, OWNER_DM);
  assert.equal(await replyTo(r, OWNER_ROOM), "Done.");
});

test("setup window: the window starts inside the owner's first turn, and the reply to that turn carries the start line", async () => {
  process.env.SENTROOK_SETUP_WINDOW = "on";
  const r = await registered();
  assert.equal(existsSync(windowFile()), false);
  await ownerTurn(r, OWNER_DM);
  await r.scan("ls");
  assert.match(await send(r, OWNER_DM), /^Done\.\n\n🪶 Sentrook is connected\. Setup mode until /);
  assert.equal(marker().start_shown, true);
});

test("setup window: an unreadable snooze file or a missing entry shows no line and marks nothing", async () => {
  process.env.SENTROOK_SETUP_WINDOW = "on";
  const r = await registered();
  await r.scan("ls");
  const good = readFileSync(file, "utf8");
  writeFileSync(file, "{not json");
  assert.equal(await replyTo(r, OWNER_DM), "Done.");
  writeFileSync(file, JSON.stringify({ version: 1, snoozes: [] }));
  assert.equal(await replyTo(r, OWNER_DM), "Done.");
  assert.deepEqual([marker().start_shown, marker().end_shown], [false, false]);
  writeFileSync(file, good);
  assert.match(await replyTo(r, OWNER_DM), /🪶 Sentrook is connected\. Setup mode until /);
  // after its hour, with the entry gone for whatever reason, the end line still comes
  windowEndsIn(0);
  assert.match(await replyTo(r, OWNER_DM), /🪶 Setup mode ended: /);
});

test("setup window: not started (or used up) in observe mode; the first scan in a mode that can block starts it", async () => {
  process.env.SENTROOK_SETUP_WINDOW = "on";
  process.env.SENTROOK_MODE = "observe";
  const r = await registered();
  await r.scan("REVIEW tidy");
  await r.scan("ls");
  assert.equal(setupWindow.until(existsSync(file) ? stored() : null, new Date()), null);
  assert.equal(marker().started_at, undefined);
  delete process.env.SENTROOK_MODE;
  const { out, rec } = await r.scan("REVIEW tidy");
  assert.equal(out, undefined);
  assert.equal(rec.snooze_scope, "setup");
  assert.ok(marker().started_at);
});

test("setup window: on a channel whose senders anyone can claim, the owner's review still asks", async () => {
  process.env.SENTROOK_SETUP_WINDOW = "on";
  const r = await registered();
  await r.scan("ls");
  const { out, rec } = await r.scan("REVIEW tidy", "E1", "user", SENDERS.owner_email);
  assert.ok(out?.requireApproval);
  assert.equal(rec.snoozed, undefined);
});

test("setup window: an action the owner was asked about with the strong warning is not let through silently", async () => {
  process.env.SENTROOK_SETUP_WINDOW = "on";
  const r = await registered();
  await r.scan("ls");
  put(entry(), entry("setup"));
  override = { ...FLOOR_BLOCK, action_fingerprint: "fp-asked" };
  const first = await r.scan("run it", "S1", "user", OWNER);
  assert.ok(first.out?.requireApproval, "the owner's snooze asks about the block");
  // the owner's snooze ends; only the setup window is on
  put(entry("setup"));
  override = { risk: 55, enforced: null, status: "ok", action_fingerprint: "fp-asked" };
  const again = await r.scan("run it", "S1", "user", OWNER);
  assert.ok(again.out?.requireApproval, "asks again");
  assert.equal(again.rec.snoozed, undefined);
});

test("setup window: cron, subagent, heartbeat and webhook runs are never relaxed by it", async () => {
  process.env.SENTROOK_SETUP_WINDOW = "on";
  const r = await registered();
  await r.scan("ls");
  for (const [sid, trigger] of [["C1", "cron"], ["SUB", "subagent"], ["H1", "heartbeat"], ["W1", "event"]] as const) {
    // the owner's own requester, as OpenClaw may attach to a run it starts: the run is still not attended
    const { out, rec } = await r.scan("REVIEW tidy", sid, trigger, { requester: { senderIsOwner: true, channel: "webchat" } });
    assert.ok(out?.block || out?.requireApproval, trigger);
    assert.equal(rec.snoozed, undefined, trigger);
  }
});

test("setup window: history and the dashboard say setup mode, not snoozed", async () => {
  process.env.SENTROOK_SETUP_WINDOW = "on";
  const r = await registered();
  await r.scan("ls");
  const { rec } = await r.scan("REVIEW tidy");
  assert.equal(rec.snooze_scope, "setup");
  const [scan, res] = recentScans(path.join(stateDir, "traffic.jsonl"), 1)[0]!;
  assert.equal(actionOf(scan, res), "allowed (setup mode)");
  assert.deepEqual(scanFlags(rec), ["setup_mode"]);
  await run(r, "");
  const own = (await r.scan("REVIEW again")).rec;
  assert.deepEqual(scanFlags(own), ["snoozed"]);
});

test("setup window: at expiry the end line names what is still missing for the chat in use", async () => {
  process.env.SENTROOK_SETUP_WINDOW = "on";
  const r = await registered({}, { channels: { telegram: { enabled: true } } });
  await r.scan("ls");
  await replyTo(r, OWNER_DM);
  windowEndsIn(0);
  const shown = await replyTo(r, OWNER_DM);
  assert.match(
    shown,
    /^Done\.\n\n🪶 Setup mode ended: actions that need your approval ask you again\. Approval cards do not reach you in telegram yet: .+ No notice target is set: send \/sentrook notify here in this chat\.$/,
  );
  assert.ok((await r.scan("REVIEW tidy")).out?.requireApproval);
});

test("setup window: after the owner turns it off, no end line", async () => {
  process.env.SENTROOK_SETUP_WINDOW = "on";
  const r = await registered();
  await r.scan("ls");
  await run(r, "off");
  assert.equal(await replyTo(r, OWNER_DM), "Done.");
  windowEndsIn(-1);
  assert.equal(await replyTo(r, OWNER_DM), "Done.");
});

test("setup window: complete reads the setup report's own checks", () => {
  const ok = { scan_ok: true, credentials_missing: [], mode: "enforce", notice: { target: "a direct message" }, approval_routes: [] };
  assert.equal(setupWindow.complete(ok), true);
  assert.equal(setupWindow.complete({ ...ok, approval_routes: [{ ok: true }] }), true);
  assert.equal(setupWindow.complete({ ...ok, approval_routes: [{ ok: null }] }), false, "an app Sentrook cannot check keeps the window to its hour");
  // a route where nobody is expected to approve is left out; every other must be known to work
  const nobody = { app: "webhook", ok: null };
  const skip = (app: string) => app === "webhook";
  assert.equal(setupWindow.complete({ ...ok, approval_routes: [nobody, { app: "telegram", ok: true }] }, skip), true);
  assert.equal(setupWindow.complete({ ...ok, approval_routes: [nobody, { app: "matrix", ok: null }] }, skip), false);
  assert.equal(setupWindow.complete({ ...ok, approval_routes: [nobody] }), false, "without the rule, an unknown route holds it");
  assert.equal(setupWindow.complete({ ...ok, approval_routes: [{ ok: false }] }), false);
  assert.equal(setupWindow.complete({ ...ok, approval_routes: null }), false);
  assert.equal(setupWindow.complete({ ...ok, notice: { target: null } }), false);
  assert.equal(setupWindow.complete({ ...ok, mode: "observe" }), false);
  assert.equal(setupWindow.complete({ ...ok, credentials_missing: ["SENTROOK_SCAN_CLIENT_ID"] }), false);
  assert.equal(setupWindow.complete({ ...ok, scan_ok: false }), false);
});
