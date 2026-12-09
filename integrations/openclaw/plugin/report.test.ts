import "./testEnv.testutil.ts";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, unlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, beforeEach, test } from "node:test";

import { REPORT_USAGE } from "./commands.ts";
import { Feedback } from "./feedback.ts";
import { LOG_OFF, NO_SCANS, parseRef } from "./history.ts";
import plugin from "./index.ts";
import * as report from "./report.ts";
import { keepAllRecordsForTests } from "./traffic.ts";
import { verbCommand } from "./ownerVerb.testutil.ts";

/** Shared with the Hermes plugin's tests: both hosts build the same check for the same log. */
const FIXTURES = fileURLToPath(new URL("../../fixtures/traffic-log/report/", import.meta.url));
/** The home folder's user name, reason details and failure details in the fixture: never in a check. */
const PRIVATE = ["PRIVATE-PATH-MARKER", "PLANIR-BODY-MARKER-detail", "PLANIR-BODY-MARKER-failure"];
const CASES: Array<[string, string]> = [
  ["traffic.jsonl", "aaaa1b2c"],
  ["traffic.jsonl", "bbbb1b2c"],
  ["traffic.jsonl", "cccc1b2c"],
  ["long.jsonl", "dddd1b2c"],
  ["long.jsonl", "eeee1b2c"],
  ["odd.jsonl", "odd"],
];

const golden = (name: string) => readFileSync(path.join(FIXTURES, name), "utf8").replace(/\n+$/, "");
const found = (logName: string, ref: string) => report.find(path.join(FIXTURES, logName), parseRef(ref === "odd" ? "last" : ref)!)!;

const ENV_KEYS = ["OPENCLAW_STATE_DIR", "SENTROOK_SCAN_CLIENT_ID", "SENTROOK_SCAN_CLIENT_SECRET", "SENTROOK_MODE"];
const savedEnv: Record<string, string | undefined> = {};
const realFetch = globalThis.fetch;
let logFile = "";
/** Checks uploaded, and the answer the service gives the next one. */
let sent: Array<{ url: string; body: any }> = [];
let answer: () => Response = () => Response.json({ case_id: "cs_1" }, { status: 201 });

beforeEach(() => {
  // The fixture logs were recorded on a fixed date; writing the audit record must not age them out.
  keepAllRecordsForTests(true);
  for (const k of ENV_KEYS) savedEnv[k] = process.env[k];
  for (const k of ENV_KEYS) delete process.env[k];
  process.env.OPENCLAW_STATE_DIR = mkdtempSync(path.join(tmpdir(), "sentrook-report-"));
  process.env.SENTROOK_SCAN_CLIENT_ID = "report-test-client";
  process.env.SENTROOK_SCAN_CLIENT_SECRET = "report-test-secret";
  logFile = path.join(process.env.OPENCLAW_STATE_DIR, "sentrook", "traffic.jsonl");
  mkdirSync(path.dirname(logFile), { recursive: true });
  copyFileSync(path.join(FIXTURES, "traffic.jsonl"), logFile);
  sent = [];
  answer = () => Response.json({ case_id: "cs_1" }, { status: 201 });
  // Sign-in and the case upload, with nothing leaving this machine.
  globalThis.fetch = (async (input: string | URL, init?: any) => {
    const url = String(input);
    if (url.endsWith("/.well-known/openid-configuration")) return Response.json({ token_endpoint: `${new URL(url).origin}/token` });
    if (url.endsWith("/token")) return Response.json({ access_token: "tok", expires_in: 3600, token_type: "Bearer" });
    if (url.endsWith("/feedback/v1/cases")) {
      sent.push({ url, body: JSON.parse(init.body) });
      return answer();
    }
    return new Response(null, { status: 404 });
  }) as typeof fetch;
});
afterEach(() => {
  globalThis.fetch = realFetch;
  keepAllRecordsForTests(false);
  for (const k of ENV_KEYS) {
    if (savedEnv[k] === undefined) delete process.env[k];
    else process.env[k] = savedEnv[k];
  }
});

/** The owner, in the Control UI. */
const OWNER = {
  senderId: "",
  channel: "webchat",
  senderIsOwner: true,
  gatewayClientScopes: ["operator.read", "operator.write", "operator.admin"],
  assertOwnerCurrent: () => undefined,
};

/** Registers the plugin with fake host registrars and returns its chat commands and CLI actions. */
async function registered(pluginConfig: Record<string, unknown> = {}) {
  const commands: Record<string, any> = {};
  const cliActions: Record<string, (...args: unknown[]) => Promise<void> | void> = {};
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
    logger: { info: () => undefined, warn: () => undefined, error: () => undefined },
    on: () => undefined,
    registerCli: (r: any) => {
      cliRegistrar = r;
    },
    registerCommand: (def: any) => {
      commands[def.name] = def;
    },
  } as any);
  await cliRegistrar!({ program: node("") });
  return { commands, cliActions };
}

async function run(args: string, pluginConfig: Record<string, unknown> = {}) {
  const { commands } = await registered(pluginConfig);
  return (await verbCommand(commands, "report").handler({ ...OWNER, args })).text as string;
}

async function captureLog(fn: () => Promise<void> | void): Promise<string> {
  const lines: string[] = [];
  const real = console.log;
  console.log = (...args: unknown[]) => void lines.push(args.map(String).join(" "));
  try {
    await fn();
  } finally {
    console.log = real;
  }
  return lines.join("\n");
}

/** The check between the fences of a send screen, and the code to send it. */
function shown(out: string): [string, string] {
  const lines = out.split("\n");
  const a = lines.indexOf("```");
  const b = lines.indexOf("```", a + 1);
  const code = out.split(" send ").at(-1)!.split("\n")[0]!;
  return [lines.slice(a + 1, b).join("\n"), code];
}

for (const [logName, ref] of CASES) {
  test(`${ref}: the check matches the shared golden`, () => {
    const { text, missing } = report.checkOf(found(logName, ref));
    assert.deepEqual(missing, []);
    assert.equal(text, golden(`case-${ref}.txt`));
    assert.ok(!PRIVATE.some((m) => text.includes(m)), ref);
  });
}

test("must fire: the send screen shows the exact bytes and the consent", async () => {
  const out = await run("aaaa1b2c");
  const [text, code] = shown(out);
  assert.equal(text, golden("case-aaaa1b2c.txt"));
  assert.equal(code, createHash("sha256").update(text, "utf8").digest("hex").slice(0, 8));
  assert.ok(out.includes(report.CONSENT) && out.includes(report.INTRO));
  assert.ok(out.includes("/sentrook report aaaa1b2c --drop <field>"));
  assert.deepEqual(sent, []);
  assert.equal(await run("last"), await run(""));
  assert.equal(shown(await run(""))[0], golden("case-cccc1b2c.txt"));
});

test("must fire: send uploads the bytes shown with the consent", async () => {
  const [text, code] = shown(await run("aaaa1b2c"));
  const out = await run(`send ${code}`);
  assert.ok(out.startsWith("Sent (case cs_1). FIDU keeps this check for up to 30 days"), out);
  assert.ok(out.includes("/sentrook feedback forget"));
  assert.equal(sent.length, 1);
  const { url, body } = sent[0]!;
  assert.ok(url.endsWith("/feedback/v1/cases"));
  assert.equal(body.case, text);
  assert.equal(body.format, "sentrook-feedback-case/1");
  assert.equal(body.consent.notice_version, report.NOTICE_VERSION);
  assert.ok(!Number.isNaN(Date.parse(body.consent.at)));
  assert.match(body.install_id, /^fi_[0-9a-f]{32}$/);
  // Sent once: the same code again finds nothing waiting.
  assert.ok((await run(`send ${code}`)).startsWith(`No check ${code} is waiting`));
  assert.equal(sent.length, 1);
});

test("drop removes more and changes the code", async () => {
  const [, code] = shown(await run("aaaa1b2c"));
  const out = await run("aaaa1b2c --drop call.arguments.command --drop scan.entities");
  const [dropped, code2] = shown(out);
  assert.notEqual(code2, code);
  const case_ = JSON.parse(dropped);
  assert.deepEqual(case_.call.arguments, {});
  assert.ok(!("entities" in case_.scan));
  assert.ok(case_.removed.some((r: any) => r.field === "scan.entities" && r.why === "you"));
  assert.ok(out.includes("--drop call.arguments.command --drop scan.entities --drop <field>"));
  assert.ok((await run("aaaa1b2c --drop nope.field")).startsWith("This check has no field nope.field"));
  await run(`send ${code2}`);
  assert.equal(sent.at(-1)!.body.case, dropped);
});

test("a failed send keeps the check for another try", async () => {
  const [, code] = shown(await run("aaaa1b2c"));
  answer = () => new Response(null, { status: 503 });
  assert.ok((await run(`send ${code}`)).includes("Could not send the check (the service answered 503)"));
  answer = () => Response.json({ case_id: "cs_2" }, { status: 201 });
  assert.ok((await run(`send ${code}`)).startsWith("Sent (case cs_2)"));
});

test("a check waits seven days, then is gone", async () => {
  const fb = new Feedback({
    stateDir: path.join(process.env.OPENCLAW_STATE_DIR!, "sentrook"),
    host: "openclaw",
    pluginVersion: "x",
    scanUrl: () => null,
    token: async () => "t",
    inventory: () => ({}) as any,
    noticeTargetSet: () => null,
  });
  const code = fb.holdCase("{}", new Date("2026-12-01T00:00:00Z"));
  assert.equal(fb.heldCase(code, new Date("2026-12-07T23:00:00Z")), "{}");
  assert.equal(fb.heldCase(code, new Date("2026-12-08T00:00:01Z")), null);
  // A check shown and never sent goes with the daily upload tick, even if report is not run again.
  const code2 = fb.holdCase('{"a": 1}', new Date("2026-12-01T00:00:00Z"));
  await fb.maybeUpload(new Date("2026-12-08T00:00:01Z"));
  assert.ok(!existsSync(path.join(fb.dir, "cases", `${code2}.json`)));
});

test("forget deletes checks waiting to be sent", async () => {
  const [, code] = shown(await run("aaaa1b2c"));
  const { commands } = await registered();
  const reply = (await verbCommand(commands, "feedback").handler({ ...OWNER, args: "forget" })).text as string;
  assert.ok(reply.startsWith("Deleted the checks waiting to be sent."), reply);
  assert.ok((await run(`send ${code}`)).startsWith(`No check ${code} is waiting`));
});

test("bad arguments, unknown ids and a missing or disabled log", async () => {
  for (const bad of [
    "aaaa --bogus",
    "aaaa --full",
    "aaaa --github",
    "aaaa --save",
    "aaaa bbbb",
    "aaaa --drop",
    "aaaa --drop ../x/$y",
    "send",
    "send 12",
    "send ZZZZZZZZ",
    "send 0123abcd extra",
    "../../etc",
  ]) {
    assert.equal(await run(bad), REPORT_USAGE, bad);
  }
  assert.equal(await run("abcdef12"), "No scan abcdef12 in the recent traffic log.");
  assert.ok((await run("send 0123abcd")).startsWith("No check 0123abcd is waiting"));
  unlinkSync(logFile);
  assert.equal(await run(""), NO_SCANS);
  assert.ok((await run("", { trafficLog: { enabled: false } })).startsWith(LOG_OFF));
});

test("the CLI form matches the chat form", async () => {
  const { cliActions } = await registered();
  const action = cliActions["sentrook report [args...]"]!;
  assert.equal(await captureLog(() => action(["aaaa1b2c"])), await run("aaaa1b2c"));
  assert.equal(await captureLog(() => action(["aaaa1b2c", "--drop", "scan.entities"])), await run("aaaa1b2c --drop scan.entities"));
  assert.equal(await captureLog(() => action([])), await run(""));
});

test("a malformed record still makes a check", async () => {
  copyFileSync(path.join(FIXTURES, "odd.jsonl"), logFile);
  assert.equal(shown(await run(""))[0], golden("case-odd.txt"));
});
