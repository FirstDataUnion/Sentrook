import "./testEnv.testutil.ts";
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";

import plugin from "./index.ts";
import { runSentrookCommand } from "./commands.ts";
import { ACCESS_WARNING, conversationAccess } from "./conversationAccess.ts";
import * as report from "./setupReport.ts";
import { runVerify } from "./verify.ts";

/** OpenClaw's config with this entry for the plugin. */
const host = (sentrook?: unknown) => ({ plugins: { entries: sentrook === undefined ? {} : { sentrook } } });
const access = (value: unknown) => host({ hooks: { allowConversationAccess: value } });

test("conversation access counts as missing unless the setting is a boolean", () => {
  const missing = [{}, { plugins: {} }, { plugins: { entries: null } }, host(), host({}), host({ hooks: {} }), host({ hooks: null })];
  for (const cfg of [...missing, access("true"), access(1), access(null)]) {
    assert.equal(conversationAccess(cfg), "missing", JSON.stringify(cfg));
  }
});

test("conversation access that is set, or a config that cannot be read, is not missing", () => {
  assert.equal(conversationAccess(access(true)), "on");
  assert.equal(conversationAccess(access(false)), "off");
  for (const unread of [undefined, null, "x", 3]) assert.equal(conversationAccess(unread), null);
});

test("the warning says what goes wrong and the line to run", () => {
  assert.match(ACCESS_WARNING, /cannot see what you asked/);
  assert.ok(ACCESS_WARNING.includes("openclaw config set plugins.entries.sentrook.hooks.allowConversationAccess true"));
  assert.ok(ACCESS_WARNING.includes("openclaw gateway restart"));
});

const env = { OPENCLAW_STATE_DIR: mkdtempSync(path.join(tmpdir(), "conversation-access-")) };

test("status says whether conversation access is on", async () => {
  const line = async (hostConfig?: unknown) =>
    (await runSentrookCommand("status", { pluginConfig: {}, env, hostConfig })).split("\n").find((l) => l.startsWith("conversation access:"));
  assert.equal(await line(host({})), `conversation access: warning: ${ACCESS_WARNING}`);
  assert.equal(await line(access(true)), "conversation access: on");
  assert.match((await line(access(false))) ?? "", /^conversation access: off, as set in OpenClaw's config/);
  assert.equal(await line(), undefined);
});

test("verify fails only when conversation access was never set", async () => {
  const offline = (async () => {
    throw new TypeError("offline");
  }) as typeof fetch;
  const check = async (hostConfig?: unknown) =>
    (await runVerify({}, { env, fetchImpl: offline, hostConfig })).find((c) => c.name === "conversation access");
  assert.deepEqual(await check(host({})), { name: "conversation access", ok: false, detail: ACCESS_WARNING });
  assert.deepEqual(await check(access(true)), { name: "conversation access", ok: true, detail: "on" });
  assert.equal((await check(access(false)))?.ok, true);
  assert.match((await check(access(false)))?.detail ?? "", /^off, as set/);
  assert.equal(await check(), undefined);
});

test("the setup report lists conversation access as a gap only when it was never set", () => {
  const gaps = (conversation_access: unknown) =>
    report.gaps({ scan_ok: true, credentials_missing: [], mode: "enforce", notice: { target: "x" }, traffic_log: true, conversation_access } as any);
  assert.deepEqual(gaps("missing"), [ACCESS_WARNING]);
  for (const quiet of ["on", "off", null, undefined]) assert.deepEqual(gaps(quiet), [], String(quiet));
});

test("the gateway log warns at start only when conversation access was never set", () => {
  const warned = (config: unknown, registrationMode = "full") => {
    const warns: string[] = [];
    const before = process.env.OPENCLAW_STATE_DIR;
    process.env.OPENCLAW_STATE_DIR = env.OPENCLAW_STATE_DIR;
    try {
      plugin.register({
        pluginConfig: {},
        config,
        registrationMode,
        logger: { info: () => {}, warn: (m: string) => warns.push(m), error: () => {} },
        on: () => {},
      } as any);
    } finally {
      if (before === undefined) delete process.env.OPENCLAW_STATE_DIR;
      else process.env.OPENCLAW_STATE_DIR = before;
    }
    return warns.filter((w) => w.includes(ACCESS_WARNING)).length;
  };
  assert.equal(warned({}), 1);
  assert.equal(warned({}, "discovery"), 0);
  assert.equal(warned(access(true)), 0);
  assert.equal(warned(access(false)), 0);
  assert.equal(warned(undefined), 0);
});
