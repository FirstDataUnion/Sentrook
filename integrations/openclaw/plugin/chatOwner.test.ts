import "./testEnv.testutil.ts";
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";

import { runSentrookCommand } from "./commands.ts";
import { appsWithoutOwner, noOwnerWarning } from "./owner.ts";
import * as report from "./setupReport.ts";
import { runVerify } from "./verify.ts";

/** OpenClaw's config with these chat apps on and this `commands.ownerAllowFrom`. */
const host = (apps: Record<string, unknown>, owners?: unknown) => ({
  channels: apps,
  ...(owners === undefined ? {} : { commands: { ownerAllowFrom: owners } }),
});
const ON = { enabled: true };

test("a chat app with no owner in commands.ownerAllowFrom is named", () => {
  for (const owners of [undefined, [], ["*"], ["telegram:*"], [""], [null], "telegram:123"]) {
    assert.deepEqual(appsWithoutOwner(host({ telegram: ON }, owners)), ["telegram"], JSON.stringify(owners));
  }
  // an entry for one app does not name the owner on another
  assert.deepEqual(appsWithoutOwner(host({ telegram: ON, discord: ON }, ["discord:42"])), ["telegram"]);
  assert.deepEqual(appsWithoutOwner(host({ Telegram: {}, Discord: {} }, ["slack:U1"])), ["discord", "telegram"]);
});

test("an app with its owner set, or an entry for every app, needs no warning", () => {
  for (const owners of [["telegram:123"], ["TELEGRAM:123"], ["123"], [123], ["+15551234567"], ["user:123"], ["*", "telegram:1"]]) {
    assert.deepEqual(appsWithoutOwner(host({ telegram: ON }, owners)), [], JSON.stringify(owners));
  }
  // no chat app on, an app switched off, or a config that cannot be read: nothing to warn about
  assert.deepEqual(appsWithoutOwner(host({}, [])), []);
  assert.deepEqual(appsWithoutOwner(host({ telegram: { enabled: false } }, [])), []);
  assert.deepEqual(appsWithoutOwner({}), []);
  for (const unread of [undefined, null, "x", 3]) assert.deepEqual(appsWithoutOwner(unread), []);
});

test("the warning says what goes wrong and the line to run", () => {
  const text = noOwnerWarning(["telegram", "discord"]);
  assert.ok(text.startsWith("OpenClaw does not know who its owner is in telegram, discord, so it refuses every /sentrook command there"));
  assert.ok(text.includes('"This command requires gateway scope: operator.admin"'));
  assert.ok(text.includes(`openclaw config set commands.ownerAllowFrom '["telegram:<your telegram user id>"]'`));
  assert.equal(noOwnerWarning([]), "");
});

test("status, verify and the setup report warn when a chat app has no owner", async () => {
  const env = { OPENCLAW_STATE_DIR: mkdtempSync(path.join(tmpdir(), "chat-owner-")) };
  const missing = host({ telegram: ON }, []);
  const status = await runSentrookCommand("status", { pluginConfig: {}, env, hostConfig: missing });
  assert.match(status, /^chat owner: warning: OpenClaw does not know who its owner is in telegram/m);
  const set = await runSentrookCommand("status", { pluginConfig: {}, env, hostConfig: host({ telegram: ON }, ["telegram:1"]) });
  assert.match(set, /^chat owner: set for every chat app \(commands\.ownerAllowFrom\)$/m);
  assert.match(await runSentrookCommand("status", { pluginConfig: {}, env, hostConfig: host({}) }), /^chat owner: no chat app is on$/m);
  assert.doesNotMatch(await runSentrookCommand("status", { pluginConfig: {}, env }), /chat owner/);

  const offline = (async () => {
    throw new TypeError("offline");
  }) as typeof fetch;
  const check = (hostConfig: unknown) =>
    runVerify({}, { env, fetchImpl: offline, hostConfig }).then((cs) => cs.find((c) => c.name === "chat owner"));
  const failed = await check(missing);
  assert.equal(failed?.ok, false);
  assert.equal(failed?.detail, noOwnerWarning(["telegram"]));
  assert.equal((await check(host({ telegram: ON }, ["1"])))?.ok, true);
  assert.equal(await check(host({})), undefined);

  const gaps = report.gaps({ scan_ok: true, credentials_missing: [], mode: "enforce", notice: { target: "x" }, traffic_log: true, apps_without_owner: ["telegram"] } as any);
  assert.deepEqual(gaps, [
    `${noOwnerWarning(["telegram"])} Until then the owner cannot run any Sentrook command in that app, setup included; the Control UI and the terminal still work.`,
  ]);
});
