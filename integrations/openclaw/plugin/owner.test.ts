import "./testEnv.testutil.ts";
import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";

import { OWNER_SCOPES, type OwnerContext, ownerCommand, ownerGate, OwnerRefused, refusal, roomRefusal } from "./owner.ts";
import { TrafficLog } from "./traffic.ts";

const SALT = "test-salt";

function harness() {
  const dir = mkdtempSync(path.join(tmpdir(), "sentrook-owner-"));
  const file = path.join(dir, "traffic.jsonl");
  const traffic = new TrafficLog(file, 1_000_000, true);
  const records = () =>
    readFileSync(file, "utf8")
      .split("\n")
      .filter(Boolean)
      .map((l) => JSON.parse(l))
      .filter((r) => r.kind === "command");
  return { traffic, records, salt: () => SALT };
}

/** What the host passes an admitted owner on a Control UI connection. */
function adminCtx(extra: Record<string, unknown> = {}) {
  let current = true;
  return {
    ctx: {
      senderId: "",
      channel: "webchat",
      senderIsOwner: true,
      gatewayClientScopes: ["operator.read", "operator.write", "operator.admin"],
      assertOwnerCurrent: () => {
        if (!current) throw new Error("owner authority changed");
      },
      args: "exec 24h",
      ...extra,
    },
    demote: () => {
      current = false;
    },
  };
}

test("mutating commands require the admin gateway scope", () => {
  const h = harness();
  const def = ownerCommand({ name: "grant", description: "Grant", handler: () => ({ text: "ok" }) }, h);
  assert.deepEqual(OWNER_SCOPES, ["operator.admin"]);
  assert.deepEqual(def.requiredScopes, ["operator.admin"]);
  assert.equal(def.name, "grant");
});

test("the owner runs the command and it is audited", async () => {
  const h = harness();
  const seen: unknown[] = [];
  const def = ownerCommand<OwnerContext & { args?: string }>(
    {
      name: "grant",
      description: "Grant",
      handler: (ctx, gate) => {
        gate.beforeWrite();
        seen.push(ctx.args);
        return { text: "granted" };
      },
    },
    h,
  );
  assert.deepEqual(await def.handler(adminCtx().ctx), { text: "granted" });
  assert.deepEqual(seen, ["exec 24h"]);
  const [rec] = h.records();
  assert.equal(rec.verb, "grant");
  assert.equal(rec.outcome, "allowed");
  assert.deepEqual(rec.basis, ["operator.admin"]);
  assert.equal(rec.sender_ref, null);
  assert.equal(rec.channel, "webchat");
  assert.ok(rec.ts);
});

test("an owner from a chat channel is audited by a salted hash of the sender", async () => {
  const h = harness();
  const def = ownerCommand({ name: "snooze", description: "Snooze", handler: () => ({ text: "ok" }) }, h);
  const { ctx } = adminCtx({
    senderId: "telegram:42",
    gatewayClientScopes: undefined,
    channel: "telegram",
    sessionKey: "agent:main:telegram:direct:42",
  });
  assert.deepEqual(await def.handler(ctx), { text: "ok" });
  const [rec] = h.records();
  assert.equal(rec.outcome, "allowed");
  assert.deepEqual(rec.basis, ["sender_is_owner"]);
  assert.equal(rec.sender_ref, `u_${createHmac("sha256", SALT).update("telegram:42").digest("hex").slice(0, 16)}`);
  assert.ok(!JSON.stringify(rec).includes("telegram:42"));
});

for (const [name, extra] of [
  ["senderIsOwner false", { senderIsOwner: false, assertOwnerCurrent: undefined }],
  ["senderIsOwner missing (no requiredScopes)", { senderIsOwner: undefined, assertOwnerCurrent: undefined }],
  ["senderIsOwner truthy but not true", { senderIsOwner: "yes" }],
  ["no assertOwnerCurrent", { assertOwnerCurrent: undefined }],
] as const) {
  test(`a non-owner is refused and audited: ${name}`, async () => {
    const h = harness();
    let ran = false;
    const def = ownerCommand(
      {
        name: "grant",
        description: "Grant",
        handler: () => {
          ran = true;
          return { text: "granted" };
        },
      },
      h,
    );
    const reply = await def.handler(adminCtx(extra as Record<string, unknown>).ctx);
    assert.match(String(reply.text), /^Only the owner can run \/sentrook grant/);
    assert.equal(ran, false);
    const [rec] = h.records();
    assert.equal(rec.outcome, "refused");
    assert.equal(rec.verb, "grant");
  });
}

test("an owner demoted before the command starts is refused", async () => {
  const h = harness();
  let ran = false;
  const def = ownerCommand(
    {
      name: "grant",
      description: "Grant",
      handler: () => {
        ran = true;
        return { text: "granted" };
      },
    },
    h,
  );
  const { ctx, demote } = adminCtx();
  demote();
  assert.match(String((await def.handler(ctx)).text), /^Only the owner/);
  assert.equal(ran, false);
  const [rec] = h.records();
  assert.equal(rec.outcome, "refused");
  assert.equal(rec.reason, "stale_owner");
});

test("an owner demoted mid-command is refused before the write", async () => {
  const h = harness();
  const writes: string[] = [];
  const { ctx, demote } = adminCtx();
  const def = ownerCommand(
    {
      name: "grant",
      description: "Grant",
      handler: async (_ctx, gate) => {
        gate.beforeWrite();
        writes.push("first");
        demote();
        await Promise.resolve();
        gate.beforeWrite();
        writes.push("second");
        return { text: "granted" };
      },
    },
    h,
  );
  assert.match(String((await def.handler(ctx)).text), /^Only the owner/);
  assert.deepEqual(writes, ["first"]);
  const recs = h.records();
  assert.deepEqual(
    recs.map((r) => [r.outcome, r.reason ?? null]),
    [
      ["allowed", null],
      ["refused", "stale_owner"],
    ],
  );
});

test("an owner check that cannot vouch synchronously is treated as stale", async () => {
  const h = harness();
  let ran = false;
  const def = ownerCommand(
    {
      name: "grant",
      description: "Grant",
      handler: () => {
        ran = true;
        return { text: "granted" };
      },
    },
    h,
  );
  const { ctx } = adminCtx({ assertOwnerCurrent: () => Promise.reject(new Error("demoted")) });
  assert.match(String((await def.handler(ctx)).text), /^Only the owner/);
  assert.equal(ran, false);
  assert.equal(h.records()[0].reason, "stale_owner");
});

test("a failure inside the owner check refuses and is audited", async () => {
  const h = harness();
  let ran = false;
  let calls = 0;
  const def = ownerCommand(
    {
      name: "grant",
      description: "Grant",
      handler: () => {
        ran = true;
        return { text: "granted" };
      },
    },
    {
      ...h,
      salt: () => {
        if (calls++ === 0) throw new Error("state dir unreadable");
        return SALT;
      },
    },
  );
  assert.match(String((await def.handler(adminCtx().ctx)).text), /^Only the owner/);
  assert.equal(ran, false);
  const [rec] = h.records();
  assert.deepEqual([rec.outcome, rec.basis, rec.reason], ["refused", ["none"], "error"]);
});

test("odd context values do not break the check or leak a sender id", async () => {
  const h = harness();
  const def = ownerCommand({ name: "grant", description: "Grant", handler: () => ({ text: "ok" }) }, h);
  const { ctx } = adminCtx({ senderId: 42, gatewayClientScopes: "operator.admin", channel: { id: "x" }, sessionKey: "agent:main:main" });
  assert.deepEqual(await def.handler(ctx), { text: "ok" });
  const [rec] = h.records();
  assert.deepEqual([rec.outcome, rec.basis, rec.sender_ref, rec.channel], ["allowed", ["sender_is_owner"], null, null]);
});

test("other handler errors propagate unchanged", async () => {
  const h = harness();
  const def = ownerCommand(
    {
      name: "grant",
      description: "Grant",
      handler: () => {
        throw new Error("disk full");
      },
    },
    h,
  );
  await assert.rejects(Promise.resolve(def.handler(adminCtx().ctx)), /disk full/);
});

test("ownerGate on its own reports the basis without running anything", () => {
  const h = harness();
  const audited: any[] = [];
  const gate = ownerGate(adminCtx().ctx, "grant", { ...h, traffic: { write: (r: any) => audited.push(r) } });
  assert.equal(gate.owner, true);
  assert.deepEqual(gate.basis, ["operator.admin"]);
  assert.equal(audited[0].outcome, "allowed");
});

test("the refusal names every route an owner command runs from: the owner's own DM, the Control UI, the machine", () => {
  const text = refusal("setup");
  assert.match(text, /^Only the owner can run \/sentrook setup: send \/sentrook-setup from the owner's own direct message/);
  assert.match(text, /a sender in commands\.ownerAllowFrom, which the first pairing approval fills/);
  assert.match(text, /from the Control UI/);
  assert.match(text, /openclaw sentrook <command> on the machine/);
});

test("the owner in a group or channel room is refused before the handler runs, and audited with the room", async () => {
  const h = harness();
  let ran = false;
  const def = ownerCommand(
    {
      name: "history",
      description: "History",
      handler: () => {
        ran = true;
        return { text: "scans" };
      },
    },
    h,
  );
  const room = { senderId: "123", channel: "discord", gatewayClientScopes: undefined, sessionKey: "agent:main:discord:channel:9" };
  assert.deepEqual(await def.handler(adminCtx(room).ctx), { text: roomRefusal("history") });
  assert.equal(ran, false);
  const [rec] = h.records();
  assert.deepEqual([rec.verb, rec.outcome, rec.basis, rec.reason], ["history", "refused", ["sender_is_owner"], "group_chat"]);
  assert.ok(rec.sender_ref);
});

test("ownerGate refuses a room and a chat it cannot tell from one; its writes throw", () => {
  const h = harness();
  const telegram = { senderId: "123", channel: "telegram", gatewayClientScopes: undefined };
  const group = ownerGate(adminCtx({ ...telegram, sessionKey: "agent:main:telegram:group:-100" }).ctx, "grant", h);
  assert.deepEqual([group.owner, group.reason], [false, "group_chat"]);
  assert.throws(() => group.beforeWrite(), OwnerRefused);
  const noKey = ownerGate(adminCtx(telegram).ctx, "grant", h);
  assert.deepEqual([noKey.owner, noKey.reason], [false, "unknown_chat"]);
  // The main session is the owner's DM unless OpenClaw routes rooms into it.
  const main = adminCtx({ ...telegram, sessionKey: "agent:main:main" }).ctx;
  assert.equal(ownerGate(main, "grant", h).owner, true);
  const shared = ownerGate(main, "grant", h, () => ({ session: { groupScope: "main" } }));
  assert.deepEqual([shared.owner, shared.reason], [false, "unknown_chat"]);
  assert.deepEqual(
    h.records().map((r) => [r.outcome, r.reason ?? null]),
    [
      ["refused", "group_chat"],
      ["refused", "unknown_chat"],
      ["allowed", null],
      ["refused", "unknown_chat"],
    ],
  );
});

test("a sender refusal says a private server channel never runs an owner command", () => {
  assert.match(refusal("grant"), /even a private one, never runs it\.$/);
});
