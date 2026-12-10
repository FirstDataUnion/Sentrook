import "./testEnv.testutil.ts";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterEach, beforeEach, test } from "node:test";

import { agentRules } from "./agentSkills.ts";
import {
  COMMANDS_PAGE,
  HELP,
  helpText,
  NOT_RECOGNISED,
  OWNER_SUBCOMMANDS,
  parseInvocation,
  runSentrookCommand,
  SHORT_STATUS_NOTE,
  SUBCOMMANDS,
} from "./commands.ts";
import plugin from "./index.ts";
import { refusal } from "./owner.ts";
import { PLUGIN_VERSION } from "./planir.ts";

const ID = "client-id-value-7f3a";
const SECRET = "client-secret-value-9c1e";

const ENV_KEYS = [
  "OPENCLAW_STATE_DIR",
  "SENTROOK_SCAN_CLIENT_ID",
  "SENTROOK_SCAN_CLIENT_SECRET",
  "SENTROOK_MODE",
];
const savedEnv: Record<string, string | undefined> = {};
beforeEach(() => {
  for (const k of ENV_KEYS) savedEnv[k] = process.env[k];
  for (const k of ENV_KEYS) delete process.env[k];
  process.env.OPENCLAW_STATE_DIR = mkdtempSync(path.join(tmpdir(), "sentrook-cmd-"));
});
afterEach(() => {
  for (const k of ENV_KEYS) {
    if (savedEnv[k] === undefined) delete process.env[k];
    else process.env[k] = savedEnv[k];
  }
});

const stateDir = () => process.env.OPENCLAW_STATE_DIR!;

test("status shows the config-derived facts", async () => {
  const text = await runSentrookCommand("status", {
    pluginConfig: {
      mode: "observe",
      reviewAt: 50,
      blockAt: 90,
      onScanError: "review",
      trafficLog: { enabled: false },
      grants: [{ kind: "destination", pattern: "a.example" }, { kind: "file", pattern: "/tmp/*" }],
      channelBindings: ["chat:ops"],
    },
    env: { OPENCLAW_STATE_DIR: stateDir() },
  });
  assert.match(text, new RegExp(`plugin: ${PLUGIN_VERSION.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\b`));
  assert.match(text, /^mode: observe$/m);
  assert.match(text, /^review at: 50, block at: 90$/m);
  assert.match(text, /^on scan error: review$/m);
  assert.match(text, /^scan host: sentrook\.firstdataunion\.org$/m);
  assert.match(text, /^credentials: no\b/m);
  assert.match(text, new RegExp(`^traffic log: disabled, ${path.join(stateDir(), "sentrook", "traffic.jsonl")}$`, "m"));
  assert.match(text, /^grants: 2 in config, 0 by command$/m);
  assert.match(text, /^channel bindings: 1 in config, 0 by command$/m);
});

test("status names the settings Sentrook cannot read, and says none when it reads them all", async () => {
  const env = { OPENCLAW_STATE_DIR: stateDir() };
  const clean = await runSentrookCommand("status", { pluginConfig: { mode: "observe" }, env });
  assert.match(clean, /^settings: all read as written$/m);
  const bad = await runSentrookCommand("status", { pluginConfig: { modee: "observe", reviewAt: "abc" }, env });
  assert.match(
    bad,
    /^settings: 2 not read as written: modee: not a Sentrook setting \(did you mean mode\?\); ignored; reviewAt: not a number from 0 to 100; using 45 \(see openclaw sentrook verify\)$/m,
  );
});

test("status says credentials are present without printing them, from env, the state-dir .env or plugin config", async () => {
  const fromEnv = await runSentrookCommand("status", {
    pluginConfig: {},
    env: { OPENCLAW_STATE_DIR: stateDir(), SENTROOK_SCAN_CLIENT_ID: ID, SENTROOK_SCAN_CLIENT_SECRET: SECRET },
  });
  writeFileSync(path.join(stateDir(), ".env"), `SENTROOK_SCAN_CLIENT_ID=${ID}\nSENTROOK_SCAN_CLIENT_SECRET=${SECRET}\n`);
  const fromDotenv = await runSentrookCommand("status", { pluginConfig: {}, env: { OPENCLAW_STATE_DIR: stateDir() } });
  const fromConfig = await runSentrookCommand("status", {
    pluginConfig: { clientId: ID, clientSecret: SECRET },
    env: { OPENCLAW_STATE_DIR: mkdtempSync(path.join(tmpdir(), "sentrook-cmd-")) },
  });
  for (const text of [fromEnv, fromDotenv, fromConfig]) {
    assert.match(text, /^credentials: yes$/m);
    assert.ok(!text.includes(ID), "client id must not be shown");
    assert.ok(!text.includes(SECRET), "client secret must not be shown");
  }
});

test("status names a missing credential by variable, never by value", async () => {
  const text = await runSentrookCommand("status", {
    pluginConfig: {},
    env: { OPENCLAW_STATE_DIR: stateDir(), SENTROOK_SCAN_CLIENT_ID: ID },
  });
  assert.match(
    text,
    /^credentials: no \(SENTROOK_SCAN_CLIENT_SECRET not set; send \/sentrook login to the agent in a direct message, or run openclaw sentrook login on the gateway machine\)$/m,
  );
  assert.ok(!text.includes(ID));
});

test("status shows an invalid scan endpoint as invalid", async () => {
  const text = await runSentrookCommand("status", {
    pluginConfig: { scanUrl: "https://scan.elsewhere.example" },
    env: { OPENCLAW_STATE_DIR: stateDir() },
  });
  assert.match(text, /^scan host: invalid \(URL host scan\.elsewhere\.example is not a firstdataunion\.org host/m);
});

test("status does not quote an unparseable scan URL, which may hold a secret", async () => {
  const text = await runSentrookCommand("status", {
    pluginConfig: { scanUrl: "https://u:pw-91c7e2@scan.test:99999" },
    env: { OPENCLAW_STATE_DIR: stateDir() },
  });
  assert.match(text, /^scan host: invalid \(invalid URL \(could not be parsed\)\)$/m);
  assert.ok(!text.includes("pw-91c7e2"));
});

test("a subcommand gets the rest of the input", async () => {
  const seen: string[] = [];
  SUBCOMMANDS.probe = { description: "test only", run: (_ctx, rest) => (seen.push(rest), "") };
  try {
    await runSentrookCommand("  probe  a   b ", { pluginConfig: {}, env: {} });
    await runSentrookCommand("probe", { pluginConfig: {}, env: {} });
  } finally {
    delete SUBCOMMANDS.probe;
  }
  assert.deepEqual(seen, ["a b", ""]);
});

test("help and no input return the help text; an unknown word is not recognised", async () => {
  const ctx = { pluginConfig: {}, env: { OPENCLAW_STATE_DIR: stateDir() } };
  const help = helpText();
  for (const name of Object.keys(SUBCOMMANDS)) assert.match(help, new RegExp(`/sentrook ${name}\\b`));
  for (const input of [undefined, "", "   ", "help", "HELP", "-help"]) {
    assert.equal(await runSentrookCommand(input, ctx), help, `input ${JSON.stringify(input)}`);
  }
  for (const input of ["nonsense", "constructor", "__proto__", "status-ish", "-nonsense here", "_", "-"]) {
    assert.equal(await runSentrookCommand(input, ctx), NOT_RECOGNISED, `input ${JSON.stringify(input)}`);
  }
  assert.equal(NOT_RECOGNISED, "Command not recognised. Please try /sentrook help for a list of commands.");
  assert.notEqual(await runSentrookCommand("  Status  extra", ctx), help);
});

test("Telegram's glued form reaches the verb: /sentrook-notify arrives as /sentrook with -notify", () => {
  // Telegram ends a command at its first `-`; its menu offers `_`. Both reach the verb, with what followed.
  assert.deepEqual(parseInvocation("-notify here"), { verb: "notify", rest: "here" });
  assert.deepEqual(parseInvocation("_trust_chat add telegram:123 --confirm"), { verb: "trust-chat", rest: "add telegram:123 --confirm" });
  assert.deepEqual(parseInvocation("  Trust-User   list "), { verb: "trust-user", rest: "list" });
  assert.deepEqual(parseInvocation(undefined), { verb: "", rest: "" });
  assert.deepEqual(parseInvocation("-"), { verb: "-", rest: "" });
});

test("an owner verb that reaches the open dispatcher is refused, never run", async () => {
  const ctx = { pluginConfig: {}, env: { OPENCLAW_STATE_DIR: stateDir() } };
  assert.equal(await runSentrookCommand("-notify here", ctx), refusal("notify"));
  assert.equal(await runSentrookCommand("history 5", ctx), refusal("history"));
  assert.equal(await runSentrookCommand("WHY", ctx), refusal("why"));
});

/** Registers the plugin with fake host registrars and returns the slash handler and CLI actions. */
async function registered(
  pluginConfig: Record<string, unknown>,
  registrationMode = "full",
  runtime?: unknown,
  hostConfig?: unknown,
) {
  const commands: any[] = [];
  const cliActions: Record<string, () => Promise<void> | void> = {};
  const node = (prefix: string): any => {
    const self: any = {
      description: () => self,
      option: () => self,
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
    registrationMode,
    runtime,
    config: hostConfig,
    logger: { info: () => undefined, warn: () => undefined, error: () => undefined },
    on: () => undefined,
    registerCli: (r: any) => {
      cliRegistrar = r;
    },
    registerCommand: (def: any) => commands.push(def),
  } as any);
  await cliRegistrar!({ program: node("") });
  return { commands, cliActions };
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

test("the plugin registers one /sentrook command, owner only, carrying the agent rules as prompt guidance", async () => {
  const { commands } = await registered({});
  assert.deepEqual(
    commands.map((c) => c.name),
    ["sentrook"],
  );
  const def = commands[0];
  assert.equal(def.acceptsArgs, true);
  assert.equal(typeof def.description, "string");
  assert.deepEqual(def.requiredScopes, ["operator.admin"]);
  // The agent's always-loaded rules, one guidance line each.
  assert.deepEqual(def.agentPromptGuidance, agentRules());
  assert.ok(def.agentPromptGuidance.some((line: string) => line.includes("`/sentrook grant`")));
  assert.deepEqual(await def.handler({ args: "nonsense" }), { text: NOT_RECOGNISED });
  assert.deepEqual(await def.handler({}), { text: helpText() });
});

test("CLI metadata loading registers the CLI but not the chat command", async () => {
  const { commands, cliActions } = await registered({}, "cli-metadata");
  assert.equal(commands.length, 0);
  assert.ok(cliActions["sentrook status"]);
});

test("openclaw sentrook status prints exactly what /sentrook status returns", async () => {
  process.env.SENTROOK_SCAN_CLIENT_ID = ID;
  process.env.SENTROOK_SCAN_CLIENT_SECRET = SECRET;
  const { commands, cliActions } = await registered({ mode: "observe", grants: [{ kind: "file", pattern: "/x" }] });
  assert.ok(cliActions["sentrook verify"], "verify stays registered");
  // as the owner's Control UI asks it (a gateway client with the admin scope); others get the short form
  const slash = (await commands[0].handler({ args: "status", gatewayClientScopes: ["operator.admin"] })).text;
  const cli = await captureLog(() => cliActions["sentrook status"]!());
  assert.equal(cli, slash);
  assert.match(cli, /^mode: observe$/m);
  assert.match(cli, /^credentials: yes$/m);
  assert.ok(!cli.includes(SECRET) && !cli.includes(ID));
});

/** OpenClaw's runtime outside full registration: every property read throws. */
const unavailableRuntime = new Proxy(
  {},
  {
    get() {
      throw new Error("runtime is intentionally unavailable during cli-metadata registration");
    },
  },
);

// An invalid scan URL and no credentials keep verify off the network.
const OFFLINE = { scanUrl: "http://scan.invalid" };

const DREAMING_OFF = { plugins: { entries: { "memory-core": { config: { dreaming: { enabled: false } } } } } };
const HOOK_ON = { hooks: { internal: { entries: { "session-memory": { enabled: true } } } } };

test("openclaw sentrook verify names the memory writers that are on, from OpenClaw's own config", async () => {
  const run = async (runtime: unknown, hostConfig: unknown) => {
    const { cliActions } = await registered(OFFLINE, "full", runtime, hostConfig);
    process.exitCode = 0;
    const text = await captureLog(() => cliActions["sentrook verify"]!());
    const code = process.exitCode;
    process.exitCode = 0;
    return { text, code };
  };
  const off = await run(undefined, { ...DREAMING_OFF, hooks: { internal: { enabled: false } } });
  assert.doesNotMatch(off.text, /dreaming:|session-memory hook:/);

  // The snapshot, when the runtime is unavailable on the command line.
  const both = await run(unavailableRuntime, HOOK_ON);
  assert.match(both.text, /^ok   dreaming: on, and not scanned: .*dreaming\.enabled false$/m);
  assert.match(both.text, /^ok   session-memory hook: on, and not scanned: .*openclaw hooks disable session-memory$/m);
  assert.equal(both.code, off.code, "exit code unchanged");

  // The live config wins over the load-time snapshot.
  const live = await run({ config: { current: () => DREAMING_OFF } }, HOOK_ON);
  assert.doesNotMatch(live.text, /dreaming:|session-memory hook:/);

  const unread = await run(undefined, undefined);
  assert.doesNotMatch(unread.text, /dreaming:|session-memory hook:/);
});

// ---- who sees the full status --------------------------------------------------------------------------------

const HOLD_ID = "h-0a1b2c";
const NOTICE_TARGET = { channel: "telegram", to: "424242", set_at: "2026-11-20T09:00:00Z", set_by: { basis: ["sender_is_owner"] } };

/** A state dir with a hold held three times (status names it by id) and a notice target. */
function withHeldCall(): string {
  const dir = path.join(stateDir(), "sentrook");
  mkdirSync(dir, { recursive: true });
  const soon = new Date(Date.now() + 24 * 3600 * 1000).toISOString();
  writeFileSync(
    path.join(dir, "holds.json"),
    JSON.stringify({ version: 2, holds: [{ v: 2, id: HOLD_ID, count: 3, held_at: "2026-11-20T09:00:00Z", expires_at: soon }] }),
  );
  writeFileSync(path.join(dir, "notify.json"), JSON.stringify({ version: 1, target: NOTICE_TARGET }));
  return dir;
}

const OWNER_CONFIG = { commands: { ownerAllowFrom: ["telegram:424242"] } };

/** `/sentrook status` as the registered chat command answers it, for a turn with these host fields. */
async function chatStatus(turn: Record<string, unknown>, hostConfig: unknown = OWNER_CONFIG): Promise<string> {
  const { commands } = await registered({}, "full", undefined, hostConfig);
  return (await commands[0].handler({ args: "status", ...turn })).text;
}

/** Nothing in the reply describes the owner's machine or answers a hold. */
function assertShort(text: string): void {
  assert.ok(!text.includes(stateDir()), `no path in:\n${text}`);
  assert.ok(!text.includes("traffic.jsonl"), text);
  assert.ok(!text.includes(HOLD_ID), text);
  assert.doesNotMatch(text, /^scan host:/m, text);
  assert.doesNotMatch(text, /^held calls:/m, text);
  assert.ok(!text.includes("notices by") && !text.includes("direct message on telegram"), text);
  // exactly the short form: nothing else (no scan host, settings or held calls) can be in it
  const lines = text.split("\n");
  assert.equal(lines.length, 4, text);
  assert.equal(lines[0], `Sentrook plugin: ${PLUGIN_VERSION}`);
  assert.match(lines[1]!, /^mode: (enforce|observe)$/);
  assert.match(lines[2]!, /^scanner: (set up|not set up)$/);
  assert.equal(lines[3], SHORT_STATUS_NOTE);
}

function assertFull(text: string): void {
  assert.match(text, /^scan host: /m);
  assert.match(text, /^traffic log: enabled, .*traffic\.jsonl$/m);
  assert.ok(text.includes(`${HOLD_ID} held 3 times since`), text);
  assert.match(text, /notices by a direct message on telegram/);
}

test("status in a group room, from someone who is not the owner, shows only the short form", async () => {
  withHeldCall();
  const text = await chatStatus({ channel: "telegram", senderId: "777", sessionKey: "agent:main:telegram:group:-100123" });
  assertShort(text);
});

test("status in a group room is short for the owner too, and in a chat Sentrook cannot tell from a room", async () => {
  withHeldCall();
  assertShort(await chatStatus({ channel: "telegram", senderId: "424242", sessionKey: "agent:main:telegram:group:-100123" }));
  assertShort(await chatStatus({ channel: "discord", senderId: "424242", sessionKey: "agent:main:discord:channel:99" }));
  assertShort(await chatStatus({ channel: "telegram", senderId: "424242", to: "telegram:group:-100123" }));
  // the main session while rooms are routed into it
  assertShort(
    await chatStatus(
      { channel: "telegram", senderId: "424242", sessionKey: "agent:main:main" },
      { ...OWNER_CONFIG, session: { groupScope: "main" } },
    ),
  );
  // no session key on a chat channel
  assertShort(await chatStatus({ channel: "telegram", senderId: "424242" }));
});

test("status in a direct message from someone who is not the owner is short", async () => {
  withHeldCall();
  assertShort(await chatStatus({ channel: "telegram", senderId: "777", sessionKey: "agent:main:telegram:direct:777" }));
  // no owner list, or one that lets anyone in: Sentrook cannot tell who the owner is
  assertShort(await chatStatus({ channel: "telegram", senderId: "424242", sessionKey: "agent:main:telegram:direct:424242" }, {}));
  assertShort(
    await chatStatus(
      { channel: "telegram", senderId: "424242", sessionKey: "agent:main:telegram:direct:424242" },
      { commands: { ownerAllowFrom: ["*"] } },
    ),
  );
  // the owner's id on another channel is someone else
  assertShort(await chatStatus({ channel: "discord", senderId: "424242", sessionKey: "agent:main:discord:direct:424242" }));
});

test("status in the owner's own direct message is the full text, as on the command line", async () => {
  withHeldCall();
  const dm = await chatStatus({ channel: "telegram", senderId: "424242", sessionKey: "agent:main:telegram:direct:424242" });
  assertFull(dm);
  // the default dmScope: a DM runs in the agent's main session
  assertFull(await chatStatus({ channel: "telegram", senderId: "424242", sessionKey: "agent:main:main" }));
  // an unprefixed owner entry counts on every channel, as OpenClaw reads it
  assertFull(
    await chatStatus(
      { channel: "telegram", senderId: "424242", sessionKey: "agent:main:telegram:direct:424242" },
      { commands: { ownerAllowFrom: ["424242"] } },
    ),
  );
  // OpenClaw's own direct-message form on Discord
  assertFull(
    await chatStatus(
      { channel: "discord", senderId: "251", sessionKey: "agent:main:discord:direct:251" },
      { commands: { ownerAllowFrom: ["discord:user:251"] } },
    ),
  );
  // the host's own owner flag, where it gives one
  assertFull(await chatStatus({ channel: "telegram", senderId: "9", senderIsOwner: true, sessionKey: "agent:main:telegram:direct:9" }, {}));
  // the Control UI: a gateway client with the admin scope
  assertFull(await chatStatus({ channel: "webchat", gatewayClientScopes: ["operator.read", "operator.admin"] }, {}));
});

test("status on the command line is the full text", async () => {
  withHeldCall();
  assertFull(await runSentrookCommand("status", { pluginConfig: {}, env: { OPENCLAW_STATE_DIR: stateDir() } }));
});

test("the help list is the one both plugins share, and names every command", () => {
  const shared = JSON.parse(readFileSync(path.join(import.meta.dirname, "..", "..", "fixtures", "help", "help.json"), "utf8"));
  assert.deepEqual(JSON.parse(JSON.stringify(HELP)), shared.groups);
  assert.equal(shared.host_only.openclaw, undefined);
  const listed = new Set(HELP.flatMap(([, lines]) => lines.map(([usage]) => usage.split(" ")[0]!)));
  for (const verb of [...Object.keys(SUBCOMMANDS), ...Object.keys(OWNER_SUBCOMMANDS)]) {
    if (verb !== "approve") assert.ok(listed.has(verb), `help lists ${verb}`);
  }
  const help = helpText();
  assert.match(help, /^ {2}\/sentrook setup apply <code> +Accept everything on the list, using its code\./m);
  assert.ok(help.endsWith(`Every option: ${COMMANDS_PAGE}`));
});
