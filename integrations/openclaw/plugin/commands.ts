/**
 * `/sentrook <subcommand>` in chat and `openclaw sentrook <subcommand>` on the command line.
 *
 * Both routes run the same subcommand table, so they print the same text. Subcommands report what the
 * plugin can see locally and never print credential values.
 *
 * `history` and `why` show past traffic, `report` packs one scan for sending to Sentrook, `grants`, `grant`, `revoke` and `bind` list and change the
 * grants and channel bindings set by command, `snooze` relaxes review prompts, `allow` and `deny` (and `approve`,
 * the same as `allow`) answer a call held on an unattended run, `dismiss` takes held calls off the list unanswered, `passes` lists and revokes what those answers set
 * (passes.ts), `notify` says where the notice of a held call goes (see `hold.ts`), `trust-chat` and `trust-user` list
 * and change the chats and people whose messages count as trusted, never as the owner's (trust.ts), `me` lists and
 * sets the addresses sent, hashed, as the owner's (ownerHint.ts), and `setup` shows what would stop
 * Sentrook asking about routine work and sets it with the screen's code (see `setup.ts`), so only the owner may run
 * them. `snooze` and a session `grant` cover the session the command was sent from; the
 * command line has none, so there a snooze needs `--all` and a session grant `--session`. OpenClaw tells a
 * command handler who the owner is only when the whole command requires a gateway scope, so `/sentrook` requires
 * one and only the owner runs any of it, as on Hermes (`/sentrook history`, `/sentrook grant`, ...). Each owner verb
 * runs through `ownerCommand`, which also refuses it in a group or channel room, where everyone would see the reply;
 * `status` and `help` run there too, but status shows file paths, the scan host, held-call ids and where notices go
 * only outside a room (`statusView`); in a room it gives a short form.
 */

import { homedir } from "node:os";

import { CLIENT_ID_VAR, CLIENT_SECRET_VAR, envWithOpenclawDotenv, resolveSecretString } from "./auth.ts";
import { applyToGateway, chatLogin, chatLoginStatus } from "./chatLogin.ts";
import { accessText, conversationAccess } from "./conversationAccess.ts";
import { configProblemsSummary, HIDE_SETTING, openclawDir, type PluginConfig, resolveConfig } from "./config.ts";
import { noticeStatus } from "./backgroundSave.ts";
import * as alwaysAllow from "./alwaysAllow.ts";
import { feedbackFor } from "./feedbackHost.ts";
import * as freeLimit from "./freeLimit.ts";
import * as grants from "./grants.ts";
import * as hold from "./hold.ts";
import * as passes from "./passes.ts";
import {
  formatHistory,
  formatWhy,
  HISTORY_DEFAULT,
  HISTORY_MAX,
  LOG_OFF,
  NO_SCANS,
  parseCount,
  parseRef,
  recentScans,
} from "./history.ts";
import { defaultLoginDeps, loadAccount, type LoginDeps } from "./login.ts";
import { appsWithoutOwner, chatApps, chatCommand, noOwnerWarning, OWNER_ROUTES, refusal } from "./owner.ts";
import * as ownerHint from "./ownerHint.ts";
import * as report from "./report.ts";
import * as runNow from "./runNow.ts";
import { PLUGIN_VERSION, sessionRef } from "./planir.ts";
import * as selfEdit from "./selfEdit.ts";
import * as setup from "./setup.ts";
import * as snooze from "./snooze.ts";
import { FOREIGN_TEXT, OWN_TOOL_LABELS } from "./setupReport.ts";
import { Store } from "./store.ts";
import * as trust from "./trust.ts";
import * as trustHints from "./trustHints.ts";

/** Who ran an owner-only command, and what a change goes through. */
export interface OwnerRun {
  /** Stored as `set_by` on what the command adds. */
  by: { basis: string[]; channel: string | null; sender_ref: string | null };
  /** Throws once the sender is no longer the owner; called before each write. */
  beforeWrite: () => void;
  /** Writes one record to the traffic log. */
  record: (record: Record<string, unknown>) => void;
}

export interface CommandContext {
  pluginConfig: Record<string, unknown>;
  /** Process env; the state-dir `.env` is merged in the same way as for scans. */
  env: NodeJS.ProcessEnv;
  /** Set for owner-only subcommands once the sender has passed the owner check. */
  owner?: OwnerRun;
  /** The session the command was sent from (as scans key it); unset when there is none. */
  session?: string;
  /** The chat the command came from (channel, sender, account, thread); unset on the command line. */
  chat?: hold.NotifyContext;
  /** How `allow` starts a held call's job again (runNow.ts); a test replaces it. */
  runNow?: hold.RunNow;
  /**
   * How `allow` posts its retry note into the session a call with no job or source was held in (`hold.postNote`);
   * unset on the command line, which cannot reach a session.
   */
  postNote?: hold.PostNote;
  /** OpenClaw's config as it is now (its MCP servers), for `setup`. */
  hostConfig?: unknown;
  /** OpenClaw's state directory as the gateway started with it (its job store), for `setup`. */
  openclawDir?: string;
  /** OpenClaw's version where the plugin runtime gives it, for a trusted server (`trust.serverSupport`). */
  hostVersion?: unknown;
  /**
   * How much `status` shows in the chat the command came from: `short` (version, mode, whether the scanner is ready)
   * for anyone but the owner outside a room (`owner.fullStatusFor`); unset on the command line, which shows it all.
   */
  statusView?: "full" | "short";
  /** Sends one message to a chat (the host's outbound adapter); unset on the command line. */
  send?: (target: hold.Fallback["target"], text: string) => void;
  /** The sign-in's network, clock and `.env` writer for `/sentrook login`; a test replaces them. */
  loginDeps?: LoginDeps;
  /** How `/sentrook login` puts new credentials into the running gateway; a test replaces it. */
  applyCredentials?: (values: Record<string, string>) => void;
}

/** How the owner types an owner-only subcommand, for usage and hints. */
export const CMD: grants.Cmd = chatCommand;

export interface Subcommand {
  description: string;
  /** `rest` is the input after the subcommand name, trimmed. */
  run: (ctx: CommandContext, rest: string) => string | Promise<string>;
}

export const SUBCOMMANDS: Record<string, Subcommand> = {
  status: {
    description:
      "Plugin version, mode and whether the scanner is ready; for the owner outside a group or channel room, also " +
      "policy, scan host, whether credentials are set, held calls and where their notices go",
    run: (ctx) => statusText(ctx),
  },
  help: {
    description: "List the commands",
    run: () => helpText(),
  },
};

export interface OwnerSubcommand extends Subcommand {
  /** The arguments, as shown in help. */
  args: string;
  /** The CLI takes everything after the subcommand (flags included) instead of one optional word. */
  cliRest?: boolean;
  /** A chat command only: the command line has its own form (`openclaw sentrook login`). */
  chatOnly?: boolean;
}

export const OWNER_SUBCOMMANDS: Record<string, OwnerSubcommand> = {
  login: {
    args: "[cancel]",
    description:
      "Sign in with your FIDU account from your own direct message to the agent: the reply gives a link and a code " +
      "to approve on any device, and Sentrook says in that chat when it is connected, naming the account that " +
      "approved it; no restart is needed; cancel stops a sign-in that is waiting (on the gateway machine: " +
      "openclaw sentrook login)",
    chatOnly: true,
    run: (ctx, rest) => loginText(ctx, rest),
  },
  history: {
    args: "[n]",
    description: `Last n scans (default ${HISTORY_DEFAULT}, at most ${HISTORY_MAX}): time, session, tool, risk, action, review`,
    run: (ctx, rest) => historyText(ctx, rest),
  },
  why: {
    args: "[request_id|last]",
    description:
      "One scan's risk, tier scores, reason codes and entities; for a held call's id, also the hold, the answers it offers and the grant Sentrook suggests",
    run: (ctx, rest) => whyText(ctx, rest),
  },
  report: {
    args: "[request_id|last] [--drop <field>] | send <code>",
    description:
      "Send Sentrook a scan it got wrong: shows the check stripped of personal details, exactly as it would be sent; " +
      "--drop removes more; send <code> sends it",
    cliRest: true,
    run: (ctx, rest) => reportText(ctx, rest),
  },
  grants: {
    args: "",
    description: "Grants in force: from config (read-only) and set by command",
    run: (ctx) => {
      const cfg = configOf(ctx);
      const now = new Date();
      const listing = grants.formatGrants(cfg, grants.load(cfg.stateDir), now, CMD, refOf(ctx), cfg.stateDir);
      const standing = alwaysAllow.formatLines(cfg.stateDir, now, CMD);
      return standing.length ? [listing, "", ...standing].join("\n") : listing;
    },
  },
  grant: {
    args: "<kind> <pattern> [flags]",
    description:
      "Add a grant: kind destination|file|provider|repo; flags --persistent (default: this session only, " +
      "not cron jobs, subagents or other chats), --session <ref> (from history), --allows read,write (file only), --expires 12h",
    cliRest: true,
    run: (ctx, rest) =>
      changed(ctx, "grant", (cfg, o) => grants.addGrant(cfg.stateDir, rest, refOf(ctx), o.by, new Date(), CMD, o.beforeWrite)),
  },
  revoke: {
    args: "<id>",
    description: "Remove a grant set by command, or an Always answer kept for an MCP tool",
    cliRest: true,
    run: (ctx, rest) =>
      changed(ctx, "revoke", (cfg, o) => {
        const now = new Date();
        // an Always answer kept for an MCP tool on its server (alwaysAllow.ts), listed with the grants
        const done = rest.trim().startsWith("aa-") ? alwaysAllow.revoke(cfg.stateDir, rest.trim(), now, o.beforeWrite) : null;
        return done ?? grants.revoke(cfg.stateDir, cfg, rest, now, CMD, o.beforeWrite);
      }),
  },
  bind: {
    args: "add|remove|list [channel]",
    description: "List, add or remove a channel binding (an expected delivery destination)",
    cliRest: true,
    run: (ctx, rest) =>
      changed(ctx, "bind", (cfg, o) => grants.bind(cfg.stateDir, cfg, rest, o.by, new Date(), CMD, o.beforeWrite)),
  },
  snooze: {
    args: "[duration|off|status] [--all]",
    description:
      "Allow review prompts in this session (--all: every session) for a duration, default 1h, at most 24h; " +
      "in beta, blocks in a chat you attend ask instead, with a warning, except changes to Sentrook itself; " +
      "never enforced reviews or unattended runs; off; status",
    cliRest: true,
    run: (ctx, rest) =>
      changed(
        ctx,
        "snooze",
        (cfg, o) =>
          snooze.run(
            cfg.stateDir,
            rest,
            refOf(ctx),
            o.by,
            new Date(),
            CMD,
            o.beforeWrite,
          ),
        "snooze",
      ),
  },
  allow: {
    args: "<id> [now|later|always|all]",
    description:
      "Answer a call held on an unattended run, by the id in Sentrook's notice, within 7 days: run the cron job again " +
      "now, letting the call through once in that run (now: even when the held run had already sent or written " +
      "something; later: on the job's next scheduled run instead), or with always for 30 days on that job, where the " +
      "notice offers it; Sentrook never runs the held call itself",
    cliRest: true,
    run: (ctx, rest) => answerText(ctx, "allow", rest),
  },
  deny: {
    args: "<id>",
    description:
      "Refuse a call held on a cron job, by the id in Sentrook's notice: that job is refused the same call for 30 " +
      "days, with no more notices",
    cliRest: true,
    run: (ctx, rest) => answerText(ctx, "deny", rest),
  },
  dismiss: {
    args: "<id>|all",
    description:
      "Take a held call (or all of them) off the waiting list without answering it, as if it had expired now: the " +
      "call never runs and nothing is set, so a call like it is held again",
    cliRest: true,
    run: (ctx, rest) => {
      if (!ctx.owner) return refusal("dismiss");
      const o = ctx.owner;
      return hold.dismiss(configOf(ctx).stateDir, rest, o.by, new Date(), CMD, o.record, o.beforeWrite);
    },
  },
  approve: {
    args: "<id>",
    description: "The same as /sentrook allow (kept for one release)",
    cliRest: true,
    run: (ctx, rest) => answerText(ctx, "approve", rest),
  },
  passes: {
    args: "[revoke <id>]",
    description: "Passes and denials your answers to held calls set, with their use counts; revoke one by its id",
    cliRest: true,
    run: (ctx, rest) => {
      if (!ctx.owner) return refusal("passes");
      const cfg = configOf(ctx);
      const [op = "", ...arg] = rest.trim().split(/\s+/);
      if (!op || op.toLowerCase() === "list") return passes.formatPasses(cfg.stateDir, new Date(), CMD);
      if (op.toLowerCase() !== "revoke") return `usage: ${CMD("passes")} [revoke <id>]`;
      return changed(ctx, "passes", (c, o) => passes.revoke(c.stateDir, arg.join(" "), new Date(), o.beforeWrite), "passes");
    },
  },
  notify: {
    args: "here|off|status",
    description:
      "Where the notice of a held call goes: here (run it as a direct message to the agent; notices come to you " +
      "there), off, or status",
    cliRest: true,
    run: (ctx, rest) =>
      changed(
        ctx,
        "notify",
        (cfg, o) => hold.runNotify(cfg.stateDir, rest, ctx.chat ?? {}, o.by, new Date(), o.beforeWrite),
        "notify",
      ),
  },
  me: {
    args: "[add|remove <address>] [--confirm]",
    description:
      "What Sentrook sends about who you are (hashed), so a call that assigns or sends to you where you said \"me\" " +
      "is not read as naming someone else; add or remove an address of yours (your email, another account); adding " +
      "needs --confirm",
    cliRest: true,
    run: (ctx, rest) =>
      changed(ctx, "me", (cfg, o) => ownerHint.run(cfg.stateDir, rest, o.by, new Date(), CMD, o.beforeWrite), "settings"),
  },
  "trust-chat": {
    args: "add|remove|list [<platform>:<chat id>] [--owner-only] [--confirm]",
    description:
      "List, add or remove a group chat whose members you all know: their messages count as from someone you trust, " +
      "not a stranger (never as yours); its reviews are answered as OpenClaw allows there unless added with " +
      "--owner-only, which holds them for you; adding needs --confirm",
    cliRest: true,
    run: (ctx, rest) => trustText(ctx, "chat", rest),
  },
  "trust-user": {
    args: "add|remove|list [<platform>:<user id>] [--confirm]",
    description:
      "List, add or remove a person you know: their messages count as from someone you trust, not a stranger " +
      "(never as yours); adding needs --confirm",
    cliRest: true,
    run: (ctx, rest) => trustText(ctx, "user", rest),
  },
  setup: {
    args: "[apply <code> [1,3] | discard <id>]",
    description:
      "What would stop Sentrook asking about routine work: channels your cron jobs deliver to, your MCP servers, " +
      "grants Sentrook suggested on reviews you approved, and the agent's proposals, each described by Sentrook; " +
      "apply <code> [1,3] [--expires 90d | --until-revoked] sets them with the code the list shows; discard <id> " +
      "drops an agent proposal",
    cliRest: true,
    run: (ctx, rest) => {
      if (!ctx.owner) return refusal("setup");
      const o = ctx.owner;
      return setup.run(configOf(ctx), rest, o.by, new Date(), CMD, o.record, o.beforeWrite, {
        openclawDir: ctx.openclawDir ?? openclawDir(ctx.env),
        hostConfig: ctx.hostConfig,
        hostVersion: ctx.hostVersion,
      });
    },
  },
  feedback: {
    args: "[show|on|off|forget]",
    description:
      "Feedback mode (daily usage counts, no message or file content), off until you turn it on: on starts " +
      "collecting and sending, show prints the next upload exactly, off stops them, forget deletes the local outbox " +
      "and what our server holds",
    run: (ctx, rest) => feedbackText(ctx, rest),
  },
};

/**
 * `/sentrook login [cancel]` (chatLogin.ts): the link goes in the reply; when it is approved, a message to the owner's
 * direct message, where the command came from one (none from the Control UI).
 */
async function loginText(ctx: CommandContext, rest: string): Promise<string> {
  if (!ctx.owner) return refusal("login");
  const o = ctx.owner;
  o.beforeWrite();
  const env = envWithOpenclawDotenv(ctx.env);
  const target = ctx.chat ? hold.targetOf(ctx.chat, o.by, new Date()) : null;
  const send = ctx.send;
  const tell = target && typeof target !== "string" && send ? (text: string) => send(target, text) : null;
  return await chatLogin(rest, {
    pluginConfig: ctx.pluginConfig,
    env,
    processEnv: ctx.env,
    deps: ctx.loginDeps ?? defaultLoginDeps(env),
    apply: ctx.applyCredentials ?? ((values) => applyToGateway(values)),
    tell,
    record: (record) => o.record({ ...record, by: o.by }),
    statusCmd: "/sentrook status",
  });
}

/** `trust-chat` or `trust-user` (trust.ts), recorded as a `settings` change naming the platform only. */
function trustText(ctx: CommandContext, kind: "chat" | "user", rest: string): string {
  return changed(
    ctx,
    `trust-${kind}`,
    (cfg, o) => trust.run(cfg, kind, rest, o.by, { ...(ctx.chat ?? {}), hostVersion: ctx.hostVersion }, ctx.hostConfig, new Date(), CMD, o.beforeWrite),
    "settings",
  );
}

/** The `session_ref` of the session the command was sent from; null when there is none. */
function refOf(ctx: CommandContext): string | null {
  return ctx.session ? sessionRef(ctx.session, new Store(configOf(ctx).stateDir).salt()) : null;
}

function configOf(ctx: CommandContext): PluginConfig {
  return resolveConfig(ctx.pluginConfig, envWithOpenclawDotenv(ctx.env));
}

/** Runs a change for the owner and writes it (if any) to the traffic log as a `kind` record. */
function changed(
  ctx: CommandContext,
  verb: string,
  fn: (cfg: PluginConfig, owner: OwnerRun) => { reply: string; change: object | null },
  kind = "grants",
): string {
  if (!ctx.owner) return refusal(verb);
  const { reply, change } = fn(configOf(ctx), ctx.owner);
  if (change) ctx.owner.record({ kind, ...change, by: ctx.owner.by });
  return reply;
}

/** Where every option of every command is described. */
export const COMMANDS_PAGE = "https://firstdataunion.org/sentrook/docs/openclaw/commands/";

/**
 * The help list, in groups: each line is what to type and, in plain words, what it does. It names the common forms
 * only; `COMMANDS_PAGE` has every option. Every verb but `approve` (an old name for `allow`) is listed.
 */
export const HELP: ReadonlyArray<readonly [string, ReadonlyArray<readonly [string, string]>]> = [
  [
    "Getting set up",
    [
      ["status", "Is Sentrook signed in and working?"],
      ["login", "Sign in with your FIDU account."],
      ["notify here", "Send Sentrook's notices to this chat."],
      ["setup", "Show your setup list: routine work Sentrook can stop asking you about, and a code to accept it."],
      ["setup apply <code>", "Accept everything on the list, using its code. Add item numbers (1,3) to accept only those."],
    ],
  ],
  [
    "Calls held while nobody was watching",
    [
      ["allow <id>", "Let the held call run. The id is in Sentrook's notice."],
      ["deny <id>", "Refuse it: that job is refused the same call for 30 days."],
      ["dismiss <id>", "Take it off the list without answering (all: every held call)."],
      ["passes", "What your answers have allowed or refused."],
    ],
  ],
  [
    "What Sentrook did",
    [
      ["history", "The last 10 checks (add a number for more)."],
      ["why <id>", "Why Sentrook allowed, asked about or blocked one call (last: the latest)."],
      ["report <id>", "Send us a check Sentrook got wrong. It shows exactly what would be sent first."],
    ],
  ],
  [
    "Allowing routine work yourself",
    [
      ["grants", "What Sentrook lets through without asking, with each one's id."],
      ["grant <kind> <pattern>", "Let a website, file, tool provider or repo through in this chat (--persistent: everywhere)."],
      ["revoke <id>", "Remove a grant."],
      ["bind add <channel>", "A chat channel your jobs normally post to."],
      ["snooze", "For an hour, let through calls that would ask you first in this chat (off: end it)."],
    ],
  ],
  [
    "People and chats you know",
    [
      ["trust-chat add <chat>", "A group chat whose members you all know."],
      ["trust-user add <person>", "A person you know."],
      ["me add <address>", "An address of yours, such as your email, so a call sending to it is sending to you."],
    ],
  ],
  [
    "Other",
    [
      ["feedback", "Usage counts: off until you turn them on, and how to see or stop them."],
      ["help", "This list."],
    ],
  ],
];

export function helpText(): string {
  const width = Math.max(...HELP.flatMap(([, lines]) => lines.map(([usage]) => chatCommand(usage).length)));
  return [
    "Sentrook commands. Only you, the owner, can run them: in your own direct message to the agent, in the Control UI,",
    "or as openclaw sentrook <command> on the gateway machine.",
    ...HELP.flatMap(([title, lines]) => ["", title, ...lines.map(([usage, text]) => `  ${chatCommand(usage).padEnd(width)}  ${text}`)]),
    "",
    `Every option: ${COMMANDS_PAGE}`,
  ].join("\n");
}

/** The reply to `/sentrook` followed by a word that names no command. */
export const NOT_RECOGNISED = "Command not recognised. Please try /sentrook help for a list of commands.";

/**
 * The verb `/sentrook` was sent with, lowercased, and what followed it; "" for no input. Telegram ends a command at
 * its first `-`, so `/sentrook-notify here` arrives there as `/sentrook` with `-notify here`, and is read as
 * `notify here`.
 */
export function parseInvocation(args: string | undefined): { verb: string; rest: string } {
  const [first = "", ...rest] = (args ?? "").trim().split(/\s+/);
  const word = first.toLowerCase();
  const verb = /^[-_]./.test(word) ? word.slice(1).replace(/_/g, "-") : word;
  return { verb, rest: rest.join(" ") };
}

/**
 * Runs `status` or `help` from the first word of `args`; no input gets the help text, an unknown word
 * `NOT_RECOGNISED`. An owner verb is refused here: in chat it runs through the owner check (index.ts).
 */
export async function runSentrookCommand(args: string | undefined, ctx: CommandContext): Promise<string> {
  const { verb, rest } = parseInvocation(args);
  if (!verb) return helpText();
  if (Object.hasOwn(SUBCOMMANDS, verb)) return await SUBCOMMANDS[verb]!.run(ctx, rest);
  if (Object.hasOwn(OWNER_SUBCOMMANDS, verb)) return refusal(verb);
  return NOT_RECOGNISED;
}

/** An answer to a held call (hold.answer), then the held calls' history set to the owner's answer. */
async function answerText(ctx: CommandContext, verb: "allow" | "deny" | "approve", rest: string): Promise<string> {
  if (!ctx.owner) return refusal(verb);
  const o = ctx.owner;
  const cfg = configOf(ctx);
  // allow on a cron job's hold starts the job again now, unless a guard applies (runNow.ts). OpenClaw's state
  // directory as the gateway started with it, not from `.env`, which the agent can write.
  const starter =
    ctx.runNow ?? new runNow.Adapter(ctx.openclawDir ?? openclawDir(ctx.env), cfg.mode === "observe", runNow.runChild, runNow.openclawCommand(), cfg.stateDir);
  const done = await hold.answer(cfg.stateDir, verb, rest, o.by, new Date(), CMD, o.record, o.beforeWrite, starter, ctx.postNote ?? null);
  if (done.decision) await hold.settle(cfg.stateDir, done.held, done.decision);
  return done.reply;
}

function historyText(ctx: CommandContext, rest: string): string {
  const cfg = resolveConfig(ctx.pluginConfig, envWithOpenclawDotenv(ctx.env));
  if (!cfg.trafficLog.enabled) return LOG_OFF;
  const n = parseCount(rest);
  if (n === null) return `usage: /sentrook history [n], n from 1 to ${HISTORY_MAX}`;
  return formatHistory(recentScans(cfg.trafficLog.path, n), "/sentrook why");
}

function whyText(ctx: CommandContext, rest: string): string {
  const cfg = resolveConfig(ctx.pluginConfig, envWithOpenclawDotenv(ctx.env));
  if (!cfg.trafficLog.enabled) return LOG_OFF;
  if (hold.isId(rest)) {
    return hold.whyText(cfg.stateDir, cfg.trafficLog.path, rest, CMD, !cfg.hideToolCalls, (sref) =>
      trustHints.sessionLine(cfg.stateDir, sref, liveFolders(cfg), homedir(), CMD("grant")),
    );
  }
  const match = parseRef(rest);
  if (match === null) {
    return "usage: /sentrook why [request_id|last], with an id (or its start) from /sentrook history, or the id in a held-call notice";
  }
  const [found] = recentScans(cfg.trafficLog.path, 1, match);
  if (found) return formatWhy(...found, !cfg.hideToolCalls, HIDE_SETTING);
  return rest === "" || rest.toLowerCase() === "last" ? NO_SCANS : `No scan ${rest} in the recent traffic log.`;
}

export const REPORT_USAGE =
  "usage: /sentrook report [request_id|last] [--drop <field>]..., with an id (or its start) from /sentrook history; " +
  "then /sentrook report send <code> to send it";

async function reportText(ctx: CommandContext, rest: string): Promise<string> {
  const args = report.parseArgs(rest);
  if (args === null) return REPORT_USAGE;
  if (!ctx.owner) return refusal("report");
  const cfg = resolveConfig(ctx.pluginConfig, envWithOpenclawDotenv(ctx.env));
  const fb = feedbackOf(ctx);
  if (args.verb === "send") {
    ctx.owner.beforeWrite();
    return report.send(args.code, CMD, fb);
  }
  if (!cfg.trafficLog.enabled) return `${LOG_OFF} Turn it on to send a check: only logged scans can be sent.`;
  const match = parseRef(args.ref);
  if (match === null) return REPORT_USAGE;
  const found = report.find(cfg.trafficLog.path, match);
  if (found === null) {
    return args.ref === "" || args.ref.toLowerCase() === "last" ? NO_SCANS : `No scan ${args.ref} in the recent traffic log.`;
  }
  return report.screen(found, args.drops, CMD, fb);
}

export const FEEDBACK_USAGE = "usage: /sentrook feedback [show|on|off|forget]";

/** The counter for a command: the host's view is what the command was given (the command line has no version). */
function feedbackOf(ctx: CommandContext) {
  const env = envWithOpenclawDotenv(ctx.env);
  return feedbackFor(resolveConfig(ctx.pluginConfig, env), ctx.pluginConfig, env, () => ({
    hostConfig: ctx.hostConfig,
    openclawDir: ctx.openclawDir,
    hostVersion: ctx.hostVersion,
  }));
}

async function feedbackText(ctx: CommandContext, rest: string): Promise<string> {
  const verb = rest.trim().toLowerCase() || "show";
  if (!["show", "on", "off", "forget"].includes(verb)) return FEEDBACK_USAGE;
  if (!ctx.owner) return refusal("feedback");
  const fb = feedbackOf(ctx);
  if (verb === "show") return fb.show();
  ctx.owner.beforeWrite();
  if (verb === "forget") return await fb.forget();
  return fb.setOff(verb === "off");
}

/** Whether Sentrook is signed in, and with which FIDU account when the sign-in named one. */
function credentialsLine(missing: (string | null)[], stateDir: string, clientId: string | null): string {
  if (missing.length) {
    return (
      `no (${missing.join(", ")} not set; send /sentrook login to the agent in a direct message, or run openclaw ` +
      "sentrook login on the gateway machine)"
    );
  }
  // Named only for the credentials in use: not ones set by hand since, or saved but not yet loaded.
  const account = loadAccount(stateDir, clientId);
  return account ? `yes, FIDU account ${account.account} (signed in ${account.signed_in_at.slice(0, 10)})` : "yes";
}

/** Where the owner sees what the short status leaves out. */
export const SHORT_STATUS_NOTE =
  "The rest (settings, scan host, held calls, where notices go) is shown only to the owner, in their own direct " +
  "message to the agent, in the Control UI, or as openclaw sentrook status on the gateway machine.";

/** The folders the owner's live folder grants trust. */
function liveFolders(cfg: PluginConfig): string[] {
  return grants
    .effective(cfg, grants.load(cfg.stateDir), new Date(), "")
    .filter((g) => g.kind === "folder" && typeof g.pattern === "string")
    .map((g) => g.pattern);
}

/** Status's line on the chat owner (`appsWithoutOwner`); none when OpenClaw's config cannot be read. */
function chatOwnerLines(hostConfig: unknown): string[] {
  if (!hostConfig || typeof hostConfig !== "object") return [];
  if (!chatApps(hostConfig).length) return ["chat owner: no chat app is on"];
  const apps = appsWithoutOwner(hostConfig);
  return [`chat owner: ${apps.length ? `warning: ${noOwnerWarning(apps)}` : "set for every chat app (commands.ownerAllowFrom)"}`];
}

/** Status's line on conversation access; none when OpenClaw's config cannot be read. */
function conversationAccessLines(hostConfig: unknown): string[] {
  const access = conversationAccess(hostConfig);
  return access ? [`conversation access: ${access === "missing" ? "warning: " : ""}${accessText(access)}`] : [];
}

function statusText(ctx: CommandContext): string {
  const env = envWithOpenclawDotenv(ctx.env);
  const cfg = resolveConfig(ctx.pluginConfig, env);
  if (ctx.statusView === "short") {
    const signedIn =
      !!resolveSecretString(ctx.pluginConfig.clientId, env, CLIENT_ID_VAR) &&
      !!resolveSecretString(ctx.pluginConfig.clientSecret, env, CLIENT_SECRET_VAR);
    return [
      `Sentrook plugin: ${PLUGIN_VERSION}`,
      `mode: ${cfg.mode}`,
      `scanner: ${cfg.endpoints.scan.ok && signedIn ? "set up" : "not set up"}`,
      SHORT_STATUS_NOTE,
    ].join("\n");
  }
  const [grantCount, bindingCount] = grants.counts(cfg, grants.load(cfg.stateDir));
  const { scan, dev } = cfg.endpoints;
  const scanHost = scan.ok ? `${new URL(scan.url).host}${dev ? " (dev endpoints)" : ""}` : `invalid (${scan.reason})`;
  const missing = [
    resolveSecretString(ctx.pluginConfig.clientId, env, CLIENT_ID_VAR) ? null : CLIENT_ID_VAR,
    resolveSecretString(ctx.pluginConfig.clientSecret, env, CLIENT_SECRET_VAR) ? null : CLIENT_SECRET_VAR,
  ].filter(Boolean);
  const target = new Store(cfg.stateDir).loadNotify();
  const foreign = new Store(cfg.stateDir).loadForeignTools();
  const lines = [
    `Sentrook plugin: ${PLUGIN_VERSION}`,
    `mode: ${cfg.mode}`,
    `review at: ${cfg.reviewAt}, block at: ${cfg.blockAt}`,
    `on scan error: ${cfg.onScanError}`,
    `scan host: ${scanHost}`,
    `credentials: ${credentialsLine(missing, cfg.stateDir, resolveSecretString(ctx.pluginConfig.clientId, env, CLIENT_ID_VAR))}`,
    ...[chatLoginStatus(cfg.stateDir, new Date())].filter((l): l is string => l !== null),
    `traffic log: ${cfg.trafficLog.enabled ? "enabled" : "disabled"}, ${cfg.trafficLog.path}`,
    `grants: ${grantCount}`,
    ...trustHints.statusLines(cfg.stateDir, liveFolders(cfg), homedir(), CMD("grant"), new Date()),
    `channel bindings: ${bindingCount}`,
    `setup: ${setup.statusLine(setup.appliedAt(cfg.stateDir), CMD)}`,
    `snooze: ${snooze.statusLine(snooze.load(cfg.stateDir), new Date())}`,
    `feedback mode: ${feedbackOf(ctx).isOff() ? `off (usage counts are sent only after ${CMD("feedback on")})` : "on (daily usage counts; /sentrook feedback show)"}`,
    freeLimit.statusLine(freeLimit.load(cfg.stateDir), new Date()),
    `held calls: ${hold.statusLine(cfg.stateDir, target, new Date())}`,
    `passes: ${passes.counts(cfg.stateDir, new Date())}`,
    `background-save notices: ${noticeStatus(target)}`,
    `skill review: ${selfEdit.statusLine(
      selfEdit.settingText(cfg.skillReview, cfg.skillReviewUnknown),
      cfg.trafficLog.enabled ? cfg.trafficLog.path : null,
    )}`,
    ...chatOwnerLines(ctx.hostConfig),
    ...conversationAccessLines(ctx.hostConfig),
    `settings: ${
      cfg.configProblems.length
        ? `${cfg.configProblems.length} not read as written: ${configProblemsSummary(cfg.configProblems)} (see openclaw sentrook verify)`
        : "all read as written"
    }`,
    ...Object.entries(foreign).map(([tool, since]) => `${OWN_TOOL_LABELS[tool] ?? tool}: ${FOREIGN_TEXT} (since ${since})`),
  ];
  return lines.join("\n");
}
