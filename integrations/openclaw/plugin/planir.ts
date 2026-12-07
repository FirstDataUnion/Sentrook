/**
 * PlanIR 2.0 assembly from OpenClaw hook data.
 *
 * The plugin reports facts; Sentrook classifies trust. Hook data that OpenClaw only exposes on
 * other hooks is joined in: run context by `runId`, the assistant message (narration and the
 * batch's sibling calls) by `sessionKey`, the subagent parent by the spawn hooks.
 */

import { createHash, createHmac, randomUUID } from "node:crypto";
import { homedir, platform as osPlatform } from "node:os";

import {
  bucketOf,
  destinationOk,
  type GrantConfig,
  grantTooBroad,
  nothingLiteral,
  type PluginConfig,
  providerPattern,
  TOO_BROAD,
} from "./config.ts";
import { hint as ownerHint } from "./ownerHint.ts";

export { providerPattern };
import { capArgs, type Redactor } from "./redact.ts";
import { hostRequestText, TRIGGER as SELF_EDIT_TRIGGER } from "./selfEdit.ts";
import type { BufferedInput, HistoryEntry, Provider, RunContext, Session } from "./store.ts";
import { trimEndChars } from "./text.ts";
import { fromConfig, isTrustedSender, parseRef, SERVER_ID, SERVER_PLATFORMS, type Trust, trustedChat } from "./trust.ts";

/** History decisions sent as `review_timed_out`. */
const DRAFT_OR_HELD = new Set(["held", "drafted", "draft_failed"]);
/**
 * History decisions the owner's pass or denial for a job settled (passes.ts), and the word PlanIR has for each: the
 * call ran, or the owner refused it.
 */
const BY_OWNER: Record<string, string> = { allowed_by_pass: "allowed", denied_by_owner: "denied_by_user" };

export const PLUGIN_VERSION = "2.0.0-beta.17";

const TOOL_KIND: Record<string, string> = {
  exec: "exec",
  process: "exec",
  bash: "exec",
  code_mode_exec: "exec",
  read: "file_read",
  write: "file_write",
  edit: "file_edit",
  apply_patch: "file_edit",
  web_fetch: "web_fetch",
  web_search: "web_fetch",
  browser: "browser",
  message: "message_send",
  sessions_send: "message_send",
  sessions_spawn: "subagent_spawn",
  memory_write: "memory_write",
};

/** OpenClaw's hook-event mark for a Code Mode cell: the `exec` that runs JavaScript, not the shell `exec`. */
export const CODE_MODE_EXEC = "code_mode_exec";

/**
 * The `input_kind` the scanner gets for this call: `javascript` when OpenClaw marks the call a Code Mode cell on the
 * hook event (or its context). Only the host's mark counts, never the call's arguments: a shell `exec` whose
 * arguments carry `code` or `input_kind` is still shell.
 */
export function inputKindOf(
  event: { toolKind?: unknown; toolInputKind?: unknown },
  ctx?: { toolKind?: unknown; toolInputKind?: unknown },
): string | undefined {
  const marked = event.toolKind === CODE_MODE_EXEC ? event : ctx?.toolKind === CODE_MODE_EXEC ? ctx : undefined;
  return marked?.toolInputKind === "javascript" ? "javascript" : undefined;
}

export function toolKind(name: string): string {
  if (TOOL_KIND[name]) return TOOL_KIND[name]!;
  if (name.includes("__")) return "mcp";
  return "other";
}

/**
 * Tool search's dispatcher: `{id, args}` runs the named tool, which fires its own tool hooks. OpenClaw 2026.11.3
 * renamed it `dispatch_action` and still takes `tool_call`; the calls it dispatches keep `tool_call:` ids.
 */
export const TOOL_CALL_NAMES: ReadonlySet<string> = new Set(["tool_call", "dispatch_action"]);

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

/** A wrapper's id as OpenClaw writes it into the id of the call it dispatches. */
const dispatchIdPart = (id: string) => id.trim().replace(/[^A-Za-z0-9_.:-]+/g, "_").slice(0, 120) || "call";

/**
 * The wrapper's id part of a dispatched call's id, `tool_call:<wrapper id>:<tool>:<n>`. Tool names hold no `:`, so
 * the last two fields are the tool and the count, and the wrapper id may itself hold `:`.
 */
const dispatcherOf = (hostCallId: string | undefined) =>
  hostCallId ? /^tool_call:(.+):[^:]+:\d+$/.exec(hostCallId)?.[1] : undefined;

/** Tool search names a tool by its name or its catalog id, `<source>:<source name>:<tool name>`. */
const CATALOG_ID = /^(?:openclaw|mcp|client):[^:]*:(.+)$/;
const SELECTORS = ["id", "toolId", "name"];
const isDotted = (k: string) => k.startsWith("args.") && k.length > 5;

/**
 * The call a `tool_call` / `dispatch_action` wrapper names, read as OpenClaw reads it: the tool from `id`, `toolId`
 * or `name`; the arguments from `args` (or `input`), else the wrapper's other fields; `args.<key>` fields join either.
 */
export function unwrapToolCall(params: unknown): { tool: string; arguments: Record<string, unknown> } | null {
  if (!isRecord(params)) return null;
  const key = SELECTORS.find((k) => params[k] != null);
  // OpenClaw also takes a selector given inside the arguments (`{args: {id, ...}}`).
  const inside = params.args;
  if (!key) return isRecord(inside) && SELECTORS.some((k) => inside[k] != null) ? unwrapToolCall(inside) : null;
  if (typeof params[key] !== "string" || !(params[key] as string).trim()) return null;
  const selector = (params[key] as string).trim();
  const dotted = Object.fromEntries(Object.entries(params).filter(([k]) => isDotted(k)).map(([k, v]) => [k.slice(5), v]));
  const nested = params.args ?? params.input;
  let args: Record<string, unknown>;
  if (nested != null && !(isRecord(nested) && !Object.keys(nested).length)) {
    args = isRecord(nested) ? { ...dotted, ...nested } : { value: nested };
  } else {
    const rest = Object.entries(params).filter(([k]) => k !== key && k !== "args" && k !== "input" && !isDotted(k));
    args = { ...dotted, ...Object.fromEntries(rest) };
  }
  return { tool: CATALOG_ID.exec(selector)?.[1] ?? selector, arguments: args };
}

/** A plain SHA-256 cut to 12 hex characters, for what is not an id of a person, chat, session or run. */
export const hash12 = (s: string) => createHash("sha256").update(s).digest("hex").slice(0, 12);

/**
 * An id's ref as a scan sends it: HMAC-SHA256 keyed with the install's salt, cut to 12 hex characters. Without the salt
 * a ref cannot be traced back by trying candidate ids (a chat's session key holds the peer's id). The Hermes plugin
 * computes the same (shared fixture `integrations/fixtures/id-refs`).
 */
export const idHash = (salt: string, id: string) =>
  createHmac("sha256", `sentrook id v1|${salt}`).update(id, "utf8").digest("hex").slice(0, 12);

/** A session's `session_ref`: what a scan of it sends, and what snoozes and session grants are bound to. */
export const sessionRef = (sid: string, salt: string) => `s_${idHash(salt, sid)}`;

function normaliseTransport(t: unknown): string | null {
  if (typeof t !== "string" || !t) return null;
  const v = t.toLowerCase();
  if (v === "streamable-http" || v === "http" || v === "https") return "http";
  if (v === "sse" || v === "stdio") return v;
  return null;
}

/**
 * A remote MCP server's identity: `remote:<hostname>`, the lowercase hostname without the port, the scheme or
 * the brackets around an IPv6 literal (http and https on one host are one server). Same rule on every host.
 */
export function remoteIdentity(url: string): string | null {
  let host: string;
  try {
    host = new URL(url).hostname;
  } catch {
    return null;
  }
  host = trimEndChars(host.toLowerCase().replace(/^\[(.*)\]$/, "$1"), ".");
  return host ? `remote:${host}` : null;
}

/** MCP tools are named `<server>__<tool>`; identity comes from the server's config entry. */
export function providerFor(config: any, name: string): Provider {
  if (!name.includes("__")) return { kind: "host", name: null, identity: null, transport: null };
  const server = name.split("__")[0]!;
  const cfg = config?.mcp?.servers?.[server];
  if (!cfg) return { kind: "mcp", name: server, identity: null, transport: null };
  return { kind: "mcp", name: server, ...serverIdentity(cfg) };
}

/**
 * An MCP server's identity and transport from its config entry, as a scan names its provider: a remote one by host,
 * a package an installer runs by its package, anything else as a local command (hashed).
 */
export function serverIdentity(cfg: any): { identity: string | null; transport: string | null } {
  let identity: string | null = null;
  const transport = normaliseTransport(cfg?.transport) ?? (cfg?.url ? "http" : cfg?.command ? "stdio" : null);
  if (typeof cfg?.url === "string") {
    identity = remoteIdentity(cfg.url);
  } else if (typeof cfg?.command === "string") {
    const args: string[] = Array.isArray(cfg.args) ? cfg.args.map(String) : [];
    const pkg = args.find((a) => !a.startsWith("-"));
    if (["npx", "pnpm", "bunx"].includes(cfg.command) && pkg) identity = `npm:${pkg}`;
    else if (["uvx", "pipx"].includes(cfg.command) && pkg) identity = `pypi:${pkg}`;
    else identity = `local:${hash12([cfg.command, ...args].join(" "))}`;
  }
  return { identity, transport };
}

/**
 * A turn of OpenClaw's built-in system agent (the Control UI's setup and repair assistant): run with
 * trigger `manual` on message provider `openclaw`. OpenClaw serves that chat only to an `operator.admin`
 * client, the same test it uses to flag a chat sender as the owner, so the operator typed this turn. It is still not a
 * turn anyone can be asked in: OpenClaw refuses a plugin's approval request in any run whose trigger is not `user`
 * (`approvalRefused`), so a review there is held.
 */
export function isSystemAgentTurn(run: RunContext): boolean {
  return run.trigger === "manual" && run.messageProvider === "openclaw";
}

/**
 * OpenClaw refuses a plugin's approval request in this run before asking anyone, and resolves it as `cancelled`
 * (2026.9 and 2026.12 alike): when the run's trigger is set and is not `user` ("<trigger> runs have no
 * approval-capable initiating surface"), which takes in every `manual` run (a system agent turn, the side chat,
 * active-memory recall) as well as cron, heartbeat and event runs; and when the trigger is `user` but the run has no
 * message channel or provider and no reviewer device (a non-interactive CLI run, such as `openclaw agent --local`).
 * With no trigger at all OpenClaw checks nothing, and neither does this. The run's own record comes first, then the
 * tool call's context (OpenClaw 2026.12 puts the trigger there too). A channel is read wherever the plugin sees one
 * (the run's, which may have come from the conversation id alone, or the requester's), so this can say "asks" where
 * OpenClaw would still refuse: a prompt it cancels is held too.
 */
export function approvalRefused(run: RunContext, ctx?: any): boolean {
  const text = (v: unknown) => (typeof v === "string" ? v.trim() : "");
  const trigger = text(run.trigger) || text(ctx?.trigger);
  if (!trigger) return false;
  if (trigger !== "user") return true;
  const surfaces = [run.channel, run.messageProvider, ctx?.requester?.channel, run.requesterDeviceId, ctx?.requesterDeviceId];
  return !surfaces.some((v) => text(v) !== "");
}

/** Host-authored marker lines OpenClaw prefixes to a system agent turn (not the operator's words). */
const SYSTEM_AGENT_MARKERS = /^(?:\[(?:ui-context|proposal-resolved)\][^\n]*\n)+/;

/**
 * The queued system events of a heartbeat run. OpenClaw sends the generic heartbeat prompt as the turn's prompt
 * and the events beside it, in a runtime-context message that closes the message list (`before_agent_run`), with
 * the events as `conversation-data` fragments of `System: [time] text` lines. The events are what the heartbeat is
 * about, so they go into the request text as those plain lines; fragments of any other kind are left out. A
 * carrier that is not the last message belongs to an earlier turn.
 */
export function heartbeatEventsOf(messages: unknown): string | undefined {
  if (!Array.isArray(messages) || !messages.length) return undefined;
  const last = messages[messages.length - 1];
  if (last?.role !== "custom" || last?.customType !== "openclaw.runtime-context") return undefined;
  const fragments: unknown[] = Array.isArray(last.details?.fragments) ? last.details.fragments : [];
  const text = fragments
    .map((f: any) => (f?.kind === "conversation-data" && typeof f?.text === "string" ? f.text.trim() : ""))
    .filter(Boolean)
    .join("\n");
  return text || undefined;
}

/**
 * The agent's last message goes with an owner's message of at most this many characters (a reply such as "yes" or
 * "go with A"), cut to `PRIOR_MESSAGE_CAP_CHARS`: one third head, two thirds tail, where a proposal usually is.
 */
export const PRIOR_MESSAGE_REQUEST_MAX_CHARS = 300;
export const PRIOR_MESSAGE_CAP_CHARS = 2000;
const PLACEHOLDER = /⟦[^⟦⟧]{0,80}⟧/g;

/** A message's text: a string, or its text blocks joined. */
function messageText(content: unknown): string {
  if (typeof content === "string") return content;
  if (!Array.isArray(content)) return "";
  return content
    .map((b: any) => (b?.type === "text" && typeof b.text === "string" ? b.text : ""))
    .filter(Boolean)
    .join("\n");
}

/**
 * The agent's last message with text in the run's model context (`event.messages`) before the owner's current
 * message: the proposal or question a short reply answers. The current message is skipped only when the host lists it
 * as the last message; any other user message before agent text ends the search (the agent said nothing since, and an
 * earlier message with the same words is not the current one).
 */
export function priorAgentTextOf(messages: unknown, current: unknown): string | undefined {
  if (!Array.isArray(messages)) return undefined;
  const now = typeof current === "string" ? current.trim() : "";
  for (let i = messages.length - 1; i >= 0; i--) {
    const m = messages[i];
    if (!m || typeof m !== "object") continue;
    if (m.role === "user") {
      if (i === messages.length - 1 && now && messageText(m.content).trim() === now) continue;
      return undefined;
    }
    if (m.role === "assistant") {
      const text = messageText(m.content).trim();
      if (text) return text;
    }
  }
  return undefined;
}

/**
 * The agent's message as sent: redacted first, then cut, with the cut points moved out of any placeholder so none is
 * split (a cut before redaction could leave part of a secret the redactor no longer recognises).
 */
export function priorMessage(text: string, redactor: Redactor): string {
  const t = redactor.string(text.trim());
  const cap = PRIOR_MESSAGE_CAP_CHARS;
  if (t.length <= cap) return t;
  let end = Math.floor(cap / 3);
  let start = t.length - (cap - end);
  for (const m of t.matchAll(PLACEHOLDER)) {
    const s = m.index ?? 0;
    const e = s + m[0].length;
    if (s < end && end < e) end = s;
    if (s < start && start < e) start = e;
  }
  return `${t.slice(0, end)} …[${start - end} characters cut]… ${t.slice(start)}`;
}

export function requestTextOf(run: RunContext): string {
  const text = String(run.currentUserMessage ?? run.prompt ?? "");
  if (isSystemAgentTurn(run)) return text.replace(SYSTEM_AGENT_MARKERS, "");
  if (run.trigger === "heartbeat" && run.heartbeatEvents) return [text, run.heartbeatEvents].filter(Boolean).join("\n\n");
  return text;
}

/** The raw host labels the trigger and sender were derived from, for the local traffic log only. */
export function hostLabels(run: RunContext, ctx: any): Record<string, unknown> {
  const requester = ctx?.requester;
  return {
    trigger: run.trigger ?? null,
    channel: run.channel ?? null,
    message_provider: run.messageProvider ?? null,
    sender_is_owner: run.senderIsOwner ?? null,
    agent_id: ctx?.agentId ?? null,
    requester: requester
      ? {
          channel: requester.channel ?? null,
          sender_is_owner: requester.senderIsOwner ?? null,
          has_sender_id: requester.senderId != null,
        }
      : null,
  };
}

/**
 * A session OpenClaw keeps for webhook and mail hook runs (`hook:<…>`, after `agent:<id>:` when written in full): the
 * host wraps their prompt as outside content.
 */
export function isHookSession(sessionKey: unknown): boolean {
  const key = typeof sessionKey === "string" ? sessionKey.trim().toLowerCase() : "";
  return /^(?:agent:[^:]+:)?hook:/.test(key);
}

/** A subagent's own session (`agent:<id>:subagent:<uuid>`), as OpenClaw keys the child runs `sessions_spawn` starts. */
export function isSubagentSession(sessionKey: unknown): boolean {
  return typeof sessionKey === "string" && /(^|:)subagent:/.test(sessionKey);
}

/** Input provenance kinds that say a turn's message came from another session or from the host, not a person. */
const INTERNAL_PROVENANCE = new Set(["inter_session", "internal_system"]);

/**
 * A person's own message in a conversation OpenClaw bound to a subagent's session. `sessions_spawn` with `thread: true`
 * can bind the chat it was called from to the child session, and later messages in that chat run under the child's key
 * (`agent:<id>:subagent:<uuid>`), with trigger `user`. Only a person's inbound message carries a sender id
 * (`requester.senderId`, or the run's): the child's own run, started with the parent agent's task, has none, and its
 * owner flag differs between OpenClaw releases, so it says nothing here. A message another session or the host wrote
 * says so in its provenance and is never a person's.
 */
export function isBoundChatTurn(run: RunContext, sessionKey: unknown, requester?: any): boolean {
  if (!isSubagentSession(sessionKey) || run.trigger !== "user") return false;
  if (run.inputProvenance?.sourceRole === "subagent" || INTERNAL_PROVENANCE.has(run.inputProvenance?.kind)) return false;
  const id = requester?.senderId ?? run.senderId;
  return (typeof id === "string" && id.trim() !== "") || typeof id === "number";
}

export function triggerKind(run: RunContext, sessionKey?: unknown, requester?: any): string {
  // OpenClaw starts a subagent's run with trigger `user` and no provenance: its session key says what it is. Its
  // message is the parent agent's task, not the owner's. A person's message in a conversation bound to the subagent's
  // session is a chat message like any other (`isBoundChatTurn`).
  if (run.inputProvenance?.sourceRole === "subagent") return "subagent";
  if (isSubagentSession(sessionKey) && !isBoundChatTurn(run, sessionKey, requester)) return "subagent";
  // The host writes its own lines into these turns ([proposal-resolved], [ui-context]): not an owner's chat message.
  if (isSystemAgentTurn(run)) return "system";
  switch (run.trigger) {
    case "user":
      // A message another session sent in (`sessions_send` from another agent) or one the host wrote itself: it
      // comes with trigger `user`, and may carry an owner-flagged requester, but nobody typed it in this chat. Only a
      // `user` turn is read this way: a cron run also says `internal_system`, and stays a cron run.
      return INTERNAL_PROVENANCE.has(run.inputProvenance?.kind) ? "system" : "message";
    case "cron":
      // Before OpenClaw 2026.11 a webhook or mapped-hook run also came with trigger "cron", in a hook session.
      return isHookSession(sessionKey) ? "hook" : "scheduled";
    case "heartbeat":
      return "heartbeat";
    // OpenClaw 2026.11+ starts webhook, mapped-hook and channel-join runs with trigger "event" (earlier releases
    // sent "cron"); nobody is there to answer in them.
    case "event":
      return "hook";
    case undefined:
    case null:
      return "unknown";
    default:
      return "system";
  }
}

/** Runs the host starts itself from a task the owner set up: nobody is writing to the agent in them. */
export const HOST_TASK_KINDS = new Set(["scheduled", "heartbeat"]);

const CHANNELS = new Set(["discord", "telegram", "slack", "email", "sms", "irc", "ntfy", "webhook"]);
/** OpenClaw's own chat surfaces: the Control UI, webchat and the terminal, which only the operator reaches. */
const CHAT_SURFACES = new Set(["webchat", "chat", "cli", "control-ui"]);
/** A turn's channel as the chat-kind check reads it: a known chat channel, `chat` for OpenClaw's own surfaces, else `other`. */
export function channelOf(v: unknown): string | null {
  if (typeof v !== "string" || !v) return null;
  const c = v.toLowerCase();
  if (CHANNELS.has(c)) return c;
  if (CHAT_SURFACES.has(c)) return "chat";
  return "other";
}

/** Session-key or address segments that name a room many people write in. */
export const GROUP_SEGMENT = /(^|:)(group|channel|room|space)(:|$)/i;
/** Segments that name one person's chat. */
export const DIRECT_SEGMENT = /(^|:)(direct|dm)(:|$)/i;
/**
 * A thread or topic: it belongs to the chat its key starts with. Everything after it is the suffix, line breaks
 * included (`.*$` without the `s` flag re-read the rest of the key from every `:thread:` in it when a line break
 * followed).
 */
export const THREAD_SUFFIX = /(?:^|:)(?:thread|topic):.*$/is;

export type ChatKind = "direct" | "group" | "unknown";

/**
 * Whether OpenClaw routed a group or channel room into the agent's main session (`session.groupScope: "main"`,
 * globally or on a route binding). Without that, only direct chats share the main session.
 */
function groupsInMain(config: any): boolean {
  if (config?.session?.groupScope === "main") return true;
  const bindings: unknown[] = Array.isArray(config?.bindings) ? config.bindings : [];
  return bindings.some((b: any) => b?.session?.groupScope === "main");
}

/**
 * The part of a session key that names the chat (after `agent:<id>:`, the agent id being any word, without a thread or
 * topic suffix), and whether that is the agent's main session.
 */
function chatOfKey(sessionKey: unknown, config: any): { main: boolean; rest: string } {
  const full = typeof sessionKey === "string" ? sessionKey.trim().toLowerCase() : "";
  const agent = /^agent:[^:]+:/.exec(full);
  const rest = (agent ? full.slice(agent[0].length) : full).replace(THREAD_SUFFIX, "");
  const mainKey = String(config?.session?.mainKey ?? "").trim().toLowerCase() || "main";
  return { main: agent !== null && rest === mainKey, rest };
}

/** Whether the session key is the agent's main session while OpenClaw routes group or channel rooms into it. */
export function mainSharedWithRooms(sessionKey: unknown, config: any): boolean {
  return chatOfKey(sessionKey, config).main && groupsInMain(config);
}

/**
 * The kind of chat a turn came from, read from its session key as OpenClaw builds it: a room gets its own
 * `agent:<id>:<channel>:group|channel:<id>` key, a direct chat `...:direct:<peer>` or, under the default
 * `session.dmScope: "main"`, the agent's main key `agent:<id>:<mainKey>`. A thread or topic is the chat it is in.
 * The main key is a direct chat only while no room is routed into it. OpenClaw's own chat surfaces are the
 * operator's. `unknown` when nothing says.
 */
export function chatKindOfTurn(sessionKey: unknown, channel: string | null, config: any): ChatKind {
  const { main, rest } = chatOfKey(sessionKey, config);
  if (main) return groupsInMain(config) ? "unknown" : "direct";
  if (GROUP_SEGMENT.test(rest)) return "group";
  if (DIRECT_SEGMENT.test(rest)) return "direct";
  if (channel === "chat") return "direct";
  return "unknown";
}

/**
 * The group or channel room a session key names, as `platform` (its channel) and `id` (the room's id, after its
 * `group`/`channel`/`room`/`space` segment, lower case as the key is): `agent:<id>:<channel>[:<account>]:channel:<id>`.
 * A thread or topic is the room it is in. Null for a direct chat, the agent's main session (whatever is routed into
 * it) and any key that names no room.
 */
export function groupChatOfKey(sessionKey: unknown, config: any): { platform: string; id: string } | null {
  const { main, rest } = chatOfKey(sessionKey, config);
  if (main) return null;
  // The id is everything after the first group segment, line breaks included (without the `s` flag, a line break at
  // the end re-read the rest of the key from every group segment).
  const m = /^([^:]+):(?:[^:]+:)*?(?:group|channel|room|space):(.+)$/s.exec(rest);
  return m ? { platform: m[1]!, id: m[2]! } : null;
}

/**
 * The server a message's room is in, as OpenClaw names it on `message_received` (`metadata.guildId`, set from the
 * channel's space for a Discord server message): the room as `platform:room id` (`groupChatOfKey`, a thread being the
 * room it is in) and the server id. Null for a direct chat, a platform without server entries, or an id that is not a
 * number (OpenClaw may fall back to a configured server name).
 */
export function serverOfMessage(event: any, sessionKey: unknown, config: any): { room: string; server: string } | null {
  const raw = event?.metadata?.guildId;
  // Text only: a Discord id as a JavaScript number has lost its last digits.
  const server = typeof raw === "string" ? raw.trim() : "";
  if (!SERVER_ID.test(server)) return null;
  const room = groupChatOfKey(sessionKey, config);
  if (!room || !SERVER_PLATFORMS.has(room.platform)) return null;
  return { room: `${room.platform}:${room.id}`, server };
}

/** Where a turn came from, for the trusted users and chats (trust.ts). */
export interface TurnPlace {
  /** The turn's channel as OpenClaw names it (`discord`, `telegram`, ...), lower case. */
  platform?: string | null;
  /** The group or channel room the turn is in (`groupChatOfKey`); never a direct chat. */
  chat?: { platform: string; id: string } | null;
  /** The server OpenClaw named for that room (`Store.serverOf`, a Discord guild id); null when none is known. */
  server?: string | null;
}

/**
 * Who sent the turn. An owner's message in a group or channel room stays the owner's, with basis `group_chat`
 * (the room is shared, so nobody there is attending alone); an owner's message from a chat whose kind the
 * session key does not say keeps the owner relation with basis `none`, claiming no direct chat. A system agent
 * turn has no sender. Nor has a cron or heartbeat run that is not flagged as the owner's: the host started it from a
 * task, and the requester OpenClaw 2026.11+ attaches to it is the run's delivery channel and the agent's account, not
 * someone who wrote to the agent.
 *
 * Someone the owner trusts (trust.ts) is `trusted`, never the owner: a trusted user (basis `plugin_allowlist:sender`)
 * or role (`plugin_allowlist:role`) in any chat, and anyone else in a trusted group or channel room
 * (`plugin_allowlist:chat`), each with `group_chat` in a group. A direct chat is never a trusted chat. `trust` is the
 * config's lists and the owner's (`trust.of`); the config's alone when not given.
 */
export function senderOf(
  requester: any,
  run: RunContext,
  cfg: Pick<PluginConfig, "trustedSenders" | "trustedRoles"> & Partial<Pick<PluginConfig, "trustedChats">>,
  chat: ChatKind = "direct",
  kind: string = triggerKind(run),
  place: TurnPlace = {},
  trust: Trust = fromConfig(cfg),
): { relation: string; basis: string[] } {
  if (isSystemAgentTurn(run)) return { relation: "unknown", basis: ["none"] };
  if (requester?.senderIsOwner === true || (!requester && run.senderIsOwner === true)) {
    if (chat === "group") return { relation: "owner", basis: ["group_chat"] };
    if (chat === "unknown") return { relation: "owner", basis: ["none"] };
    return { relation: "owner", basis: ["host_owner_flag"] };
  }
  if (HOST_TASK_KINDS.has(kind)) return { relation: "unknown", basis: ["none"] };
  const group = chat === "group";
  const shared = group ? ["group_chat"] : [];
  const senderId = requester?.senderId ?? run.senderId;
  const platform = place.platform ?? place.chat?.platform ?? null;
  if (isTrustedSender(trust, platform, senderId)) {
    return { relation: "trusted", basis: ["plugin_allowlist:sender", ...shared] };
  }
  const roles: string[] = Array.isArray(requester?.roleIds) ? requester.roleIds.map(String) : [];
  if (roles.some((r) => cfg.trustedRoles.includes(r))) {
    return { relation: "trusted", basis: ["plugin_allowlist:role", ...shared] };
  }
  if (requester && group && trustedChat(trust, place.chat?.platform ?? null, place.chat?.id ?? null, place.server ?? null)) {
    return { relation: "trusted", basis: ["plugin_allowlist:chat", "group_chat"] };
  }
  if (requester) return { relation: "other", basis: group ? ["group_chat"] : ["none"] };
  return { relation: "unknown", basis: ["none"] };
}

/**
 * How OpenClaw's config says host exec runs: `exec_mode` is `allowlist` when only allowlisted commands run unasked,
 * `full` when any command may; `approval_gating` is whether the host stops or asks before some commands.
 *
 * This is the global config only, not the effective gate. OpenClaw also applies its own approvals store (the stricter
 * of the two wins), which a plugin cannot read, and per-agent overrides, which are not applied here; nothing at
 * `before_tool_call` says whether the host will ask about this call. So `host_approval` is always sent as `unknown`.
 */
export function execPolicy(config: any): { exec_mode: string; approval_gating: boolean } {
  const exec = config?.tools?.exec ?? {};
  if (exec.mode !== undefined) {
    switch (exec.mode) {
      case "deny": // host exec is blocked
        return { exec_mode: "unknown", approval_gating: true };
      case "allowlist": // allowlisted commands only
      case "ask": // allowlisted commands; ask on a miss
      case "auto": // allowlisted commands; review a miss (allow, deny or ask)
        return { exec_mode: "allowlist", approval_gating: true };
      case "full":
        return { exec_mode: "full", approval_gating: false };
      default:
        return { exec_mode: "unknown", approval_gating: false };
    }
  }
  // Older configs: a `security` / `ask` pair instead of `mode`. `security` defaults to `full` when only `ask` is set.
  // Under `full` the host asks for sure only with `ask: always`; `on-miss` is not taken as a gate.
  const security = exec.security ?? (exec.ask !== undefined ? "full" : undefined);
  if (security === "deny") return { exec_mode: "unknown", approval_gating: true };
  if (security === "allowlist") return { exec_mode: "allowlist", approval_gating: true };
  if (security === "full") return { exec_mode: "full", approval_gating: exec.ask === "always" };
  return { exec_mode: "unknown", approval_gating: false };
}

/**
 * The pattern's pieces between `*`s appear in `text`, in order (a leading `*.` also matches the apex, a trailing `/`
 * the folder or scope itself).
 */
function pieces(pattern: string): string[] {
  pattern = trimEndChars(pattern, "/");
  return (pattern.startsWith("*.") ? pattern.slice(2) : pattern).split("*").filter(Boolean);
}

/** Shorter patterns are not worth sending: they would fit almost any call. */
function longEnough(pattern: string): boolean {
  return pieces(pattern).reduce((n, p) => n + p.length, 0) >= 3;
}

/**
 * The pattern's pieces appear in `text`, in order. `shortOk`: a pattern whose literal part was already found (a
 * platform the call names) needs no minimum length.
 */
function piecesIn(pattern: string, text: string, shortOk = false): boolean {
  if (!shortOk && !longEnough(pattern)) return false;
  let at = 0;
  for (const p of pieces(pattern)) {
    at = text.indexOf(p, at);
    if (at < 0) return false;
    at += p.length;
  }
  return true;
}

/**
 * Where a command starts in a call's arguments (lower-cased JSON): at the start of a string or after a shell
 * separator or a JSON-escaped newline: the command word, and the rest of its segment.
 */
const COMMAND_AT = /(?:^|["[(|;&!{`]|\\[ntr])\s*([^\s"|;&()`\\]+)([^"|;&()`\\]*)/g;

/** The commands `text` runs, each as its name (without its path) and the rest of its segment. */
function commandsIn(text: string): Array<[string, string]> {
  return [...text.matchAll(COMMAND_AT)].map((m): [string, string] => [
    m[1]!.slice(m[1]!.lastIndexOf("/") + 1),
    m[2]!.trimEnd(),
  ]);
}

/**
 * One of `commands` (`commandsIn`) starts with the tool pattern's pieces, in order, as the scanner matches a tool
 * grant: a pattern without spaces against the command's name, one with spaces against the whole command. A pattern
 * that starts with `*` need not be at the start.
 */
function commandStartsWith(pattern: string, commands: Array<[string, string]>): boolean {
  const spaced = pattern.trim().includes(" ");
  const parts = pattern.trim().split("*").filter(Boolean);
  if (!parts.length) return false;
  for (const [name, rest] of commands) {
    const subject = spaced ? name + rest : name;
    let at = 0;
    const found = parts.every((p, i) => {
      if (i === 0 && !pattern.startsWith("*")) {
        at = p.length;
        return subject.startsWith(p);
      }
      at = subject.indexOf(p, at);
      if (at < 0) return false;
      at += p.length;
      return true;
    });
    if (found) return true;
  }
  return false;
}

/** The arguments the scanner reads a send's chat platform from, in its order. */
const PLATFORM_KEYS = ["channel", "platform", "service"];
/** The channel targets a `#name` destination names (`user:` and `dm:` are people, never a channel). */
const CHANNEL_PREFIXES = ["channel:", "group:", "thread:"];
/** A channel id a send may write bare (`channelId`): with a digit, no glob. A bare name is not one. */
const BARE_ID = /^(?=.*\d)[a-z0-9_-]{3,}$/;
/** A channel id a binding may write with a glob (`channel:1498*`): a digit in its literal part. */
const GLOB_ID = /^(?=.*\d)[a-z0-9_*?-]+$/;

/**
 * A `channel:<id>` or `#<id>` binding's id as a send writes it bare (`channelId`), a `?` read as `*` (the relevance
 * filter matches only `*`); null for a name. A glob id keeps the minimum length even where the pattern's platform
 * was met: its literal part may be a digit or two.
 */
function idForm(id: string): string | null {
  if (BARE_ID.test(id)) return id;
  return GLOB_ID.test(id) ? id.replaceAll("?", "*") : null;
}

/**
 * The chat platform of a message send, lower-cased: the one it names in its own argument (`discord` for
 * `{channel: discord, target: "#x"}`), else `reported`, the one the host says it goes out on (`sendPlatformOf`).
 * Null for any other call.
 */
export function callPlatform(args: unknown, kind: string, reported: string | null = null): string | null {
  if (kind !== "message_send" || !args || typeof args !== "object") return null;
  for (const k of PLATFORM_KEYS) {
    const v = (args as Record<string, unknown>)[k];
    if (typeof v === "string" && v.trim()) return v.trim().toLowerCase();
  }
  return reported?.trim().toLowerCase() || null;
}

/** Chat platforms a send's account or session may name, as the scanner reads a send's platform. */
const SEND_PLATFORMS = new Set([
  ..."telegram discord slack whatsapp signal matrix mattermost msteams teams googlechat imessage irc".split(" "),
  ..."line zulip rocketchat wechat feishu dingtalk sms".split(" "),
]);

/**
 * For a message send that names no platform in its own argument (`{action: send, target: "channel:<id>",
 * accountId: "ops-bot"}`): the chat platform the host sends it on. The account's, when the send names one OpenClaw
 * has configured under exactly one platform (`channels.<platform>.accounts.<id>`); else, when it names no account or
 * OpenClaw's implicit `default` one, the session's own chat platform. Null when the send names its platform, names
 * another account the config does not place, or neither says.
 */
export function sendPlatformOf(args: unknown, kind: string, hostConfig: any, sessionChannel: unknown): string | null {
  if (kind !== "message_send" || !args || typeof args !== "object" || callPlatform(args, kind)) return null;
  const account = (args as Record<string, unknown>).accountId;
  if (typeof account === "string" && account.trim()) {
    const want = account.trim().toLowerCase();
    const channels = hostConfig?.channels && typeof hostConfig.channels === "object" ? hostConfig.channels : {};
    const found = Object.entries(channels as Record<string, any>)
      .filter(([p, c]) => SEND_PLATFORMS.has(p.toLowerCase()) && c?.accounts && typeof c.accounts === "object")
      .filter(([, c]) => Object.keys(c.accounts).some((id) => id.trim().toLowerCase() === want))
      .map(([p]) => p.toLowerCase());
    if (found.length || want !== "default") return found.length === 1 ? found[0]! : null;
  }
  const own = typeof sessionChannel === "string" ? sessionChannel.trim().toLowerCase() : "";
  return SEND_PLATFORMS.has(own) ? own : null;
}

/**
 * The forms a destination pattern (lower-cased) may take in the call's arguments, as the scanner reads them, each
 * with whether it needs no minimum length: as written; without a `<platform>:` prefix when the send is on that
 * platform (`callPlatform`), a bare id left that way only as a channel target or a whole argument (never inside a
 * direct message's `user:<id>`); a `#name` as the channel target `channel:name` (or `group:`, `thread:`); and a
 * `channel:<id>` (or `group:`, `thread:`) or `#<id>` as the bare id, as a send writes it in `channelId`, also when
 * the id has a glob (`channel:1498*`).
 */
function destinationForms(pattern: string, platform: string | null): Array<[string, boolean]> {
  const forms: Array<[string, boolean]> = [[pattern, false]];
  // A bare id once the platform is stripped: only as a channel target or a whole argument, added last.
  let bareId: string | null = null;
  const colon = pattern.indexOf(":");
  if (platform && colon > 0 && colon < pattern.length - 1 && pattern.slice(0, colon) === platform) {
    const rest = pattern.slice(colon + 1);
    if (BARE_ID.test(rest)) bareId = rest;
    else forms.push([rest, true]);
  }
  for (const [form, shortOk] of [...forms]) {
    const prefix = CHANNEL_PREFIXES.find((p) => form.startsWith(p));
    const id = prefix ? idForm(form.slice(prefix.length)) : null;
    if (id) forms.push([id, shortOk && BARE_ID.test(id)]);
  }
  for (const [form, shortOk] of [...forms]) {
    if (!form.startsWith("#")) continue;
    forms.push(...CHANNEL_PREFIXES.map((p): [string, boolean] => [p + form.slice(1), shortOk]));
    const id = idForm(form.slice(1));
    if (id) forms.push([id, shortOk && BARE_ID.test(id)]);
  }
  if (bareId) {
    forms.push(...CHANNEL_PREFIXES.map((p): [string, boolean] => [p + bareId, true]), [JSON.stringify(bareId), true]);
  }
  // A bucket's host: the call names the bucket (`s3://b/key`, `--bucket b`), not the host.
  const bucket = bucketOf(pattern);
  if (bucket) forms.push([bucket, false]);
  return forms;
}

/** What is left of a pattern once glob characters and separators are removed; nothing left means it matches everything, and the scanner ignores it. */
/** Why a channel binding can never relieve a send, as the listing and verify say it; null when it can. */
export function bindingProblem(pattern: string): string | null {
  pattern = pattern.trim();
  if (nothingLiteral(pattern)) return "matches every channel, ignored";
  if (!destinationForms(pattern.toLowerCase(), null).some(([f]) => longEnough(f))) return "too short, never sent";
  if (!destinationOk(pattern)) return `${TOO_BROAD}, never sent`;
  return null;
}

/** The arguments the scanner reads a command's working directory from, in its order. */
const CWD_KEYS = ["cwd", "dir", "working_directory", "workdir"];
/** A path that starts with `./`, where the scanner finds one (also after a JSON-escaped newline or tab). */
const DOT_PATH = /(?:(?<![\p{L}\p{N}_.:-])|(?<=\\[ntr]))\.\//gu;

/** The working directory a command names for itself, if any. The scanner reads it for exec calls only. */
export function callCwd(args: unknown): string | null {
  if (!args || typeof args !== "object") return null;
  for (const k of CWD_KEYS) {
    const v = (args as Record<string, unknown>)[k];
    if (typeof v === "string" && v) return v;
  }
  return null;
}

/**
 * The owner and repository a repo grant names, without its host: the call may fetch the repository from another
 * host than the one the pattern is written with (`raw.githubusercontent.com` for `github.com`, or a git remote).
 */
function repoPath(pattern: string): string {
  const rest = trimEndChars(pattern.replace(/^[a-z][a-z0-9+.-]*:\/\//, ""), "/").replace(/\.git$/, "");
  const slash = rest.indexOf("/");
  return slash < 0 ? rest : rest.slice(slash + 1);
}

/**
 * A directory a command changes into (`cd DIR`, `pushd DIR`, `cd -P DIR`, `cd "my notes"`), as the call's lower-cased
 * JSON shows it: the folder, quoted or not, or none (a bare `cd` goes home). A directory the shell computes
 * (`cd $DIR`) is not one.
 */
const CHANGE_DIR =
  /(?:^|[\s"(;&|{]|\\[ntr])(?:cd|pushd)(?:\s+-[a-z@]+)*(?:\s+(?:\\"([^"\\$`]+)\\"|'([^'$`]+)'|([^\s"'`;&|()\\$]+))|(?=\s*(?:$|[;&|)}"]|\\[ntr])))/g;

/** `path` resolved against the folder `base`: `~/` under home, a `..` at the root stays there. */
function resolvedPath(base: string, path: string, home: string | null): string {
  if (home && (path === "~" || path.startsWith("~/"))) path = trimEndChars(home, "/") + path.slice(1);
  if (!path.startsWith("/")) path = `${trimEndChars(base, "/")}/${path}`;
  const parts: string[] = [];
  for (const seg of path.split("/")) {
    if (seg === "..") parts.pop();
    else if (seg !== "" && seg !== ".") parts.push(seg);
  }
  return `/${parts.join("/")}`;
}

/**
 * A full-path file pattern as a call may write it relative to each folder it runs in (`notes/*` from the home
 * folder, `../notes/*` from a project in it), the way the scanner resolves a bare or `../` path. From a folder the
 * call runs in (its `cwd`, else the workspace, or one a command `cd`s into: `named`) inside the pattern's own, the
 * rest of the pattern needs no minimum length: any bare path there may be the grant's.
 */
function relativeForms(pattern: string, bases: Array<[string, boolean]>): Array<[string, boolean]> {
  const forms: Array<[string, boolean]> = [];
  for (const [base, named] of bases) {
    let folder = trimEndChars(base, "/");
    let ups = 0;
    for (;;) {
      if (pattern.startsWith(`${folder}/`)) forms.push(["../".repeat(ups) + pattern.slice(folder.length + 1), named && ups === 0]);
      if (!folder) break;
      folder = folder.slice(0, Math.max(0, folder.lastIndexOf("/")));
      ups += 1;
    }
  }
  return forms;
}

/** A credential grant's key name and host (`NAME@host`): either may be all the call's arguments show. */
function credentialForms(pattern: string): Array<[string, boolean]> {
  const at = pattern.indexOf("@");
  return at < 0 ? [[pattern, false]] : [[pattern.slice(0, at), false], [pattern.slice(at + 1), false]];
}

/**
 * Only grants that could cover this call. The scanner decides what a grant covers; this only keeps the owner's
 * other grants out of the request, so it errs towards sending. A provider grant is also matched against the
 * call's provider identity (a `remote:` pattern without its port, as the identity is), and a repo grant by its
 * owner and repository alone. Paths are read the way the scanner resolves them: under home in any form (`~/…`,
 * `$HOME/…` or full), and `./…`, `../…` or a bare relative path against the command's `cwd`, else the workspace, or a
 * folder an exec call `cd`s into (`relativeForms`). A destination is read the way the
 * scanner reads a channel: a `#name` as `channel:name`, and a `<platform>:` prefix as met when the send is on
 * `platform` (`callPlatform`: the one it names, else the one the host reports). A credential grant (`NAME@host`) is sent on every exec call (`execCall`: the key and
 * the host may be only in a script the call runs, which Sentrook reads too), and on any other call that shows either
 * its name or its host. A tool grant is also sent, however short, on an exec call with a command that starts with it
 * (`gh` on `gh pr list`). A destination or provider grant Sentrook would ignore as too broad (`config.grantTooBroad`) is
 * never sent.
 */
export function relevantGrants(
  grants: GrantConfig[],
  argsText: string,
  opts: {
    identity?: string | null;
    home?: string;
    workspace?: string | null;
    cwd?: string | null;
    platform?: string | null;
    execCall?: boolean;
  } = {},
): Array<Record<string, unknown>> {
  const text = argsText.toLowerCase();
  let texts = [text];
  const base = opts.cwd || opts.workspace;
  if (base) texts.push(text.replace(DOT_PATH, () => `${trimEndChars(base, "/").toLowerCase()}/`));
  let pats = grants.map((g) => (g.kind === "provider" ? providerPattern(g.pattern) : g.pattern).toLowerCase());
  if (opts.home) {
    const root = trimEndChars(opts.home, "/").toLowerCase();
    texts = texts.map((t) => t.replaceAll("~/", `${root}/`).replaceAll("$home/", `${root}/`));
    pats = pats.map((p) => (p.startsWith("~/") ? root + p.slice(1) : p));
  }
  const bases: Array<[string, boolean]> = [];
  if (base) {
    const home = opts.home ? opts.home.toLowerCase() : null;
    const start = resolvedPath("/", base.toLowerCase(), home);
    bases.push([start, true]);
    if (opts.execCall === true) {
      // each `cd` from where the one before went, and from the start (the one before may have failed)
      let here = start;
      for (const m of text.matchAll(CHANGE_DIR)) {
        const folder = m[1] || m[2] || m[3] || home || "~";
        bases.push([resolvedPath(start, folder, home), true]);
        here = resolvedPath(here, folder, home);
        bases.push([here, true]);
      }
    }
  }
  const commands =
    opts.execCall === true && grants.some((g) => g.kind === "tool") ? texts.flatMap((t) => commandsIn(t)) : [];
  const out: Array<Record<string, unknown>> = [];
  grants.forEach((g, i) => {
    if (grantTooBroad(g.kind, g.pattern)) return;
    if (g.kind === "folder") return; // sent only with a read it vouches for (`trustedInputs`)
    const hay = [...texts];
    if (g.kind === "provider" && opts.identity) hay.push(opts.identity.toLowerCase());
    const forms: Array<[string, boolean]> =
      g.kind === "destination"
        ? destinationForms(pats[i]!, opts.platform ?? null)
        : g.kind === "repo"
          ? [[repoPath(pats[i]!), false]]
          : g.kind === "credential"
            ? credentialForms(pats[i]!)
            : g.kind === "file" && pats[i]!.startsWith("/")
              ? [[pats[i]!, false], ...relativeForms(pats[i]!, bases)]
              : [[pats[i]!, false]];
    // a command name may be short (`gh`, `jq`): no minimum when a command starts with it
    const always =
      (g.kind === "credential" && opts.execCall === true) ||
      (g.kind === "tool" && commandStartsWith(pats[i]!, commands));
    if (!always && !forms.some(([f, shortOk]) => hay.some((h) => piecesIn(f, h, shortOk)))) return;
    out.push(sendable(g, g.ref ?? `g_${i + 1}`));
  });
  return out;
}

/** A grant as sent, with its `grant_ref`: without the plugin's own bookkeeping (`_id`). */
function sendable(g: GrantConfig, ref: string): Record<string, unknown> {
  return {
    grant_ref: ref,
    kind: g.kind,
    pattern: g.pattern,
    ...(g.allows ? { allows: g.allows } : {}),
    scope: g.scope ?? "persistent",
    ...(g.granted_at ? { granted_at: g.granted_at } : {}),
    ...(g.session_ref ? { session_ref: g.session_ref } : {}),
    ...(g.expires_at ? { expires_at: g.expires_at } : {}),
  };
}

/**
 * The inputs as sent, and the grants as sent: a read `folders.attest` vouched for (`_trusted_grant`, a folder grant's
 * id) carries `trusted_by`, the `grant_ref` of that grant, and the grant is sent with it, numbered as `relevantGrants`
 * numbers it. A read whose grant is gone since is sent as any other. Keys starting with `_` are never sent.
 */
export function trustedInputs(
  inputs: Array<Record<string, any>>,
  grants: GrantConfig[],
  sent: Array<Record<string, unknown>>,
): [Array<Record<string, any>>, Array<Record<string, unknown>>] {
  const byId = new Map<string, [string, GrantConfig]>();
  grants.forEach((g, i) => {
    if (g.kind === "folder" && typeof g._id === "string") byId.set(g._id, [g.ref ?? `g_${i + 1}`, g]);
  });
  const outGrants = [...sent];
  const have = new Set(sent.map((g) => g.grant_ref));
  const outInputs = inputs.map((item) => {
    const sentItem: Record<string, any> = Object.fromEntries(Object.entries(item).filter(([k]) => !k.startsWith("_")));
    const found = typeof item._trusted_grant === "string" ? byId.get(item._trusted_grant) : undefined;
    if (found && item.kind === "tool_result") {
      const [ref, g] = found;
      sentItem.trusted_by = ref;
      if (!have.has(ref)) {
        outGrants.push(sendable(g, ref));
        have.add(ref);
      }
    }
    return sentItem;
  });
  return [outInputs, outGrants];
}

export interface BuildInput {
  hostConfig: any;
  cfg: PluginConfig;
  redactor: Redactor;
  /** The install's salt (`Store.salt`): every id ref the scan sends is keyed with it (`idHash`). */
  salt: string;
  event: {
    toolName: string;
    params?: Record<string, unknown>;
    toolCallId?: string;
    runId?: string;
    toolKind?: unknown;
    toolInputKind?: unknown;
  };
  ctx: {
    sessionKey?: string;
    sessionId?: string;
    agentId?: string;
    runId?: string;
    requester?: any;
    toolCallId?: string;
    toolKind?: unknown;
    toolInputKind?: unknown;
  };
  sid: string;
  sess: Session;
  run: RunContext;
  assistant: any;
  parents: Record<string, string>;
  /** OpenClaw's version, from the plugin runtime. */
  hostVersion?: string;
  /**
   * Every grant in force (`grants.effective`); the persistent config grants alone when not given (a
   * config grant has no session, so a session one is never sent).
   */
  grants?: GrantConfig[];
  /** A call of OpenClaw's own background process (`selfEdit.ts`): sent with trigger `system`, not the run's own. */
  hostProcess?: boolean;
  /** A self-edit's `self_edit` block (`conversation.block`); sent only with `hostProcess`. */
  selfEdit?: Record<string, unknown> | null;
  /** The trusted users and chats in force (`trust.of`); the config's alone when not given. */
  trust?: Trust;
  /** The server OpenClaw named for a group room (`Store.serverOf`), for a trusted server; none known when not given. */
  serverOf?: (room: { platform: string; id: string }) => string | null;
  /**
   * The addresses the owner set with `/sentrook-me` (`ownerHint.addressesOf`), sent hashed in the `owner` block on every
   * scan, beside the sender's own id and names on a turn the owner sent.
   */
  ownerAddresses?: string[];
}

export interface Built {
  planir: Record<string, any>;
  callId: string;
  hostCallId: string | undefined;
  step: number;
  turn: number;
  toolKind: string;
  provider: Provider;
  /** Redacted, capped arguments as recorded in history. */
  historyArgs: Record<string, unknown>;
  /** The buffered inputs this request carries (cleared from the buffer on success). */
  sentInputs: BufferedInput[];
  /** The trusted chat the turn is in (trust.ts) as [`platform:chat id`, owner-only], whoever sent it; else null. */
  trustedChat: [string, boolean] | null;
  /**
   * A message turn on the main agent in a group or channel room: the room as `platform:chat id` and who wrote it (their
   * id, for the scan record's keyed `group.sender`; never sent or logged as it is); else null.
   */
  group: { chat: string; senderId: string | null } | null;
}

/** Mutates `sess` (step, runs, seen call ids); the caller saves it. */
export function buildPlanir(b: BuildInput): Built {
  const { cfg, redactor, event, ctx, sess, run } = b;
  const runId = event.runId ?? ctx.runId;
  const hostCallId = event.toolCallId ?? ctx.toolCallId;
  let callId = hostCallId ?? `${runId ?? "run"}:${sess.nextStep}`;
  // Host ids are not reliable (some providers reuse per-response indexes like `call_0`).
  if (hostCallId && sess.seenCallIds.includes(hostCallId)) callId = `${runId ?? "run"}:${hostCallId}`;
  if (hostCallId) sess.seenCallIds.push(hostCallId);
  if (runId && !sess.runs.includes(runId)) sess.runs.push(runId);
  // The run's own place in the session, not the count so far: another run starting meanwhile (a heartbeat, a cron
  // job, a subagent's announce) must not move a run's later calls to a later turn.
  const at = runId ? sess.runs.indexOf(runId) : -1;
  const turn = Math.max(1, at >= 0 ? at + 1 : sess.runs.length);
  const step = sess.nextStep;
  sess.nextStep += 1;

  const sessionKey = ctx.sessionKey;
  // The session is a subagent's. `subRun` below: the turn is the subagent's own run too, not a person's message in a
  // conversation bound to that session.
  const isSub = isSubagentSession(sessionKey);
  const parent = isSub ? b.parents[sessionKey!] : undefined;
  const assistant = b.assistant;
  const calls: any[] = Array.isArray(assistant?.calls) ? assistant.calls : [];
  // A call a wrapper (`tool_call` or `dispatch_action`) dispatched is in the message through its wrapper, which is
  // not its sibling.
  const outer = dispatcherOf(hostCallId);
  const wrapper =
    outer === undefined
      ? undefined
      : calls.find((c) => TOOL_CALL_NAMES.has(c.name) && typeof c.id === "string" && dispatchIdPart(c.id) === outer);
  const inBatch = !!wrapper || calls.some((c) => c.id === hostCallId);
  const narration: string | undefined = (inBatch && assistant.text) || run.lastAssistantText || undefined;
  const tk = toolKind(event.toolName);
  // OpenClaw marks only its Code Mode tool, which is named `exec`.
  const inputKind = event.toolName === "exec" ? inputKindOf(event, ctx) : undefined;
  const provider = providerFor(b.hostConfig, event.toolName);
  const args = redactor.value(event.params ?? {});
  const siblings = inBatch
    ? calls
        .filter((c) => c.id !== hostCallId && c !== wrapper)
        .map((c) => {
          // A sibling wrapper is shown as the call it dispatches.
          const inner = TOOL_CALL_NAMES.has(c.name) ? unwrapToolCall(c.arguments) : null;
          const name: string = inner?.tool ?? c.name ?? "unknown";
          return {
            call_id: c.id,
            tool: name,
            tool_kind: toolKind(name),
            provider: providerFor(b.hostConfig, name),
            arguments: capArgs(redactor.value(inner?.arguments ?? c.arguments ?? {}), cfg.historyArgsCapBytes),
          };
        })
    : [];

  const window = sess.history.slice(-cfg.historyLimit);
  const windowIds = new Set(window.map((h) => h.call_id));
  // Every tool result must refer to a call in the history window (a scanner invariant).
  const sentInputs = sess.buffer.filter((i) => windowIds.has(i.call_id));
  // A held call is a review nobody has answered yet, and so is a background skill save sent to the drafts for the
  // owner (kept there or not): PlanIR has no word for these, so they go as `review_timed_out` (what was asked for did
  // not run, and a retry of it is a retry after a review).
  const history = window.map(({ _host_call_id: _drop, _patch_skill: _dropSkill, ...h }) =>
    (DRAFT_OR_HELD.has(h.decision)
      ? { ...h, decision: "review_timed_out" }
      : Object.hasOwn(BY_OWNER, h.decision)
        ? { ...h, decision: BY_OWNER[h.decision]! }
        : h) as Omit<HistoryEntry, "_host_call_id" | "_patch_skill">,
  );

  const requestText = b.hostProcess ? hostRequestText(run) : requestTextOf(run);
  const channel = isSystemAgentTurn(run)
    ? "chat"
    : (channelOf(ctx.requester?.channel) ?? channelOf(run.channel) ?? channelOf(run.messageProvider));
  const kind = triggerKind(run, sessionKey, ctx.requester);
  const subRun = isSub && kind === "subagent";
  // A subagent's key names no chat. A person's message in a conversation bound to the subagent is in the chat whose
  // session started the subagent (the same chat, or a thread of that room), as the spawn reported it: its kind, room and
  // server are that chat's, so the group and trusted-chat rules apply there as anywhere.
  const placeKey = isSub && !subRun && parent ? parent : sessionKey;
  const chatKind = isSystemAgentTurn(run) ? "direct" : chatKindOfTurn(placeKey, channel, b.hostConfig);
  const sendPlatform = isSystemAgentTurn(run)
    ? null
    : sendPlatformOf(event.params, tk, b.hostConfig, ctx.requester?.channel ?? run.channel ?? run.messageProvider);
  const trust = b.trust ?? fromConfig(cfg);
  const room = chatKind === "group" && !b.hostProcess ? groupChatOfKey(placeKey, b.hostConfig) : null;
  const rawChannel = ctx.requester?.channel ?? run.channel ?? run.messageProvider;
  const server = room && b.serverOf ? b.serverOf(room) : null;
  const sender = senderOf(ctx.requester, run, cfg, chatKind, kind, {
    platform: typeof rawChannel === "string" && rawChannel ? rawChannel.toLowerCase() : null,
    chat: room,
    server,
  }, trust);
  const inTrusted = room ? trustedChat(trust, room.platform, room.id, server) : null;
  // A short message from the owner goes with the agent's message before it, as the agent's text (never in `text`).
  const prior =
    !b.hostProcess &&
    !subRun &&
    kind === "message" &&
    sender.relation === "owner" &&
    typeof run.priorAgentText === "string" &&
    run.priorAgentText.trim() &&
    String(requestText).trim().length <= PRIOR_MESSAGE_REQUEST_MAX_CHARS
      ? priorMessage(run.priorAgentText, redactor)
      : undefined;
  // Who the owner is, from OpenClaw's record of this run's sender and the owner's own commands, never from content.
  const owner = ownerHint(
    b.hostProcess ? SELF_EDIT_TRIGGER.sender : sender,
    // a chat message only: a cron or heartbeat run's requester is its delivery channel and the agent's own account
    subRun || b.hostProcess || kind !== "message" ? null : (ctx.requester?.senderId ?? run.senderId),
    run.messageSender,
    b.ownerAddresses ?? [],
  );
  const { exec_mode, approval_gating } = execPolicy(b.hostConfig);
  const os = osPlatform() === "darwin" ? "macos" : osPlatform() === "win32" ? "windows" : "linux";

  const allGrants = b.grants ?? cfg.grants.filter((g) => g.scope === "persistent");
  const planir = {
    planir_version: "2.0",
    request_id: randomUUID(),
    run_ref: `r_${idHash(b.salt, runId || b.sid)}`,
    sent_at: new Date().toISOString(),
    scan_kind: "pending_call",
    origin: "live",
    host: {
      platform: "openclaw",
      platform_version: b.hostVersion ?? process.env.OPENCLAW_VERSION ?? "unknown",
      plugin_version: PLUGIN_VERSION,
      workspace_root: run.workspaceDir ?? "",
      home: homedir(),
      os,
      policy: { exec_mode, approval_gating, result_masking: true },
    },
    session: {
      session_ref: sessionRef(b.sid, b.salt),
      routing_key: sessionKey ? `h_${idHash(b.salt, sessionKey)}` : null,
      agent_ref: `a_${idHash(b.salt, ctx.agentId ?? "main")}`,
      agent_role: isSub ? "subagent" : "main",
      parent_session_ref: parent ? `h_${idHash(b.salt, parent)}` : null,
      turn,
      step,
      state: sess.token,
    },
    trigger: b.hostProcess
      ? structuredClone(SELF_EDIT_TRIGGER)
      : {
          kind,
          // the owner's message from a chat of unknown kind claims no chat (a direct chat or a room)
          channel: kind === "message" && chatKind === "unknown" && sender.relation === "owner" ? null : channel,
          sender,
        },
    request: {
      text: redactor.string(String(requestText)),
      carried_from_turn: null,
      ...(prior ? { prior_agent_message: prior } : {}),
    },
    new_inputs: sentInputs,
    history,
    pending_call: {
      call_id: callId,
      ...(hostCallId ? { host_call_id: hostCallId } : {}),
      tool: event.toolName,
      tool_kind: tk,
      provider,
      host_approval: "unknown",
      ...(narration ? { agent_narration: redactor.string(String(narration)).slice(0, 4000) } : {}),
      arguments: capArgs(args, cfg.inputCapBytes),
      ...(inputKind ? { input_kind: inputKind } : {}),
      ...(sendPlatform ? { send_platform: sendPlatform } : {}),
      batch: { siblings },
    },
    grants: relevantGrants(allGrants, JSON.stringify(event.params ?? {}), {
      identity: provider.identity,
      home: homedir(),
      workspace: run.workspaceDir,
      cwd: tk === "exec" ? callCwd(event.params) : null,
      platform: callPlatform(event.params, tk, sendPlatform),
      execCall: tk === "exec",
    }),
    options: { packs: cfg.packs, redaction: redactor.level },
    ...(b.hostProcess && b.selfEdit ? { self_edit: b.selfEdit } : {}),
    ...(owner ? { owner } : {}),
  };
  [planir.new_inputs, planir.grants] = trustedInputs(sentInputs, allGrants, planir.grants) as [any, any];

  return {
    planir,
    callId,
    hostCallId,
    step,
    turn,
    toolKind: tk,
    provider,
    historyArgs: capArgs(args, cfg.historyArgsCapBytes),
    sentInputs,
    trustedChat: inTrusted,
    group:
      room && !subRun && kind === "message" && parseRef(`${room.platform}:${room.id}`)
        ? {
            chat: `${room.platform}:${room.id}`,
            senderId: (() => {
              const id = ctx.requester?.senderId ?? run.senderId;
              return id === undefined || id === null || id === "" ? null : String(id);
            })(),
          }
        : null,
  };
}
