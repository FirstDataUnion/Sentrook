/**
 * Setup window: for the first hour after a new install's first successful scan, the owner's own reviews are snoozed.
 *
 * A new owner often goes from install straight to a chat app where approval cards are not set up yet, so every review
 * there waits for an answer nobody can give, and the setup conversation that would fix it is made of reviewed calls.
 * The window lets that conversation through without turning protection off:
 * - It starts on the first successful scan in a mode that can block (`begin`), not at install: before sign-in nothing
 *   is scanned, so nothing would stop a block either, and in observe mode nothing asks. Once per install:
 *   `setup-window.json` in the state folder records it, so signing in again never starts another. An install that
 *   shows earlier use when it first scans (`usedBefore`: a scored call in a session, a scan in the traffic log,
 *   grants or bindings, an Always answer, the setup screen applied, a notice target) is an upgrade, not a new
 *   install: it gets no window.
 * - It is a snooze entry with scope `setup` in `snooze.json`, covering every session for `WINDOW_MS`, so status, the
 *   setup report and `snooze off` see it. It relaxes only what a snooze relaxes on the owner's own message turn: a
 *   review the scanner did not enforce, under the block line, is allowed and logged (`snoozed: true`,
 *   `snooze_scope: "setup"`). It never turns a block into a question: blocks, floors, enforced reviews, anyone else's
 *   turn, a channel whose senders anyone can claim to be, a `guardrail_tampering` floor, an action the session was
 *   already asked about with the strong warning, unattended runs, sub-agents and background saves are as without it.
 * - It ends at its expiry, with `snooze off` (`markOff`), or as soon as setup is complete (`complete`, `end`).
 *
 * The owner is told when it starts and when it ends, in a line added to the agent's next reply to them (`lineFor`):
 * in their direct chat with what it does and how to end it, or, at the end, what is still missing for the chat they
 * use, once each; in a room only that Sentrook is connected or that setup mode ended, once each and only until the
 * detailed line was shown. A window whose state cannot be read (`unknown`) shows nothing and marks nothing. The Hermes
 * plugin keeps the same file, rule and text.
 */

import { closeSync, existsSync, openSync, readdirSync, readFileSync, readSync, renameSync, writeFileSync, writeSync } from "node:fs";
import path from "node:path";
import { randomBytes } from "node:crypto";

import { readTime, type SnoozeFile, Store, withFileLock } from "./store.ts";

export const WINDOW_MS = 3600_000;
export const FILE = "setup-window.json";
/** Who set the window's snooze entry. */
export const SET_BY = { basis: ["setup_window"], platform: "", sender_ref: null };
/** At most this many snooze entries are kept, as a snooze command keeps them. */
const MAX_ENTRIES = 200;

/** `SENTROOK_SETUP_WINDOW=off` (or 0, false, no): a new install starts no setup window. */
export const ENV = "SENTROOK_SETUP_WINDOW";
export function enabled(env: Record<string, string | undefined>): boolean {
  return !["off", "0", "false", "no"].includes(String(env[ENV] ?? "").trim().toLowerCase());
}

export interface Marker {
  version: number;
  /** When the window started and when it expires (ISO); absent when the install was used before (`skipped`). */
  started_at?: string;
  expires_at?: string;
  skipped?: string;
  /** `observe`: a new install whose scans so far were in observe mode; the first scan that can block starts it. */
  waiting?: string;
  /** Set when it ended early: `complete` (setup was found complete) or `off` (the owner's `snooze off`). */
  ended_at?: string;
  end_reason?: string;
  /** The detailed line was shown in the owner's direct chat (`start_shown`, `end_shown`), or the short one in a room. */
  start_shown?: boolean;
  end_shown?: boolean;
  start_room_shown?: boolean;
  end_room_shown?: boolean;
}

export type Phase = "none" | "live" | "complete" | "expired" | "off" | "unknown";
export type Which = "start" | "start_room" | "end" | "end_room";

const iso = (d: Date) => `${d.toISOString().slice(0, 19)}Z`;
export const clock = (d: Date) => `${d.toISOString().slice(11, 16)} UTC`;

export function load(stateDir: string): Marker | null {
  try {
    const data = JSON.parse(readFileSync(path.join(stateDir, FILE), "utf8"));
    return data && typeof data === "object" && !Array.isArray(data) ? (data as Marker) : null;
  } catch {
    return null;
  }
}

function save(stateDir: string, m: Marker): void {
  const file = path.join(stateDir, FILE);
  const tmp = `${file}.${process.pid}.${randomBytes(4).toString("hex")}.tmp`;
  writeFileSync(tmp, JSON.stringify(m), { mode: 0o600 });
  renameSync(tmp, file);
}

/** Change the marker under its lock; nothing when there is none. */
function update(stateDir: string, fn: (m: Marker) => boolean): boolean {
  const file = path.join(stateDir, FILE);
  if (!existsSync(file)) return false;
  return withFileLock(file, () => {
    const m = load(stateDir);
    if (!m || !fn(m)) return false;
    save(stateDir, m);
    return true;
  });
}

/** How much of the traffic log `usedBefore` reads for a scan record. */
const LOG_READ_BYTES = 4 * 1024 * 1024;

/** A file's JSON: undefined when it is absent, null when it cannot be read. */
function readJson(file: string): any {
  if (!existsSync(file)) return undefined;
  try {
    return JSON.parse(readFileSync(file, "utf8"));
  } catch {
    return null;
  }
}

const listed = (v: unknown): boolean => Array.isArray(v) && v.length > 0;

/**
 * This install was used before this version first scanned: a session holds a scored call, the traffic log holds a
 * scored scan, or the owner set grants or bindings, an Always answer, the setup screen or a notice target. Sessions are
 * pruned after a week and the traffic log can be off, so each counts alone. A file that exists but cannot be read
 * counts too: it was not this install's first scan that wrote it.
 */
export function usedBefore(stateDir: string, opts: { trafficLog?: string | null } = {}): boolean {
  const dir = path.join(stateDir, "sessions");
  let names: string[] = [];
  try {
    names = readdirSync(dir).filter((n) => n.endsWith(".json"));
  } catch {
    // no sessions
  }
  for (const n of names) {
    const s = readJson(path.join(dir, n));
    if (Array.isArray(s?.history) && s.history.some((e: any) => typeof e?.risk === "number")) return true;
  }
  const grants = readJson(path.join(stateDir, "grants.json"));
  if (grants === null || listed(grants?.grants) || listed(grants?.bindings)) return true;
  const allows = readJson(path.join(stateDir, "always-allows.json"));
  if (allows === null || listed(allows?.allows)) return true;
  const kept = readJson(path.join(stateDir, "setup.json"));
  if (kept && (kept.applied_at || kept.last_apply)) return true;
  const notify = readJson(path.join(stateDir, "notify.json"));
  if (notify?.target) return true;
  if (opts.trafficLog) {
    // opened directly, not checked first: a missing or unreadable log says nothing
    try {
      const fd = openSync(opts.trafficLog, "r");
      try {
        const buf = Buffer.alloc(LOG_READ_BYTES);
        const n = readSync(fd, buf, 0, LOG_READ_BYTES, 0);
        for (const line of buf.subarray(0, n).toString("utf8").split("\n")) {
          if (!line.includes('"scan"')) continue;
          try {
            const rec = JSON.parse(line);
            // a scored scan: a failed one (not signed in yet, the service down) is no sign of earlier use
            if (rec?.kind === "scan" && typeof rec.response?.risk === "number") return true;
          } catch {
            // a torn line says nothing
          }
        }
      } finally {
        closeSync(fd);
      }
    } catch {
      // an unreadable log says nothing
    }
  }
  return false;
}

/** The window's live snooze entry's expiry, or null. */
export function until(data: SnoozeFile | null, now: Date): Date | null {
  let out: Date | null = null;
  for (const e of data?.snoozes ?? []) {
    if (!e || typeof e !== "object" || (e as any).scope !== "setup") continue;
    const at = readTime((e as any).expires_at);
    if (at && at.getTime() > now.getTime() && at.getTime() <= now.getTime() + WINDOW_MS && (!out || at > out)) out = at;
  }
  return out;
}

const started = (now: Date, ends: Date): Marker => ({
  version: 1,
  started_at: iso(now),
  expires_at: iso(ends),
  start_shown: false,
  end_shown: false,
  start_room_shown: false,
  end_room_shown: false,
});

/**
 * On a successful scan: start the window if this install never had one. Returns its expiry when it started now.
 * The first scan decides, once, whether this is a new install (`usedBefore`); in observe mode (`opts.observe`) a new
 * install only waits for its first scan that can block. The marker is created exclusively, and a waiting one changed
 * under its lock, so of two processes scanning at once only one starts it.
 */
export function begin(stateDir: string, now: Date, opts: { observe?: boolean; trafficLog?: string | null } = {}): Date | null {
  const file = path.join(stateDir, FILE);
  const ends = new Date(now.getTime() + WINDOW_MS);
  // A marker that is there already: only a new install waiting out observe mode can still start.
  const claimWaiting = (): Date | null => {
    if (opts.observe || load(stateDir)?.waiting !== "observe") return null;
    const claimed = update(stateDir, (m) => {
      if (m.waiting !== "observe" || m.started_at) return false;
      delete m.waiting;
      Object.assign(m, started(now, ends));
      return true;
    });
    return claimed ? addEntry(stateDir, now, ends) : null;
  };
  if (load(stateDir) !== null) return claimWaiting();
  const earlier = usedBefore(stateDir, opts);
  const marker: Marker = earlier
    ? { version: 1, skipped: "used_before" }
    : opts.observe
      ? { version: 1, waiting: "observe" }
      : started(now, ends);
  let fd: number;
  try {
    fd = openSync(file, "wx", 0o600);
  } catch (err) {
    // there already (another process, or one this process could not read): it decides, not this scan
    return (err as NodeJS.ErrnoException)?.code === "EEXIST" ? claimWaiting() : null;
  }
  try {
    writeSync(fd, JSON.stringify(marker));
  } finally {
    closeSync(fd);
  }
  return marker.started_at ? addEntry(stateDir, now, ends) : null;
}

/** The window's snooze entry, which is what relaxes the owner's reviews. */
function addEntry(stateDir: string, now: Date, ends: Date): Date {
  const store = new Store(stateDir);
  withFileLock(path.join(stateDir, "snooze.json"), () => {
    const data = store.loadSnooze();
    if (data === null) return;
    const entry = { scope: "setup", set_at: iso(now), expires_at: iso(ends), set_by: SET_BY };
    data.snoozes = [...data.snoozes.filter((e: any) => e?.scope !== "setup"), entry].slice(-MAX_ENTRIES);
    store.saveSnooze(data);
  });
  return ends;
}

/**
 * Where the window stands: never started, on, or ended (setup complete, turned off with `snooze off`, or expired).
 * `unknown`: before its expiry the entry cannot be read or is gone with no reason recorded, so it does not relax
 * anything, but nothing about it is told or marked either.
 */
export function phase(m: Marker | null, data: SnoozeFile | null, now: Date): Phase {
  if (!m || !m.started_at) return "none";
  if (m.end_reason === "complete") return "complete";
  if (m.end_reason === "off") return "off";
  if (until(data, now)) return "live";
  const ends = readTime(m.expires_at);
  return ends && now.getTime() < ends.getTime() ? "unknown" : "expired";
}

/** The parts of the setup report that end the window once they all hold. */
export interface SetupState {
  scan_ok: boolean;
  credentials_missing: string[];
  mode: string;
  notice: { target: string | null };
  approval_routes?: Array<{ app?: string; ok: boolean | null }> | null;
}

/**
 * Setup is complete: signed in with valid scan settings, not in observe mode, a notice target set, and approval cards
 * known to reach the owner in every chat app on (one Sentrook cannot check keeps the window to its hour).
 * `noApprover`: a route where nobody is expected to approve, left out. OpenClaw's report lists chat apps only, so
 * the plugin passes none; the Hermes plugin leaves out its webhooks, API server and unattended runs.
 */
export function complete(s: SetupState, noApprover: (app: string) => boolean = () => false): boolean {
  return (
    s.scan_ok &&
    s.credentials_missing.length === 0 &&
    s.mode !== "observe" &&
    !!s.notice.target &&
    Array.isArray(s.approval_routes) &&
    s.approval_routes.every((r) => r.ok === true || noApprover(String(r.app ?? "")))
  );
}

/** End a live window because setup is complete: its snooze entry goes and the marker says why. */
export function end(stateDir: string, now: Date): boolean {
  const store = new Store(stateDir);
  let ended = false;
  withFileLock(path.join(stateDir, "snooze.json"), () => {
    const data = store.loadSnooze();
    if (data === null || !until(data, now)) return;
    data.snoozes = data.snoozes.filter((e: any) => e?.scope !== "setup");
    store.saveSnooze(data);
    ended = true;
  });
  if (!ended) return false;
  update(stateDir, (m) => {
    m.ended_at = iso(now);
    m.end_reason = "complete";
    return true;
  });
  return true;
}

/** `snooze off` ended the window's entry: it ended because the owner said so, and they were told there. */
export function markOff(stateDir: string, now: Date): void {
  update(stateDir, (m) => {
    if (!m.started_at || m.end_reason) return false;
    m.ended_at = iso(now);
    m.end_reason = "off";
    return true;
  });
}

/** Record that a line was shown. */
export function markShown(stateDir: string, which: Which): void {
  update(stateDir, (m) => {
    const key = `${which}_shown` as const;
    if (m[key]) return false;
    m[key] = true;
    return true;
  });
}

/** A line may be due in some chat: the window is on and its detailed start line was not shown, or it ended unshown. */
export function due(m: Marker | null, data: SnoozeFile | null, now: Date): boolean {
  const p = phase(m, data, now);
  if (p === "live") return !m!.start_shown;
  return (p === "complete" || p === "expired") && !m!.end_shown;
}

/** What the end line says is still missing for the chat in use. */
export interface Gaps {
  /** The chat app the owner is using, and whether approval cards reach them there (with what they run if not). */
  route?: { app: string; ok: boolean | null; text: string } | null;
  noticeMissing?: boolean;
  /** How the owner types a subcommand, e.g. `/sentrook-notify`. */
  cmd: (sub: string) => string;
}

/**
 * The line to add to the owner's reply now, and which one it is; null when there is none. `direct`: the owner's
 * own direct chat (details); otherwise a room or a chat the plugin cannot tell, where the line says no more than that
 * Sentrook is connected or that setup mode ended.
 */
export function lineFor(
  m: Marker | null,
  data: SnoozeFile | null,
  now: Date,
  direct: boolean,
  gaps: Gaps,
): { which: Which; text: string } | null {
  if (!m || !due(m, data, now)) return null;
  const p = phase(m, data, now);
  if (p === "live") {
    if (!direct && m.start_room_shown) return null;
    const ends = until(data, now)!;
    return {
      which: direct ? "start" : "start_room",
      text: direct
        ? `Sentrook is connected. Setup mode until ${clock(ends)}: actions you ask for that would need your ` +
          `approval are allowed and logged; blocks still stop. End it now: ${gaps.cmd("snooze")} off.`
        : "Sentrook is connected.",
    };
  }
  if (!direct) return m.end_room_shown ? null : { which: "end_room", text: "Sentrook setup mode has ended." };
  const parts = [
    p === "complete"
      ? "Setup mode ended: setup is complete, so actions that need your approval ask you again."
      : "Setup mode ended: actions that need your approval ask you again.",
  ];
  if (gaps.route && gaps.route.ok === false) {
    parts.push(`Approval cards do not reach you in ${gaps.route.app} yet: ${gaps.route.text}`);
  }
  if (gaps.noticeMissing) parts.push(`No notice target is set: send ${gaps.cmd("notify")} here in this chat.`);
  return { which: "end", text: parts.join(" ") };
}

/** `status` and the setup report: the window while it is on, or null. */
export function statusText(data: SnoozeFile | null, now: Date): string | null {
  const ends = until(data, now);
  return ends ? `on until ${ends.toISOString().slice(0, 16).replace("T", " ")} UTC` : null;
}

// ---- telling the owner ---------------------------------------------------------------------------------------------

/** How long after the owner's turn a reply still counts as the reply to it. */
export const TURN_MS = 15 * 60_000;

/** The owner's latest turn in a chat, as far as finding the reply to it needs. */
export interface OwnerTurn {
  sessionKey: string;
  channel: string;
  /** The chat's id: the room or direct peer the session key names, else the sender (a direct chat on the main key). */
  peer: string | null;
  /** The session key is the agent's main one, which other people's direct chats can share. */
  shared: boolean;
  /** The owner's own direct chat (the line may give detail). */
  direct: boolean;
  at: number;
}

const lastPart = (x: unknown): string => String(x ?? "").trim().toLowerCase().split(":").pop() ?? "";

/**
 * The platform of an agent run's turn (`telegram`, `discord`, …). At `before_agent_run` OpenClaw puts the platform in
 * `messageProvider` / `channel` and the chat's id in `channelId` (the owner's id in a direct chat routed to the main
 * session, the group's id in a room), so `channelId` is read last; at `message_sending` it is the platform.
 */
export function turnPlatform(ctx: any): string | null {
  for (const v of [ctx?.messageProvider, ctx?.channel, ctx?.channelId]) {
    if (typeof v === "string" && v.trim()) return v.trim();
  }
  return null;
}

/**
 * The owner's turn from a run's context: its session key, channel and what the key says about the chat (`kind`, as
 * `chatKindOfTurn` reads it; `room`, the room id when the key names one).
 */
export function ownerTurnOf(
  ctx: any,
  senderId: unknown,
  kind: string,
  room: string | null,
  now: number,
): OwnerTurn | null {
  const sessionKey = typeof ctx?.sessionKey === "string" ? ctx.sessionKey : "";
  const channel = (turnPlatform(ctx) ?? "").toLowerCase();
  if (!sessionKey) return null;
  const direct = /(^|:)(direct|dm):([^:]+)/i.exec(sessionKey);
  // At before_agent_run `channelId` is the chat's own id when it is not the platform: a reply goes to that id (on
  // Discord a direct chat's id is not the owner's user id), so it names the chat before the sender does.
  const chatId = typeof ctx?.channelId === "string" && ctx.channelId.trim().toLowerCase() !== channel ? lastPart(ctx.channelId) : "";
  const peer = room ? room.toLowerCase() : direct ? direct[3]!.toLowerCase() : chatId || lastPart(senderId) || null;
  return { sessionKey, channel, peer, shared: !room && !direct, direct: kind === "direct", at: now };
}

/**
 * The message OpenClaw is about to send (`message_sending`) answers the owner's turn: within `TURN_MS`, on the same
 * channel, to the same chat (its conversation id or target names the turn's chat), or, when it names none, in the
 * same session unless that is the shared main session.
 */
export function answers(turn: OwnerTurn, ctx: any, event: any, now: number): boolean {
  if (now - turn.at > TURN_MS) return false;
  const channel = String(ctx?.channelId ?? "").trim().toLowerCase();
  if (channel && turn.channel && channel !== turn.channel) return false;
  const conv = lastPart(ctx?.conversationId ?? event?.to);
  if (conv && turn.peer) return conv === turn.peer;
  return !turn.shared && ctx?.sessionKey === turn.sessionKey;
}

/** The reply with the line added, as the owner's other notices are marked. */
export const withLine = (content: string, line: string) => `${content}\n\n🪶 ${line}`;
