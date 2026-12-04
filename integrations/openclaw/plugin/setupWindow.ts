/**
 * Setup window: for the first hour after a new install's first successful scan, the owner's own reviews are snoozed.
 *
 * A new owner often goes from install straight to a chat app where approval cards are not set up yet, so every review
 * there waits for an answer nobody can give, and the setup conversation that would fix it is made of reviewed calls.
 * The window lets that conversation through without turning protection off:
 * - It starts on the first successful scan (`begin`), not at install: before sign-in nothing is scanned, so nothing
 *   would stop a block either. Once per install: `setup-window.json` in the state folder records it, so signing in
 *   again never starts another. An install that has scanned before (a session in the state folder holds a scored call)
 *   is an upgrade, not a new install: it gets no window.
 * - It is a snooze entry with scope `setup` in `snooze.json`, covering every session for `WINDOW_MS`, so status, the
 *   setup report and `snooze off` see it. It relaxes only what a snooze relaxes on the owner's own message turn: a
 *   review the scanner did not enforce, under the block line, is allowed and logged (`snoozed: true`,
 *   `snooze_scope: "setup"`). It never turns a block into a question: blocks, floors, enforced reviews, anyone else's
 *   turn, unattended runs, sub-agents and background saves are as without it.
 * - It ends at its expiry, with `snooze off`, or as soon as setup is complete (`complete`, `end`).
 *
 * The owner is told once when it starts and once when it ends, in a line added to the agent's next reply to them
 * (`lineFor`): in a direct chat with what it does and how to end it, or, at the end, what is still missing for the chat
 * they use; in a room only that Sentrook is connected or that setup mode ended. The Hermes plugin keeps the same file,
 * rule and text.
 */

import { closeSync, existsSync, openSync, readdirSync, readFileSync, renameSync, writeFileSync, writeSync } from "node:fs";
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
  /** When the window started and when it expires (ISO); absent when the install had scanned before (`skipped`). */
  started_at?: string;
  expires_at?: string;
  skipped?: string;
  /** Set when setup was found complete. */
  ended_at?: string;
  end_reason?: string;
  start_shown?: boolean;
  end_shown?: boolean;
}

export type Phase = "none" | "live" | "complete" | "expired" | "off";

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

/** A session in the state folder holds a scored call: this install has scanned before. */
export function scannedBefore(stateDir: string): boolean {
  const dir = path.join(stateDir, "sessions");
  let names: string[];
  try {
    names = readdirSync(dir).filter((n) => n.endsWith(".json"));
  } catch {
    return false;
  }
  for (const n of names) {
    try {
      const s = JSON.parse(readFileSync(path.join(dir, n), "utf8"));
      if (Array.isArray(s?.history) && s.history.some((e: any) => typeof e?.risk === "number")) return true;
    } catch {
      // an unreadable session says nothing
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

/**
 * On a successful scan: start the window if this install never had one. Returns its expiry when it started now.
 * The marker is created exclusively first, so of two processes scanning at once only one starts it.
 */
export function begin(stateDir: string, now: Date): Date | null {
  const file = path.join(stateDir, FILE);
  if (existsSync(file)) return null;
  const earlier = scannedBefore(stateDir);
  const ends = new Date(now.getTime() + WINDOW_MS);
  const marker: Marker = earlier
    ? { version: 1, skipped: "scanned_before" }
    : { version: 1, started_at: iso(now), expires_at: iso(ends), start_shown: false, end_shown: false };
  let fd: number;
  try {
    fd = openSync(file, "wx", 0o600);
  } catch {
    return null;
  }
  try {
    writeSync(fd, JSON.stringify(marker));
  } finally {
    closeSync(fd);
  }
  if (earlier) return null;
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

/** Where the window stands: never started, on, or ended (setup complete, expired, or turned off with `snooze off`). */
export function phase(m: Marker | null, data: SnoozeFile | null, now: Date): Phase {
  if (!m || !m.started_at) return "none";
  if (m.end_reason === "complete") return "complete";
  if (until(data, now)) return "live";
  const ends = readTime(m.expires_at);
  return ends && now.getTime() < ends.getTime() ? "off" : "expired";
}

/** The parts of the setup report that end the window once they all hold. */
export interface SetupState {
  scan_ok: boolean;
  credentials_missing: string[];
  mode: string;
  notice: { target: string | null };
  approval_routes?: Array<{ ok: boolean | null }> | null;
}

/**
 * Setup is complete: signed in with valid scan settings, not in observe mode, a notice target set, and no chat app
 * where approval cards cannot reach the owner (one where Sentrook cannot tell does not hold the window open).
 */
export function complete(s: SetupState): boolean {
  return (
    s.scan_ok &&
    s.credentials_missing.length === 0 &&
    s.mode !== "observe" &&
    !!s.notice.target &&
    Array.isArray(s.approval_routes) &&
    s.approval_routes.every((r) => r.ok !== false)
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

/** Record that the start or end line was shown (or, for a window turned off by the owner, needs none). */
export function markShown(stateDir: string, which: "start" | "end"): void {
  update(stateDir, (m) => {
    const key = which === "start" ? "start_shown" : "end_shown";
    if (m[key]) return false;
    m[key] = true;
    return true;
  });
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
): { which: "start" | "end"; text: string } | null {
  const p = phase(m, data, now);
  if (p === "none" || !m) return null;
  if (p === "live") {
    if (m.start_shown) return null;
    const ends = until(data, now)!;
    return {
      which: "start",
      text: direct
        ? `Sentrook is connected. Setup mode until ${clock(ends)}: actions you ask for that would need your ` +
          `approval are allowed and logged; blocks still stop. End it now: ${gaps.cmd("snooze")} off.`
        : "Sentrook is connected.",
    };
  }
  if (m.end_shown || p === "off") return null;
  if (!direct) return { which: "end", text: "Sentrook setup mode has ended." };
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
  const channel = String(ctx?.channelId ?? ctx?.messageProvider ?? ctx?.channel ?? "").trim().toLowerCase();
  if (!sessionKey) return null;
  const direct = /(^|:)(direct|dm):([^:]+)/i.exec(sessionKey);
  const peer = room ? room.toLowerCase() : direct ? direct[3]!.toLowerCase() : lastPart(senderId) || null;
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
