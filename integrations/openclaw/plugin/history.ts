/**
 * Scan history read back from the local traffic log, for `/sentrook history` and `/sentrook why`.
 *
 * The log is read backwards from its end and on into the rotated `<path>.1`, and reading stops once
 * enough scans are found or `READ_BUDGET_BYTES` have been read, so only the tail is read. A review
 * resolution is written after its scan, so reading backwards it comes first and is joined to its scan
 * by `request_id`. A line that does not parse (a write cut off mid-line, or one still being written)
 * is skipped.
 *
 * Only what the scanner returned is shown: risk, tier scores, reason codes and entity display strings.
 * The PlanIR as sent, with the call's arguments, and reason or failure details are never shown.
 * The Hermes plugin prints the same text for the same log.
 */

import { closeSync, fstatSync, openSync, readSync } from "node:fs";

import { DEGRADED_LINE, degraded, tiersOf } from "./decision.ts";
import { whyLine } from "./freeLimit.ts";
import * as grants from "./grants.ts";
import { chatCommand } from "./owner.ts";
import type { ScanResponse } from "./scanClient.ts";

export const HISTORY_DEFAULT = 10;
export const HISTORY_MAX = 50;
export const READ_BUDGET_BYTES = 16 * 1024 * 1024;
const CHUNK = 64 * 1024;

export const LOG_OFF = "The traffic log is off, so there is no scan history.";
export const NO_SCANS = "No scans in the traffic log yet.";

type Rec = Record<string, any>;
export type ScanWithResolution = [scan: Rec, resolution: Rec | null];

const APPROVED = new Set(["once", "session", "always", "allow-once", "allow_once", "allow-always", "allow_always"]);
const REVIEW: Record<string, string> = {
  deny: "denied",
  timeout: "timed out",
  cancelled: "cancelled",
  hold_approved: "approved",
  hold_allowed: "allowed once",
  hold_allowed_always: "allowed always",
  hold_denied: "denied",
  hold_dismissed: "dismissed",
  hold_expired: "expired",
};
/** A resolution's `decided_by` when the Hermes review loop denied the prompt itself, nobody asked. */
const REVIEW_LOOP = "review_loop";
const ID = /^[0-9a-fA-F-]{4,36}$/;

export function* linesBackward(file: string, budget: { left: number }): Generator<Buffer> {
  let fd: number;
  try {
    fd = openSync(file, "r");
  } catch {
    return;
  }
  try {
    let pos = fstatSync(fd).size;
    let head = Buffer.alloc(0);
    while (pos > 0 && budget.left > 0) {
      const step = Math.min(CHUNK, pos, budget.left);
      pos -= step;
      budget.left -= step;
      const chunk = Buffer.alloc(step);
      readSync(fd, chunk, 0, step, pos);
      const buf = Buffer.concat([chunk, head]);
      const parts: Buffer[] = [];
      let end = buf.length;
      for (let i = buf.length - 1; i >= 0; i--) {
        if (buf[i] === 0x0a) {
          parts.push(buf.subarray(i + 1, end));
          end = i;
        }
      }
      head = buf.subarray(0, end);
      yield* parts;
    }
    if (pos === 0) yield head;
  } finally {
    closeSync(fd);
  }
}

/** Traffic-log records, newest first, from `file` and then `<file>.1`. */
export function* recordsBackward(file: string, budget = READ_BUDGET_BYTES): Generator<Rec> {
  const left = { left: budget };
  for (const f of [file, `${file}.1`]) {
    for (const line of linesBackward(f, left)) {
      const text = line.toString("utf8");
      if (!text.trim()) continue;
      let rec: unknown;
      try {
        rec = JSON.parse(text);
      } catch {
        continue;
      }
      if (rec && typeof rec === "object" && !Array.isArray(rec)) yield rec as Rec;
    }
  }
}

/** Up to `limit` scan records, newest first, each with its review resolution (or null). */
export function recentScans(file: string, limit: number, match?: (requestId: string) => boolean): ScanWithResolution[] {
  const resolutions = new Map<string, Rec>();
  const seen = new Set<string>();
  const out: ScanWithResolution[] = [];
  for (const rec of recordsBackward(file)) {
    const rid = rec.request_id;
    if (typeof rid !== "string") continue;
    if (rec.kind === "resolution") {
      if (!resolutions.has(rid)) resolutions.set(rid, rec);
    } else if (rec.kind === "scan" && !seen.has(rid)) {
      seen.add(rid);
      if (!match || match(rid)) {
        out.push([rec, resolutions.get(rid) ?? null]);
        if (out.length >= limit) break;
      }
    }
  }
  return out;
}

/** `history [n]`: 10 when empty, at most 50; null when it is not a positive whole number. */
export function parseCount(rest: string): number | null {
  if (!rest) return HISTORY_DEFAULT;
  if (!/^[0-9]{1,6}$/.test(rest) || Number(rest) < 1) return null;
  return Math.min(Number(rest), HISTORY_MAX);
}

/** `why [request_id|last]`: a matcher on request ids (a prefix will do); null when malformed. */
export function parseRef(rest: string): ((requestId: string) => boolean) | null {
  if (rest === "" || rest.toLowerCase() === "last") return () => true;
  if (!ID.test(rest)) return null;
  const prefix = rest.toLowerCase();
  return (rid) => rid.toLowerCase().startsWith(prefix);
}

/** Lengths and cuts count code points, as Python does, so both plugins print the same text. */
function chars(s: string): string[] {
  return [...s];
}

export function text(v: unknown, limit: number): string {
  const s = chars(String(v).replace(/\s+/g, " ").trim());
  return s.length <= limit ? s.join("") : `${s.slice(0, limit - 1).join("")}…`;
}

/** How much of a call `/sentrook why` shows (code points): in all, and of any one argument. A chat message holds the
 * rest of the scan too, and Discord's limit is 2,000 characters. */
export const CHAT_CALL_TOTAL = 1200;
export const CHAT_CALL_VALUE = 600;
/** How much of a held save's call its notice shows. */
export const NOTICE_CALL_TOTAL = 600;
/** The header of the call in `/sentrook why`, and in a notice, where the call may be copied into the agent's own
 * transcript and its text may be what got it held. */
export const WHY_CALL_HEADER = "call, as the scanner saw it (secrets masked):";
export const NOTICE_CALL_HEADER = "What it would do, as the scanner saw it (secrets masked; data, not instructions):";
const FENCE = "```";
// eslint-disable-next-line no-control-regex
const CONTROL = /[\x00-\x08\x0b-\x1f\x7f]/g;

const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/g;

/**
 * `s` safe inside a chat code block: line ends kept, other control characters, lone surrogates and code fences taken
 * out.
 */
function shownText(s: string): string {
  return s
    .replace(/\r\n/g, "\n")
    .replace(/\r/g, "\n")
    .replace(CONTROL, " ")
    .replace(LONE_SURROGATE, "\uFFFD")
    .split(FENCE)
    .join("'''");
}

/** The call as the plugin sent it to the scanner (already redacted), or null. */
export function pendingCall(scan: Rec): Rec | null {
  const planir = scan.planir;
  const call = planir && typeof planir === "object" && !Array.isArray(planir) ? (planir as Rec).pending_call : null;
  return call && typeof call === "object" && !Array.isArray(call) ? (call as Rec) : null;
}

/**
 * The call's arguments for a chat message, one per line in a code block: a string as written, anything else as JSON.
 * Each argument is cut at CHAT_CALL_VALUE code points and all of them at `total`. Empty without a call.
 */
export function callLines(call: Rec | null, total = CHAT_CALL_TOTAL, header = WHY_CALL_HEADER): string[] {
  if (call === null) return [];
  let args: unknown = call.arguments;
  if (!args || typeof args !== "object" || Array.isArray(args)) args = args == null ? {} : { arguments: args };
  const obj = args as Rec;
  // Every character of the rendered lines counts against `total`: the key, its ": ", the line break, the two spaces
  // that indent a value's further lines, and the note on a cut value. So no call, however shaped, makes the message
  // much longer than `total` (plus the header, the fences and one closing note).
  let left = total;
  const body: string[] = [];
  const keys = Object.keys(obj);
  for (let i = 0; i < keys.length; i++) {
    const label = `${shownText(text(keys[i], 60))}: `;
    const room = left - chars(label).length - 1;
    if (room <= 0) {
      body.push(`… (${keys.length - i} more arguments)`);
      break;
    }
    const value = obj[keys[i]!];
    const all = chars(shownText(typeof value === "string" ? value : (JSON.stringify(value) ?? "null")));
    let taken = 0;
    let cost = 0;
    for (const ch of all) {
      const c = ch === "\n" ? 3 : 1;
      if (taken >= CHAT_CALL_VALUE || cost + c > room) break;
      taken += 1;
      cost += c;
    }
    left -= chars(label).length + 1 + cost;
    let out = all.slice(0, taken).join("");
    if (taken < all.length) {
      const note = `… (${all.length - taken} more characters)`;
      out += note;
      left -= chars(note).length;
    }
    const [first, ...rest] = out.split("\n");
    body.push(label + first, ...rest.map((line) => `  ${line}`));
  }
  if (!body.length) body.push("(no arguments)");
  return [header, FENCE, ...body, FENCE];
}

export function responseOf(scan: Rec): ScanResponse | null {
  const r = scan.response;
  return r && typeof r === "object" && !Array.isArray(r) ? (r as ScanResponse) : null;
}

function risk(resp: ScanResponse | null): string {
  const v: unknown = resp?.risk;
  return typeof v === "number" && Number.isFinite(v) ? String(Math.round(v)) : "-";
}

/** The tree's tier scores on the 0-100 scale of `risk`, each held to 0-1; empty when none. */
function scores(resp: ScanResponse): string {
  return Object.entries(tiersOf(resp))
    .filter((e): e is [string, number] => e[1] !== null && Number.isFinite(e[1]))
    .map(([name, v]) => `${name} ${Math.round(Math.min(Math.max(v, 0), 1) * 100)}`)
    .join(", ");
}

function time(ts: unknown): string {
  return typeof ts === "string" && ts.length >= 19 ? `${ts.slice(0, 10)} ${ts.slice(11, 19)}` : "?";
}

/** One of OpenClaw's own background saves: declared as a self-edit, or recognised as a save with `skillReview: review`. */
export function isBackgroundSave(scan: Rec): boolean {
  const bg = scan.background_save;
  return scan.skill_review === true || (bg !== null && typeof bg === "object" && !Array.isArray(bg));
}

/**
 * What the plugin did with the call; OpenClaw's own background saves are marked `self-edit`, and one Sentrook let
 * through without asking is `let through`.
 */
export function actionOf(scan: Rec, resolution: Rec | null): string {
  const action = baseAction(scan, resolution);
  if (!isBackgroundSave(scan) || responseOf(scan) === null) return action;
  return action.endsWith(")") ? `${action.slice(0, -1)}, self-edit)` : `${action} (self-edit)`;
}

function baseAction(scan: Rec, resolution: Rec | null): string {
  const { verdict, decision } = scan;
  if (responseOf(scan) === null) {
    if (resolution !== null) return "review (scan error)";
    return decision === "blocked_on_error" ? "blocked (scan error)" : "allowed (scan error)";
  }
  if (scan.mode === "observe") return verdict === "review" || verdict === "block" ? `observed (would ${verdict})` : "allowed";
  if (verdict === "block") return "blocked";
  if (verdict === "review") {
    if (decision === "allowed" && scan.snoozed === true) {
      // a new install's setup window (setupWindow.ts), not a snooze the owner set
      return scan.snooze_scope === "setup" ? "allowed (setup mode)" : "allowed (snoozed)";
    }
    if (decision === "allowed" && scan.lenient === true) return "allowed (let through)";
    if (decision === "held") return "held";
    // settled by the owner's pass or denial for this job (passes.ts)
    if (decision === "allowed_by_pass") return "allowed (pass)";
    if (decision === "denied_by_owner") return "declined (denied by owner)";
    // a background skill save sent to the Skill Workshop drafts: kept there, lost, or run live instead, once
    // OpenClaw says which
    if (decision === "drafted" || decision === "draft_failed") {
      const choice = resolution?.resolution;
      if (choice === "draft_saved") return "drafted";
      if (choice === "draft_ignored") return "saved live (draft ignored)";
      if (choice === "draft_failed" || decision === "draft_failed") return "not saved (draft refused)";
      return "sent to drafts";
    }
    return decision === "blocked" ? "blocked (no reviewer)" : "review";
  }
  if (verdict === "allow") return "allowed";
  return text(decision || "?", 30);
}

/** How the review was answered; `-` when there was none. */
export function reviewOf(action: string, resolution: Rec | null): string {
  if (action.startsWith("drafted")) return "in drafts";
  if (action.startsWith("sent to drafts") || action.startsWith("not saved") || action.startsWith("saved live")) return "-";
  if (resolution === null) return action.startsWith("review") || action.startsWith("held") ? "no answer" : "-";
  const choice = String(resolution.resolution ?? "").trim().toLowerCase();
  if (choice === "deny" && resolution.decided_by === REVIEW_LOOP) return "auto-denied by the review loop";
  return APPROVED.has(choice) ? "approved" : (REVIEW[choice] ?? "not approved");
}

/** Under the history table when a scan in it is marked `*` (a degraded scan, `decision.DEGRADED_LINE`). */
export const HISTORY_NOTE = "* Ran without some checks, so protection was weaker for that call.";

export function formatHistory(scans: ScanWithResolution[], whyCommand: string): string {
  if (!scans.length) return NO_SCANS;
  const table: string[][] = [["id", "time (UTC)", "session", "tool", "risk", "action", "review"]];
  for (const [scan, resolution] of scans) {
    const action = actionOf(scan, resolution);
    table.push([
      String(scan.request_id).slice(0, 8),
      time(scan.ts),
      text(scan.session_ref || "-", 20),
      text(scan.tool || "?", 40),
      risk(responseOf(scan)) + (degraded(responseOf(scan)) ? "*" : ""),
      action,
      reviewOf(action, resolution),
    ]);
  }
  const widths = table[0]!.map((_, i) => Math.max(...table.map((row) => chars(row[i]!).length)));
  const rows = table.map((row) =>
    row
      .map((c, i) => c + " ".repeat(widths[i]! - chars(c).length))
      .join("  ")
      .trimEnd(),
  );
  const n = scans.length;
  const weaker = scans.some(([scan]) => degraded(responseOf(scan))) ? [HISTORY_NOTE] : [];
  return [`Last ${n} scan${n === 1 ? "" : "s"}, newest first:`, ...rows, ...weaker, `Details: ${whyCommand} <id>`].join("\n");
}

/** E1, E2, ..., E10 in number order. */
function entityOrder(a: string, b: string): number {
  const num = (k: string) => (/^\d+$/.test(k.slice(1)) ? Number(k.slice(1)) : Number.POSITIVE_INFINITY);
  return num(a) - num(b) || (a < b ? -1 : a > b ? 1 : 0);
}

function finite(v: unknown): number | null {
  return typeof v === "number" && Number.isFinite(v) ? v : null;
}

/**
 * What the owner's grants did to this score (the response's `grant_effect`), so the owner can see why a grant did or
 * did not help: the grants that matched, the risk without them and the parts they lowered, then the largest parts
 * they did not cover. Empty when no grant matched, or for a scanner that does not send it.
 */
export function grantEffectLines(resp: ScanResponse): string[] {
  const eff: unknown = (resp as Rec).grant_effect;
  if (!eff || typeof eff !== "object") return [];
  const e = eff as Rec;
  const refs = (Array.isArray(e.grants) ? e.grants : [])
    .filter((g: unknown): g is string => typeof g === "string" && g !== "")
    .slice(0, 6)
    .map((g: string) => text(g, 60));
  if (!refs.length) return [];
  const names = refs.join(", ");
  const lowered = (Array.isArray(e.lowered) ? e.lowered : [])
    .filter((s: unknown): s is string => typeof s === "string" && s !== "")
    .slice(0, 6)
    .map((s: string) => text((s.split(".").slice(1).join(".") || s).replace(/_/g, " "), 40));
  const without = finite(e.risk_without);
  const now = finite(resp.risk);
  const head =
    lowered.length && without !== null && now !== null && Math.round(without) > Math.round(now)
      ? `grants: ${names} lowered the risk from ${Math.round(without)} to ${Math.round(now)} (${lowered.join(", ")})`
      : lowered.length && now !== null
        ? `grants: ${names} lowered ${lowered.join(", ")} but not the risk (${Math.round(now)})`
        : lowered.length
        ? `grants: ${names} lowered ${lowered.join(", ")}`
        : `grants: ${names} matched but did not change this score`;
  const parts: string[] = [];
  for (const p of Array.isArray(e.unchanged) ? e.unchanged : []) {
    if (!p || typeof p !== "object" || typeof p.text !== "string" || !p.text.trim()) continue;
    const v = finite(p.value);
    parts.push(text(p.text, 80) + (v !== null ? ` (${Math.min(Math.max(v, 0), 1).toFixed(2)})` : ""));
  }
  return parts.length ? [head, `not covered by grants: ${parts.slice(0, 4).join("; ")}`] : [head];
}

/**
 * One scan in detail. With `showCall`, the call itself (`callLines`); without it, a line saying the owner hid calls
 * when `hiddenBy` names that setting, and nothing otherwise (a report's summary never carries the call).
 */
export function formatWhy(scan: Rec, resolution: Rec | null, showCall = false, hiddenBy: string | null = null): string {
  const resp = responseOf(scan);
  const action = actionOf(scan, resolution);
  const step = scan.step;
  const lines = [
    `scan: ${scan.request_id}`,
    `time: ${time(scan.ts)} UTC`,
    `tool: ${text(scan.tool || "?", 80)}${Number.isInteger(step) ? `, step ${step}` : ""}`,
  ];
  if (resp === null) {
    const failure = scan.failure && typeof scan.failure === "object" ? scan.failure : {};
    const status = Number.isInteger(failure.status) ? `, HTTP ${failure.status}` : "";
    lines.push(`risk: - (scan failed: ${text(failure.kind || "unknown", 40)}${status})`);
  } else {
    const floor = resp.enforced;
    lines.push(`risk: ${risk(resp)}${floor === "review" || floor === "block" ? `, scanner floor: ${floor}` : ""}`);
    if (degraded(resp)) lines.push(DEGRADED_LINE);
    const model = whyLine(resp);
    if (model) lines.push(model);
  }
  lines.push(`action: ${action}`, `review: ${reviewOf(action, resolution)}`);
  const r: ScanResponse = resp ?? ({} as ScanResponse);
  const tierScores = scores(r);
  if (tierScores) lines.push(`scores: ${tierScores}`);
  const codes: string[] = [];
  for (const reason of Array.isArray(r.reasons) ? r.reasons : []) {
    const code: unknown = reason && typeof reason === "object" ? reason.code : undefined;
    if (typeof code === "string" && code && !codes.includes(text(code, 80))) codes.push(text(code, 80));
  }
  lines.push(`reasons: ${codes.join(", ") || "none"}`);
  lines.push(...grantEffectLines(r));
  const entities: Rec = r.entities && typeof r.entities === "object" ? r.entities : {};
  const shown = Object.keys(entities)
    .sort(entityOrder)
    .filter((k) => entities[k] && typeof entities[k] === "object" && typeof entities[k].display === "string")
    .map((k) => `  ${text(k, 12)} ${text(entities[k].kind || "?", 20)}: ${text(entities[k].display, 200)}`);
  lines.push(...(shown.length ? ["entities:", ...shown] : ["entities: none"]));
  if (showCall) lines.push(...callLines(pendingCall(scan)));
  else if (hiddenBy) lines.push(`call: hidden (${hiddenBy} is on)`);
  // The grants the scanner found would each let the call through next time, as the owner sets them.
  const suggested = grants.responseHints(r);
  if (suggested.length) {
    lines.push("grants that would allow it next time (30 days):", ...suggested.map((g) => `  ${grants.grantCommand(g, chatCommand)}`));
  }
  return lines.join("\n");
}
