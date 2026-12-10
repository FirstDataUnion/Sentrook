/**
 * The scanner's free daily limit on checks with the AI model, as the owner sees it.
 *
 * Each signed-in user may run a number of scans a UTC day with the AI model. Over it, scans still run, with
 * Sentrook's rules only: nothing is sent to the model provider and the scan is degraded. The scanner says so in the
 * response's `ai_model` block (`off: limit_reached`) and gives the day's count on every scan from a limited user.
 *
 * - The owner is told once per UTC day, at the notify target, the first time a scan is over the limit (`NOTICE`).
 * - `why` adds a line saying the model was off and why (`whyLine`).
 * - The full status shows the day's count from the last response that carried one (`statusLine`).
 * - A paid member has no limit: the scanner says `unlimited: true` (with `resets_at`) instead of a count, that is kept
 *   the same way, and the status says so until `resets_at`. No notice is ever sent for it.
 *
 * Only counts and times are kept (`free-limit.json`). The texts are shared with the Hermes plugin's tests
 * (`integrations/fixtures/free-limit`).
 */

import { randomBytes } from "node:crypto";
import { mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import path from "node:path";

import type { ScanResponse } from "./scanClient.ts";
import { withFileLock } from "./store.ts";

export const FILE = "free-limit.json";
export const NOTICE =
  "Sentrook's free daily limit of {limit} checks with the AI model is used up. Until 00:00 UTC, tool calls are " +
  "checked with Sentrook's rules only and nothing is sent to OpenRouter or TypeSafe, so protection is weaker.";
export const LIMIT_REACHED = "limit_reached";
export const NO_KEY = "no_key";

/** The response's `ai_model` block with a count, as kept and shown. */
export type Counted = { off: string | null; scans_today: number; daily_limit: number; resets_at: string };
/** A paid member's `ai_model` block: no limit, no count; `resets_at` ends the day the answer is for. */
export type Unlimited = { off: string | null; unlimited: true; resets_at: string };
export type Usage = Counted | Unlimited;

export const isUnlimited = (usage: Usage | null | undefined): usage is Unlimited =>
  !!usage && (usage as Unlimited).unlimited === true;

const count = (v: unknown): number | null => (typeof v === "number" && Number.isInteger(v) && v >= 0 ? v : null);
const stamp = (v: unknown): string | null =>
  typeof v === "string" && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(v) && !Number.isNaN(Date.parse(v)) ? v : null;

function block(resp: ScanResponse | null | undefined): Record<string, unknown> | null {
  const b = resp && typeof resp === "object" ? (resp as any).ai_model : null;
  return b && typeof b === "object" && !Array.isArray(b) ? b : null;
}

/** Why the AI model was off for this scan (`limit_reached`, `no_key`, or another the scanner adds), or null. */
export function offReason(resp: ScanResponse | null | undefined): string | null {
  const off = block(resp)?.off;
  return typeof off === "string" && off ? off : null;
}

/** The day's count from a response, when the scanner gave a whole one, or `{off, unlimited: true, resets_at}` for a
 * paid member; null otherwise. */
export function usageOf(resp: ScanResponse | null | undefined): Usage | null {
  const b = block(resp);
  if (!b) return null;
  const off = typeof b.off === "string" && b.off ? b.off : null;
  const resets = stamp(b.resets_at);
  if (b.unlimited === true) return resets === null ? null : { off, unlimited: true, resets_at: resets };
  const scans = count(b.scans_today);
  const limit = count(b.daily_limit);
  if (scans === null || limit === null || limit < 1 || resets === null) return null;
  return { off, scans_today: scans, daily_limit: limit, resets_at: resets };
}

/** The owner's notice for a scan over the limit. */
export function noticeText(usage: Counted): string {
  return NOTICE.replace("{limit}", String(usage.daily_limit));
}

/** `why`'s line for a scan that ran without the AI model; null when the model ran. */
export function whyLine(resp: ScanResponse | null | undefined): string | null {
  const off = offReason(resp);
  if (off === null) return null;
  if (off === LIMIT_REACHED) {
    const usage = usageOf(resp);
    const limit = usage && !isUnlimited(usage) ? ` of ${usage.daily_limit} checks` : "";
    return `AI model: off, the free daily limit${limit} is used up (resets 00:00 UTC)`;
  }
  if (off === NO_KEY) return "AI model: off, the scan service has no key for it";
  return "AI model: off";
}

/** The full status's line: the day's count from the last response kept, while it is still that day, or that a paid
 * member has no limit. */
export function statusLine(kept: Usage | null, now: Date): string {
  if (!kept || now.getTime() >= Date.parse(kept.resets_at)) return "AI checks today: none yet";
  if (isUnlimited(kept)) return "AI checks today: no limit (paid member)";
  const head = `AI checks today: ${kept.scans_today} of ${kept.daily_limit}`;
  return kept.off === LIMIT_REACHED ? `${head}, limit reached: rules only until 00:00 UTC` : `${head} (resets 00:00 UTC)`;
}

function read(file: string): Record<string, any> {
  try {
    const data = JSON.parse(readFileSync(file, "utf8"));
    return data && typeof data === "object" && !Array.isArray(data) ? data : {};
  } catch {
    return {};
  }
}

function write(stateDir: string, file: string, data: Record<string, unknown>): void {
  mkdirSync(stateDir, { recursive: true, mode: 0o700 });
  const tmp = `${file}.${process.pid}.${randomBytes(4).toString("hex")}.tmp`;
  writeFileSync(tmp, JSON.stringify({ version: 1, ...data }), { mode: 0o600 });
  renameSync(tmp, file);
}

/** The count kept from the last response that carried one; null when there is none. */
export function load(stateDir: string): Usage | null {
  return usageOf({ ai_model: read(path.join(stateDir, FILE)).usage } as any);
}

/**
 * Keeps the response's count, if it carries one, and returns whether the owner should be told about the limit now:
 * true for the first scan over the limit in each UTC day while `canTell` (recorded as told; `release` undoes it), so
 * a notice with nowhere to go is announced once a target is set. Throws `LockTimeoutError` when the file stays
 * locked.
 */
export function keep(stateDir: string, resp: ScanResponse | null | undefined, canTell = true): boolean {
  const usage = usageOf(resp);
  if (!usage) return false;
  const file = path.join(stateDir, FILE);
  return withFileLock(file, () => {
    const data = read(file);
    const tell =
      canTell && !isUnlimited(usage) && usage.off === LIMIT_REACHED && data.told_until !== usage.resets_at;
    write(stateDir, file, { usage, told_until: tell ? usage.resets_at : (data.told_until ?? null) });
    return tell;
  });
}

/** Undoes `keep`'s record of a notice that could not be delivered, so the next scan over the limit announces it. */
export function release(stateDir: string, resetsAt: string): void {
  const file = path.join(stateDir, FILE);
  withFileLock(file, () => {
    const data = read(file);
    if (data.told_until !== resetsAt) return;
    write(stateDir, file, { usage: data.usage ?? null, told_until: null });
  });
}

