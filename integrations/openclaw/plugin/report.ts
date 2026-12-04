/**
 * `/sentrook-report`: send Sentrook one scan you think it got wrong.
 *
 * The command finds the scan in the traffic log, strips personal details from it on this machine (`strip.ts`) and
 * shows the result exactly as it would be uploaded, with the consent text (first-run notice section 1a) and a short
 * code. Nothing is sent until the owner runs `report send <code>`, which uploads those exact bytes with the time of
 * consent. `--drop <field>` removes more first. The check waits on this machine for 7 days; the server keeps a sent
 * check for up to 30 days.
 *
 * The Hermes plugin builds the same check and screen for the same log (fixtures/traffic-log/report).
 */

import type { Feedback } from "./feedback.ts";
import { linesBackward, READ_BUDGET_BYTES } from "./history.ts";
import * as strip from "./strip.ts";

type Rec = Record<string, any>;

/** First-run notice section 1a, word for word; its version goes with every check sent. */
export const CONSENT =
  "I agree to FIDU keeping this check, including any sensitive information about me in it, for up to 30 days " +
  "to fix Sentrook, and using it as a test case once personal details are removed. I am allowed to share what it " +
  "contains.";
export const NOTICE_VERSION = "1.0";
export const INTRO =
  "Sending this check helps fix Sentrook. Personal details were stripped on this machine first: people, email " +
  "addresses, handles and phone numbers are placeholders, your home folder is ~ and your user name <user>, " +
  "message and file contents are left out, and sentences that look sensitive (health, beliefs, crime and the " +
  "like) are removed. Hosts and domains stay. Stripping is best effort, so read it before sending. A person at " +
  "FIDU checks each check sent and deletes anything the stripping missed.";
const CODE = /^[0-9a-f]{8}$/;
/** A field to drop: dotted keys and list positions. Stripped keys can hold `@`, `~` and `+` (`email-A@example.org`). */
const FIELD = /^[A-Za-z0-9_.@~+-]{1,200}$/;

export interface Found {
  scan: Rec;
  resolution: Rec | null;
  /** The traffic-log lines as written, without their newline. */
  scanLine: string;
  resolutionLine: string | null;
}

/** The newest scan whose request id `match` accepts, with its resolution and both raw lines. */
export function find(file: string, match: (requestId: string) => boolean, budget = READ_BUDGET_BYTES): Found | null {
  const left = { left: budget };
  const resolutions = new Map<string, [Rec, string]>();
  for (const p of [file, `${file}.1`]) {
    for (const raw of linesBackward(p, left)) {
      const line = raw.toString("utf8");
      if (!line.trim()) continue;
      let rec: unknown;
      try {
        rec = JSON.parse(line);
      } catch {
        continue;
      }
      if (!rec || typeof rec !== "object" || Array.isArray(rec)) continue;
      const r = rec as Rec;
      const rid = r.request_id;
      if (typeof rid !== "string") continue;
      if (r.kind === "resolution") {
        if (!resolutions.has(rid)) resolutions.set(rid, [r, line]);
      } else if (r.kind === "scan" && match(rid)) {
        const res = resolutions.get(rid);
        return { scan: r, resolution: res ? res[0] : null, scanLine: line, resolutionLine: res ? res[1] : null };
      }
    }
  }
  return null;
}

export function shortId(scan: Rec): string {
  return String(scan.request_id ?? "").slice(0, 8);
}

export type Args = { verb: "show"; ref: string; drops: string[] } | { verb: "send"; code: string };

/** `report [request_id|last] [--drop <field>]...` or `report send <code>`; null when malformed. */
export function parseArgs(rest: string): Args | null {
  // ASCII whitespace only, as on Hermes.
  const words = rest.split(/[ \t\r\n\f\v]+/).filter(Boolean);
  if (words.length && words[0]!.toLowerCase() === "send") {
    if (words.length !== 2 || !CODE.test(words[1]!.toLowerCase())) return null;
    return { verb: "send", code: words[1]!.toLowerCase() };
  }
  const refs: string[] = [];
  const drops: string[] = [];
  for (let i = 0; i < words.length; i++) {
    const w = words[i]!;
    if (w.toLowerCase() === "--drop") {
      if (i + 1 >= words.length || !FIELD.test(words[i + 1]!)) return null;
      drops.push(words[++i]!);
      continue;
    }
    if (w.startsWith("-")) return null;
    refs.push(w);
  }
  if (refs.length > 1) return null;
  return { verb: "show", ref: refs[0] ?? "", drops };
}

/** The check's exact text, and the fields asked to drop that it does not have. */
export function checkOf(found: Found, drops: string[] = []): { text: string; missing: string[] } {
  const c = strip.caseOf(found.scan, found.resolution);
  const missing = drops.filter((d) => !strip.drop(c, d));
  return { text: strip.text(c), missing };
}

/** The send screen: the stripped check exactly as it will be sent, how to remove more, and the consent. */
export function screen(found: Found, drops: string[], cmd: (verb: string) => string, fb: Feedback): string {
  const { text, missing } = checkOf(found, drops);
  if (missing.length) {
    return (
      `This check has no field ${missing.join(", ")}. Field names are the keys shown in the check, joined ` +
      "with dots (request.text, call.arguments.command, history.0)."
    );
  }
  const code = fb.holdCase(text);
  const sid = shortId(found.scan);
  return [
    INTRO,
    "",
    "The check, exactly as it will be sent:",
    "```",
    text,
    "```",
    "To remove more: " + [cmd("report"), sid, ...drops.map((d) => `--drop ${d}`), "--drop <field>"].join(" ") + ", for example --drop request.text.",
    "",
    "Sending it means you agree: " + CONSENT,
    `To agree and send exactly this: ${cmd("report")} send ${code}`,
    "Nothing is sent until you do. The check waits on this machine for 7 days.",
  ].join("\n");
}

/** `report send <code>`: uploads the check shown with that code, with the time of consent. */
export async function send(code: string, cmd: (verb: string) => string, fb: Feedback, now: Date = new Date()): Promise<string> {
  const text = fb.heldCase(code, now);
  if (text === null) return `No check ${code} is waiting to be sent (they wait 7 days). Run ${cmd("report")} <id> to see it again.`;
  const { caseId, why } = await fb.sendCase(text, now, NOTICE_VERSION);
  if (caseId === null) {
    if (why === "too_large") return `This check is too large to send. Remove fields with ${cmd("report")} <id> --drop <field> first.`;
    return `Could not send the check (${why}). It waits on this machine for 7 days: try ${cmd("report")} send ${code} again.`;
  }
  fb.releaseCase(code);
  const ref = caseId ? ` (case ${caseId})` : "";
  return `Sent${ref}. FIDU keeps this check for up to 30 days to fix Sentrook. ${cmd("feedback")} forget deletes it sooner, with this install's usage counts.`;
}

/**
 * The dashboard's report panel for one scan: only the command that shows the send screen. The dashboard never holds
 * the check: it is not limited to the owner on every host.
 */
export function model(found: Found, cmd: (verb: string) => string): Rec {
  return { id: found.scan.request_id, command: `${cmd("report")} ${shortId(found.scan)}` };
}
