/**
 * The owner identity hint (`owner` in the scan), and the addresses the owner sets for it with `/sentrook-me`.
 *
 * An owner who says "assign it to me" or "email me the summary" may see the agent fill in their own name or address.
 * The request never spells that value out, so Sentrook would read a person the request never named. The hint tells
 * the scanner who the owner is, from OpenClaw's own record and the owner's own commands, never from what anyone wrote
 * in a chat:
 * - on a chat message whose sender is the owner (`senderOf`; not a cron or heartbeat run, whose requester is the
 *   agent's own account), the sender's id on that channel, and the display name and
 *   username OpenClaw reported for that same sender on the message that started the run (`message_received`); a name
 *   under `MIN_NAME_CHARS` is left out, and a name goes only with the id it belongs to;
 * - on every scan, each address the owner set with `/sentrook-me add <address> --confirm` (`me.json` in the state
 *   directory).
 *
 * Each handle goes as `sha256(<salt>:<normalized value>)` with a new random salt per scan, never the value itself: the
 * scanner hashes the call's argument values the same way, so it learns a handle only when the agent puts it in a
 * call, which is sent anyway. Mirrors the Hermes plugin's `owner_hint.py`; both are checked against
 * `integrations/fixtures/owner-hint`.
 *
 * `me` is owner-only. Adding an address loosens Sentrook (a call that sends to it, or assigns it, where the owner said
 * "me" counts as naming the owner), so it needs `--confirm` after a warning, and the change goes to the traffic log as
 * a `settings` record without the address.
 */

import { createHash, randomBytes } from "node:crypto";
import path from "node:path";

import { LockTimeoutError, type MeFile, Store, withFileLock } from "./store.ts";

/** A display name or username shorter than this (after normalizing) is not sent. */
export const MIN_NAME_CHARS = 3;
/** A user id shorter than this (after normalizing) is not sent, nor its names: too likely to equal an ordinary number. */
export const MIN_ID_CHARS = 5;
export const MAX_ADDRESSES = 10;
const ADDRESS = /^[^\s]{3,254}$/;
const FILE = "me.json";

type Cmd = (sub: string) => string;
type Entry = Record<string, unknown>;

export interface OwnerHint {
  salt: string;
  handles: { kind: string; digest: string }[];
}

/** NFKC, whitespace runs to one space, trimmed, lowercased, then one leading `mailto:` and one leading `@` dropped. */
export function normalize(value: unknown): string {
  let s = String(value).normalize("NFKC").replace(/\s+/g, " ").trim().toLowerCase();
  if (s.startsWith("mailto:")) s = s.slice("mailto:".length);
  if (s.startsWith("@")) s = s.slice(1);
  return s;
}

export function digest(salt: string, value: unknown): string {
  return createHash("sha256").update(`${salt}:${normalize(value)}`, "utf8").digest("hex");
}

/** What OpenClaw said about the sender of the message that started a run (`message_received`). */
export interface MessageSender {
  id?: string | null;
  name?: string | null;
  username?: string | null;
}

/**
 * The `owner` block: the sender's own id, display name and username when the sender is the owner (the names only with
 * the id they were reported for), and the owner's set addresses; null when there is nothing to send. `salt` is for tests.
 */
export function hint(
  sender: { relation: string },
  senderId: string | null | undefined,
  reported: MessageSender | null | undefined,
  addresses: string[],
  salt?: string,
): OwnerHint | null {
  const pairs: [string, string][] = [];
  const id = senderId === undefined || senderId === null ? "" : String(senderId);
  if (sender.relation === "owner" && normalize(id).length >= MIN_ID_CHARS) {
    pairs.push(["user_id", id]);
    if (reported && reported.id !== undefined && reported.id !== null && String(reported.id) === id) {
      for (const [kind, value] of [["display_name", reported.name], ["username", reported.username]] as const) {
        if (typeof value === "string" && normalize(value).length >= MIN_NAME_CHARS) pairs.push([kind, value]);
      }
    }
  }
  for (const a of addresses) pairs.push(["address", a]);
  const seen = new Set<string>();
  const kept = pairs.filter(([kind, value]) => {
    const key = `${kind}\u0000${normalize(value)}`;
    if (!normalize(value) || seen.has(key)) return false;
    seen.add(key);
    return true;
  });
  if (!kept.length) return null;
  const s = salt ?? randomBytes(16).toString("hex");
  return { salt: s, handles: kept.map(([kind, value]) => ({ kind, digest: digest(s, value) })) };
}

// ---- the addresses the owner sets ----------------------------------------------------------------------------------

function stored(data: MeFile | null): Entry[] {
  const out: Entry[] = [];
  for (const e of data?.me ?? []) {
    const a = e && typeof e === "object" ? (e as Entry).address : undefined;
    if (typeof a === "string" && ADDRESS.test(a) && !out.some((o) => o.address === a)) out.push(e as Entry);
  }
  return out.slice(0, MAX_ADDRESSES);
}

/** The addresses the owner set with `me add`; none when the file cannot be read. */
export function addressesOf(stateDir: string): string[] {
  return stored(new Store(stateDir).loadMe()).map((e) => e.address as string);
}

function clean(s: unknown, cap = 60): string {
  return [...String(s)].map((c) => (/[\p{Cc}\p{Cf}]/u.test(c) ? "?" : c)).join("").slice(0, cap);
}

export function usage(cmd: Cmd): string {
  const c = cmd("me");
  return `usage: ${c}, ${c} add <address> [--confirm] or ${c} remove <address>`;
}

export const WHAT_IS_SENT =
  'So that a call which puts you where you said "me" (assign it to me, email me, invite me) is not read as naming ' +
  "someone else, Sentrook sends who you are with each scan: on your own messages, your id, display name and username " +
  "on that channel as OpenClaw reports them, and on every scan the addresses you set here. Each goes as a salted hash, " +
  "never as the value, and the scanner only matches it against the call's own arguments.";

function listText(stateDir: string, cmd: Cmd): string {
  const data = new Store(stateDir).loadMe();
  if (data === null) return `The file ${path.join(stateDir, FILE)} could not be read, so no address is sent.`;
  const entries = stored(data);
  return [
    WHAT_IS_SENT,
    entries.length
      ? `Your addresses: ${entries.map((e) => clean(e.address)).join(", ")}.`
      : `Your addresses: none set. To add your email address or another account of yours: ${cmd("me")} add <address> --confirm`,
  ].join("\n");
}

function warning(address: string, cmd: Cmd): string {
  return (
    `Sentrook will treat ${address} as yours: where you say "me", a call that sends to it, assigns it or invites it ` +
    "counts as naming you, so it asks less. Add only an address you own, and never one the agent or someone in a chat " +
    `gave you. To add it: ${cmd("me")} add ${address} --confirm`
  );
}

export interface MeResult {
  reply: string;
  change: { op: string } | null;
}

function change(stateDir: string, fn: (data: MeFile) => MeResult, beforeWrite: () => void): MeResult {
  const file = path.join(stateDir, FILE);
  try {
    return withFileLock(file, () => {
      const store = new Store(stateDir);
      const data = store.loadMe();
      if (data === null) return { reply: `The file ${file} could not be read; fix or remove it first.`, change: null };
      const out = fn(data);
      if (out.change) {
        beforeWrite();
        store.saveMe(data);
      }
      return out;
    });
  } catch (err) {
    if (!(err instanceof LockTimeoutError)) throw err;
    return { reply: `The file ${file} is locked by another process; nothing was changed. Try again.`, change: null };
  }
}

/**
 * `me [list] | add <address> [--confirm] | remove <address>`: the reply and the change record for the traffic log
 * (never the address), or null when nothing changed.
 */
export function run(stateDir: string, rest: string, by: Entry, now: Date, cmd: Cmd, beforeWrite: () => void): MeResult {
  let words = rest.split(/\s+/).filter(Boolean);
  const confirm = words.includes("--confirm");
  words = words.filter((w) => w !== "--confirm");
  const flag = words.find((w) => w.startsWith("--"));
  if (flag) return { reply: `Unknown option ${clean(flag, 40)}.\n${usage(cmd)}`, change: null };
  const op = (words[0] ?? "list").toLowerCase();
  if (op === "list" && words.length <= 1) return { reply: listText(stateDir, cmd), change: null };
  if ((op !== "add" && op !== "remove") || words.length !== 2) return { reply: usage(cmd), change: null };
  const address = words[1]!;
  if (!ADDRESS.test(address) || clean(address, 254) !== address) {
    return { reply: `"${clean(address)}" is not an address: give it without spaces, 3 to 254 characters.`, change: null };
  }
  const key = normalize(address);
  const same = (e: unknown) => !!e && typeof e === "object" && normalize((e as Entry).address ?? "") === key;

  if (op === "remove") {
    return change(
      stateDir,
      (data) => {
        const kept = data.me.filter((e) => !same(e));
        if (kept.length === data.me.length) return { reply: `${clean(address)} was not set. Nothing was changed.`, change: null };
        data.me = kept;
        return { reply: `Removed ${clean(address)}: it is no longer sent as yours.`, change: { op: "me_remove" } };
      },
      beforeWrite,
    );
  }
  if (!confirm) return { reply: warning(clean(address), cmd), change: null };
  return change(
    stateDir,
    (data) => {
      if (data.me.some(same)) return { reply: `${clean(address)} is already set. Nothing was changed.`, change: null };
      if (stored(data).length >= MAX_ADDRESSES) {
        return { reply: `At most ${MAX_ADDRESSES} addresses can be set; remove one first.`, change: null };
      }
      data.me.push({ address, set_at: now.toISOString().replace(/\.\d{3}Z$/, "Z"), set_by: by });
      return {
        reply: `Added ${clean(address)}: Sentrook sends it, hashed, as yours. To undo: ${cmd("me")} remove ${clean(address)}`,
        change: { op: "me_add" },
      };
    },
    beforeWrite,
  );
}
