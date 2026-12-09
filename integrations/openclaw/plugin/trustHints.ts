/**
 * Trust hints: tell the owner once when their own instruction file was read as outside content.
 *
 * An agent that follows a project's `AGENTS.md` (or `CLAUDE.md`, a job's instruction file) reads it with `read` or in
 * the shell. Unless the owner trusts the folder (`/sentrook grant folder <dir>`), Sentrook reads that file as outside
 * content, and when it reads like instructions the session counts as exposed from then on. Nothing tells the owner
 * that a trusted folder would change that.
 *
 * So when a scan's reasons include `exposure.instructions` and one of the inputs it sent is a read of an instruction
 * file (`NAMES`) that no folder grant vouched for, the plugin notes the file's folder (`note`), once per session.
 * `status` lists the noted folders the owner could trust (`statusLines`), and `why <hold id>` adds the line for the
 * hold's own session (`sessionLine`). The hint is text only: nothing sets a grant from it, and a folder the grant
 * command would refuse (home, `/`, the host's own folders) is never suggested. The rules are shared with the Hermes
 * plugin in `integrations/fixtures/folders/trust-hints.json`.
 */

import { mkdirSync, readFileSync, realpathSync, renameSync, writeFileSync } from "node:fs";
import path from "node:path";

import * as folders from "./folders.ts";
import { trimEndChars } from "./text.ts";

/** The instruction files agents follow by convention (any letter case). */
export const NAMES: ReadonlySet<string> = new Set(
  [
    "AGENTS.md",
    "CLAUDE.md",
    "GEMINI.md",
    "SOUL.md",
    "TOOLS.md",
    "IDENTITY.md",
    "HEARTBEAT.md",
    "SYSTEM.md",
    ".cursorrules",
    ".windsurfrules",
    ".clinerules",
    "copilot-instructions.md",
  ].map((n) => n.toLowerCase()),
);
/** How long a noted folder is shown, and how many are shown at most. */
export const DAYS = 14;
export const MAX_LINES = 3;
/** How many folders are kept, and how many sessions each remembers (for `why <hold id>` and the run count). */
const KEEP = 10;
const SESSIONS = 50;
export const LINE =
  "instruction file read as outside content: {file} ({runs}, last {date}); if {folder} is yours, trust it: {grant} folder {folder}";
const FILE = "trust-hints.json";
/** A reason code the scanner gives when new content reads like instructions to the agent. */
export const REASON = "exposure.instructions";

const SPLIT = /[\s;&|()<>]+/;
const GLOB = /[*?[\]{}]/;

type Entry = { file?: string; runs?: number; last?: string; sessions?: string[] };

const isName = (p: string) => NAMES.has(path.posix.basename(p).toLowerCase());

/** `word` as an absolute path (normalised), or null: a wildcard, a quoted `~` or `$`, or relative without a `cd`. */
function place(wordIn: string, home: string, base: string | null): string | null {
  let word = wordIn;
  const quoted = word.length >= 2 && word[0] === word[word.length - 1] && (word[0] === "'" || word[0] === '"');
  if (quoted) {
    if (word[0] === '"' && word.includes("$")) return null;
    word = word.slice(1, -1);
  }
  if (!word || word.includes("'") || word.includes('"') || GLOB.test(word)) return null;
  if (!quoted && home) {
    if (word.startsWith("~/")) word = trimEndChars(home, "/") + word.slice(1);
    else if (word.startsWith("$HOME/")) word = trimEndChars(home, "/") + word.slice("$HOME".length);
  }
  if (word.startsWith("~") || word.startsWith("$")) return null;
  if (!word.startsWith("/")) {
    if (base === null) return null;
    word = `${trimEndChars(base, "/")}/${word}`;
  }
  return path.posix.normalize(word);
}

/**
 * The instruction file (absolute, normalised) a call read, or null. `kind` is `read` (the host's file-read tool, `arg`
 * its path) or `shell` (`arg` the command, which need not be a plain read).
 */
export function instructionRead(kind: string, arg: unknown, home: string): string | null {
  if (typeof arg !== "string" || !arg.trim()) return null;
  if (kind === "read") {
    const p = place(arg.trim(), home, null);
    return p && isName(p) ? p : null;
  }
  if (kind !== "shell") return null;
  const plain = folders.shellReadPath(arg, home);
  if (plain !== null) return isName(plain) ? plain : null;
  const words = arg.trim().split(SPLIT).filter(Boolean);
  const base = words.length >= 2 && words[0] === "cd" ? place(words[1], home, null) : null;
  for (const w of words.slice(base ? 2 : 0)) {
    const p = place(w, home, base);
    if (p && isName(p)) return p;
  }
  return null;
}

// ---- the record -------------------------------------------------------------------------------------------------

const iso = (d: Date) => d.toISOString().replace(/\.\d{3}Z$/, "Z");

function when(v: unknown): Date | null {
  if (typeof v !== "string" || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(v)) return null;
  const d = new Date(v);
  return Number.isNaN(d.getTime()) ? null : d;
}

export function load(stateDir: string): Record<string, Entry> {
  try {
    const data = JSON.parse(readFileSync(path.join(stateDir, FILE), "utf8"));
    const got = data && typeof data === "object" ? data.folders : null;
    if (!got || typeof got !== "object" || Array.isArray(got)) return {};
    return Object.fromEntries(Object.entries(got).filter(([, v]) => v && typeof v === "object" && !Array.isArray(v))) as Record<
      string,
      Entry
    >;
  } catch {
    return {};
  }
}

function save(stateDir: string, entries: Record<string, Entry>): void {
  mkdirSync(stateDir, { recursive: true });
  const tmp = path.join(stateDir, `.trust-hints-${process.pid}-${Date.now()}`);
  writeFileSync(tmp, JSON.stringify({ v: 1, folders: entries }), { mode: 0o600 });
  renameSync(tmp, path.join(stateDir, FILE));
}

const newestFirst = (a: [string, Entry], b: [string, Entry]) => String(b[1].last ?? "").localeCompare(String(a[1].last ?? ""));

/** Note that `file` (an instruction file) was read as outside content in `session`: one run per session. */
export function note(stateDir: string, file: string, session: string, now: Date): void {
  const folder = path.posix.dirname(file);
  const entries = load(stateDir);
  const e: Entry = { ...(entries[folder] ?? { runs: 0 }) };
  const seen = Array.isArray(e.sessions) ? e.sessions.filter((x): x is string => typeof x === "string") : [];
  if (!seen.includes(session)) {
    e.runs = Number(e.runs ?? 0) + 1;
    seen.push(session);
  }
  Object.assign(e, { file, last: iso(now), sessions: seen.slice(-SESSIONS) });
  entries[folder] = e;
  save(stateDir, Object.fromEntries(Object.entries(entries).sort(newestFirst).slice(0, KEEP)));
}

/**
 * The instruction files among the buffered inputs (`_instruction_read`) when the scan found instructions in what it was
 * sent. With `sent` (the request's `new_inputs`), only the inputs the request carried: one left out of it (an older one
 * outside the history window) was not judged.
 */
export function notedReads(
  items: ReadonlyArray<{ _instruction_read?: unknown; input_seq?: unknown }>,
  resp: unknown,
  sent?: unknown,
): string[] {
  const reasons = resp && typeof resp === "object" ? (resp as any).reasons : null;
  const codes = new Set(Array.isArray(reasons) ? reasons.map((r: any) => r?.code) : []);
  if (!codes.has(REASON)) return [];
  const seqs = Array.isArray(sent) ? new Set(sent.map((i: any) => i?.input_seq)) : null;
  return items
    .filter((i) => seqs === null || seqs.has(i.input_seq))
    .map((i) => i._instruction_read)
    .filter((p): p is string => typeof p === "string");
}

// ---- what the owner sees ----------------------------------------------------------------------------------------

function show(p: string, home: string): string {
  const h = trimEndChars(home, "/");
  return h && (p === h || p.startsWith(`${h}/`)) ? `~${p.slice(h.length)}` : p;
}

/** One hint as the owner reads it (`LINE`). */
export function line(entry: Entry, home: string, grant: string): string {
  const file = String(entry.file ?? "");
  const runs = Number(entry.runs ?? 1) || 1;
  const at = when(entry.last);
  const values: Record<string, string> = {
    file: show(file, home),
    runs: `${runs} run${runs === 1 ? "" : "s"}`,
    date: at ? at.toISOString().slice(0, 10) : "?",
    folder: show(path.posix.dirname(file), home),
    grant,
  };
  // a function replacer: a path is never read as a replacement pattern (`$&`)
  return LINE.replace(/\{(file|runs|date|folder|grant)\}/g, (_, k: string) => values[k]);
}

/** `folder` is one the owner could trust and no live folder grant covers yet. */
function open(folder: string, live: string[], home: string, stateDir: string): boolean {
  let real: string;
  try {
    real = folders.resolve(folder, { home, stateDir });
  } catch {
    return false;
  }
  return !live.some((p) => {
    let root: string;
    try {
      root = realpathSync(trimEndChars(p, "/") || "/");
    } catch {
      root = trimEndChars(p, "/") || "/";
    }
    return folders.under(real, root);
  });
}

/**
 * The hints `status` shows: noted folders seen in the last `DAYS` days that the owner could trust and has not, newest
 * first, at most `MAX_LINES`.
 */
export function statusLines(stateDir: string, live: string[], home: string, grant: string, now: Date): string[] {
  const since = now.getTime() - DAYS * 86_400_000;
  const out: string[] = [];
  for (const [folder, e] of Object.entries(load(stateDir)).sort(newestFirst)) {
    const at = when(e.last);
    if (at === null || at.getTime() < since || !open(folder, live, home, stateDir)) continue;
    out.push(line(e, home, grant));
    if (out.length === MAX_LINES) break;
  }
  return out;
}

/** The hint for one session (`why <hold id>`), or null. */
export function sessionLine(stateDir: string, session: string, live: string[], home: string, grant: string): string | null {
  for (const [folder, e] of Object.entries(load(stateDir))) {
    if (Array.isArray(e.sessions) && e.sessions.includes(session) && open(folder, live, home, stateDir)) {
      return line(e, home, grant);
    }
  }
  return null;
}
