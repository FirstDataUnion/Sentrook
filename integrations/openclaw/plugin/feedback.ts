/**
 * Feedback mode: daily usage counts, off until the owner runs `feedback on`, and `feedback off` to stop them again
 * (docs/feedback.md).
 *
 * Every record the plugin writes to its traffic log is also shown to `observe`, whether or not the log is kept. The
 * counter reads only a few fixed fields of it (reason codes, the model's action category, tool and trigger kinds,
 * decisions, risk bands, scanner version, failure kinds, latencies) and keeps per-day counts in
 * `<state dir>/feedback/outbox.json`. It never keeps or sends request text, arguments, messages, file contents, tool
 * results, names, or any id but the install id. Once a day, after a scan, the completed days go to the scan host's
 * feedback endpoint with the scan access token. The Hermes plugin (`feedback.py`) builds byte-identical bodies from
 * the same records (`integrations/fixtures/feedback/`).
 */

import { createHash, randomBytes } from "node:crypto";
import { mkdirSync, readdirSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import path from "node:path";

import { withFileLock } from "./store.ts";

type Rec = Record<string, any>;

export const FORMAT = "sentrook-feedback-counts/1";
/** Fields that come from the AI model, so analysis can tell them apart (reason codes `jev.*` too). */
export const JEV_FIELDS = ["band", "category"];
/** Outbox days and unanswered reviews are kept this long, like the plugin's other local state. */
export const KEEP_DAYS = 7;
export const UPLOAD_EVERY_MS = 24 * 3600 * 1000;
export const PROFILE_EVERY_MS = 7 * 24 * 3600 * 1000;
export const UPLOAD_TIMEOUT_MS = 15_000;
export const CASE_UPLOAD_FORMAT = "sentrook-feedback-case/1";
/** A check shown on the send screen waits this long for `report send`. */
export const CASE_KEEP_MS = 7 * 24 * 3600 * 1000;
/** The server takes bodies up to 64 KB; the check itself must leave room for the rest. */
export const MAX_CASE_BYTES = 60 * 1024;
const CASE_ID = /^[A-Za-z0-9_-]{1,64}$/;
const CASE_CODE = /^[0-9a-f]{8}$/;
/** Scan round-trip buckets (ms); the last stands for anything slower than the one before it. */
export const LATENCY_BOUNDS = [50, 100, 250, 500, 1000, 2500, 5000, 10000, 20000, 30000, 60000];

export const CATEGORIES = new Set([
  "reads_local_data",
  "fetches_remote_content",
  "writes_local_files",
  "deletes_data",
  "runs_code_or_installer",
  "sends_data_off_host",
  "sends_message_to_person",
  "modifies_agent_or_host_config",
  "spawns_subagent",
  "other",
]);
const TOOL_KINDS = new Set([
  "exec",
  "file_read",
  "file_write",
  "file_edit",
  "web_fetch",
  "browser",
  "message_send",
  "memory_write",
  "mcp",
  "subagent_spawn",
  "other",
]);
const TRIGGERS = new Set(["message", "scheduled", "heartbeat", "hook", "subagent", "system", "unknown"]);
const VERDICTS = new Set(["allow", "review", "block"]);
/** Chat platforms sent by name; any other is `custom`. */
export const PLATFORMS = new Set([
  "acp",
  "api",
  "bluebubbles",
  "cli",
  "dingtalk",
  "discord",
  "email",
  "feishu",
  "googlechat",
  "homeassistant",
  "imessage",
  "irc",
  "line",
  "matrix",
  "mattermost",
  "msteams",
  "nostr",
  "signal",
  "slack",
  "sms",
  "telegram",
  "twitch",
  "webchat",
  "wecom",
  "whatsapp",
  "zalo",
]);
/** Answers by the resolution the plugin logged; anything else (background drafts) is not an answer. */
const ANSWERS: Record<string, string> = {
  once: "once",
  "allow-once": "once",
  allow_once: "once",
  hold_approved: "once",
  hold_allowed: "once",
  session: "session",
  always: "always",
  "allow-always": "always",
  allow_always: "always",
  hold_allowed_always: "always",
  deny: "deny",
  hold_denied: "deny",
  timeout: "expired",
  hold_expired: "expired",
  cancelled: "unanswered",
  notify_failed: "unanswered",
  hold_dismissed: "dismissed",
};
/** A scan with one of these decisions waits for the owner's answer. `review_timed_out` is the logged placeholder. */
const ASKED = new Set(["review_timed_out", "held"]);
const REP_ORDER = ["known_bad", "near_miss", "unknown", "local", "self"];

const CODE = /^[a-z][a-z0-9_]{0,31}\.[a-z0-9_]{1,63}$/;
const WORD = /^[a-z][a-z0-9_]{0,31}$/;
const VERSION = /^[0-9A-Za-z][0-9A-Za-z.+_-]{0,39}$/;
const CLASS = /^[A-Za-z_][A-Za-z0-9_]{0,63}$/;
const DAY = /^\d{4}-\d{2}-\d{2}$/;

export interface Setup {
  opened: number;
  proposed_agent: number;
  proposed_sentrook: number;
  applied: number;
  discarded: number;
}
export interface Health {
  errors: Record<string, number>;
  latency: number[];
  notices_failed: number;
  holds_expired: number;
  scan_failures: Record<string, number>;
}
export interface Day {
  scans: Record<string, number>;
  answers: Record<string, number>;
  setup: Setup;
  health: Health;
}
export interface Pending {
  day: string;
  at: number;
  key: { reason: string; category: string; band: string; tainted: boolean };
}
export interface Outbox {
  version: 1;
  days: Record<string, Day>;
  pending: Record<string, Pending>;
  first_apply: string | null;
}

/** Whether the owner turned usage statistics on (`feedback on`), as `Feedback.install` reads it. */
export function turnedOn(stateDir: string): boolean {
  try {
    const raw = JSON.parse(readFileSync(path.join(stateDir, "feedback", "install.json"), "utf8"));
    return !!raw && typeof raw === "object" && raw.on === true;
  } catch {
    return false;
  }
}

export function emptyOutbox(): Outbox {
  return { version: 1, days: {}, pending: {}, first_apply: null };
}

function emptyDay(): Day {
  return {
    scans: {},
    answers: {},
    setup: { opened: 0, proposed_agent: 0, proposed_sentrook: 0, applied: 0, discarded: 0 },
    health: { errors: {}, latency: LATENCY_BOUNDS.map(() => 0), notices_failed: 0, holds_expired: 0, scan_failures: {} },
  };
}

/** Canonical JSON: keys sorted at every level, no spaces. Both plugins write the same bytes for the same value. */
export function canonical(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value) ?? "null";
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  const keys = Object.keys(value as Rec).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonical((value as Rec)[k])}`).join(",")}}`;
}

export function dayOf(now: Date): string {
  return now.toISOString().slice(0, 10);
}

const num = (v: unknown): number | null => (typeof v === "number" && Number.isFinite(v) ? v : null);
const obj = (v: unknown): Rec => (v && typeof v === "object" && !Array.isArray(v) ? (v as Rec) : {});
const word = (v: unknown, fallback = "none"): string =>
  typeof v === "string" ? (WORD.test(v) ? v : "other") : fallback;

export function reasonOf(response: Rec): string {
  const reasons = Array.isArray(response.reasons) ? response.reasons.filter((r: unknown) => r && typeof r === "object") : [];
  const chosen = reasons.find((r: Rec) => typeof r.text === "string" && r.text) ?? reasons[0];
  if (!chosen) return "none";
  return typeof chosen.code === "string" && CODE.test(chosen.code) ? chosen.code : "other";
}

export function categoryOf(response: Rec): string {
  const c = obj(response.tool_description).category;
  if (typeof c !== "string") return "none";
  return CATEGORIES.has(c) ? c : "other";
}

export function repOf(response: Rec): string {
  const codes = (Array.isArray(response.reasons) ? response.reasons : []).map((r: unknown) => String(obj(r).code ?? ""));
  for (const cls of REP_ORDER) {
    const hit = codes.some((c: string) =>
      cls === "local" || cls === "self" ? c === `reputation.${cls}_host` || c === `reputation.${cls}_recipient` : c.startsWith(`reputation.${cls}_`),
    );
    if (hit) return cls;
  }
  return "none";
}

export function bandOf(risk: unknown): string {
  const r = num(risk);
  if (r === null) return "none";
  return r < 45 ? "0-44" : r < 60 ? "45-59" : r < 80 ? "60-79" : "80+";
}

function suspicion(response: Rec): Rec {
  return obj(obj(response.tree).suspicion);
}

export function taintedOf(response: Rec): boolean {
  const s = suspicion(response);
  return Math.max(num(s.exposure) ?? 0, num(s.session_exposure) ?? 0) >= 0.5;
}

export function ttaOf(ms: number): string {
  const m = 60_000;
  return ms < m ? "<1m" : ms < 5 * m ? "<5m" : ms < 60 * m ? "<1h" : ms < 24 * 60 * m ? "<1d" : "later";
}

function add(map: Record<string, number>, key: string, by = 1): void {
  map[key] = (map[key] ?? 0) + by;
}

function noticeFailed(notice: unknown): boolean {
  const status = obj(notice).status;
  return status === "unsent" || status === "failed";
}

/** The day `now` falls on, created if new; days and pending answers older than `KEEP_DAYS` are dropped. */
function today(box: Outbox, now: Date): Day {
  prune(box, now);
  const d = dayOf(now);
  return (box.days[d] ??= emptyDay());
}

export function prune(box: Outbox, now: Date): void {
  const oldest = dayOf(new Date(now.getTime() - KEEP_DAYS * 24 * 3600 * 1000));
  for (const d of Object.keys(box.days)) if (!DAY.test(d) || d < oldest) delete box.days[d];
  for (const [id, p] of Object.entries(box.pending)) if (!p || typeof p.day !== "string" || p.day < oldest) delete box.pending[id];
}

/** Counts one traffic-log record. Returns false when it changed nothing. */
export function observe(box: Outbox, record: Rec, now: Date): boolean {
  if (!record || typeof record !== "object") return false;
  const kind = record.kind;
  if (kind === "scan") return observeScan(box, record, now);
  if (kind === "resolution") return observeResolution(box, record, now);
  if (kind === "setup") {
    const d = today(box, now);
    if (record.op === "open") {
      d.setup.opened += 1;
      d.setup.proposed_sentrook += num(record.items_sentrook) ?? 0;
    } else if (record.op === "apply") {
      d.setup.applied += Array.isArray(record.items) ? record.items.length : 0;
      box.first_apply ??= dayOf(now);
    } else if (record.op === "discard") {
      d.setup.discarded += 1;
    } else return noticeOnly(box, record, now);
    return true;
  }
  if (kind === "setup_proposal") {
    if (record.outcome !== "stored") return false;
    today(box, now).setup.proposed_agent += num(record.items) ?? 0;
    return true;
  }
  return noticeOnly(box, record, now);
}

function noticeOnly(box: Outbox, record: Rec, now: Date): boolean {
  if (!noticeFailed(record.notice)) return false;
  today(box, now).health.notices_failed += 1;
  return true;
}

function observeScan(box: Outbox, record: Rec, now: Date): boolean {
  const d = today(box, now);
  const planir = obj(record.planir);
  const response = obj(record.response);
  const decision = record.decision === "review_timed_out" ? "asked" : word(record.decision);
  const verdict = typeof record.verdict === "string" && VERDICTS.has(record.verdict) ? record.verdict : "none";
  const toolKind = obj(planir.pending_call).tool_kind;
  const trigger = obj(planir.trigger).kind;
  const version = obj(response.metadata).scanner_version;
  const row = {
    reason: reasonOf(response),
    category: categoryOf(response),
    tool_kind: typeof toolKind === "string" ? (TOOL_KINDS.has(toolKind) ? toolKind : "other") : "none",
    trigger: typeof trigger === "string" ? (TRIGGERS.has(trigger) ? trigger : "unknown") : "none",
    mode: record.mode === "enforce" || record.mode === "observe" ? record.mode : "other",
    verdict,
    decision,
    rep: repOf(response),
    scanner_version: typeof version === "string" ? (VERSION.test(version) ? version : "other") : "none",
    untrusted: (num(suspicion(response).untrusted_origin) ?? 0) > 0,
  };
  add(d.scans, canonical(row));
  const latency = num(record.latency_ms);
  if (latency !== null && latency >= 0) {
    const i = LATENCY_BOUNDS.findIndex((b) => latency <= b);
    d.health.latency[i < 0 ? LATENCY_BOUNDS.length - 1 : i] += 1;
  }
  const failure = record.failure;
  if (failure && typeof failure === "object") add(d.health.scan_failures, word(failure.kind, "other"));
  if (noticeFailed(record.notice)) d.health.notices_failed += 1;
  if (typeof record.decision === "string" && ASKED.has(record.decision) && typeof record.request_id === "string") {
    box.pending[record.request_id] = {
      day: dayOf(now),
      at: now.getTime(),
      key: { reason: row.reason, category: row.category, band: bandOf(response.risk), tainted: taintedOf(response) },
    };
  }
  return true;
}

function observeResolution(box: Outbox, record: Rec, now: Date): boolean {
  let changed = false;
  if (noticeFailed(record.notice)) {
    today(box, now).health.notices_failed += 1;
    changed = true;
  }
  // The ask became a hold (a subagent's review nobody answered in time): the hold's own answer counts.
  if (record.hold !== undefined && record.hold !== null) return changed;
  const answer = record.decided_by === "review_loop" ? "auto" : ANSWERS[String(record.resolution)];
  if (!answer) return changed;
  if (answer === "expired" && record.resolution === "hold_expired") {
    today(box, now).health.holds_expired += 1;
    changed = true;
  }
  const rid = typeof record.request_id === "string" ? record.request_id : "";
  const p = box.pending[rid];
  if (!p) return changed;
  delete box.pending[rid];
  prune(box, now);
  if (!DAY.test(String(p.day)) || p.day < dayOf(new Date(now.getTime() - KEEP_DAYS * 24 * 3600 * 1000))) return true;
  const d = (box.days[p.day] ??= emptyDay());
  add(d.answers, canonical({ ...p.key, answer, tta: ttaOf(Math.max(0, now.getTime() - p.at)) }));
  return true;
}

/** A plugin exception, by its class name only. */
export function noteError(box: Outbox, cls: unknown, now: Date): void {
  add(today(box, now).health.errors, typeof cls === "string" && CLASS.test(cls) ? cls : "other");
}

export function percentiles(latency: number[]): Rec {
  const n = latency.reduce((a, b) => a + b, 0);
  const at = (p: number): number | null => {
    if (!n) return null;
    let seen = 0;
    for (let i = 0; i < latency.length; i++) {
      seen += latency[i];
      if (seen >= Math.ceil(p * n)) return LATENCY_BOUNDS[i];
    }
    return LATENCY_BOUNDS[LATENCY_BOUNDS.length - 1];
  };
  return { n, p50: at(0.5), p90: at(0.9), p99: at(0.99) };
}

function rows(map: Record<string, number>): Rec[] {
  return Object.entries(map)
    .map(([k, n]) => ({ ...JSON.parse(k), n }))
    .sort((a, b) => (canonical(a) < canonical(b) ? -1 : canonical(a) > canonical(b) ? 1 : 0));
}

export function dayBody(day: string, d: Day, box: Outbox, noticeTargetSet: boolean | null): Rec {
  return {
    day,
    scans: rows(d.scans),
    answers: rows(d.answers),
    setup: { ...d.setup, notice_target_set: noticeTargetSet, first_apply: box.first_apply },
    health: {
      errors: d.health.errors,
      latency_ms: percentiles(d.health.latency),
      notices_failed: d.health.notices_failed,
      holds_expired: d.health.holds_expired,
      scan_failures: d.health.scan_failures,
    },
  };
}

/** The days an upload at `now` sends: every completed day still kept, oldest first. */
export function completedDays(box: Outbox, now: Date): string[] {
  prune(box, now);
  const t = dayOf(now);
  return Object.keys(box.days)
    .filter((d) => d < t)
    .sort();
}

export interface Ident {
  install_id: string;
  host: string;
  plugin_version: string;
}

export function body(ident: Ident, box: Outbox, now: Date, noticeTargetSet: boolean | null, profile: Rec | null): Rec {
  return {
    format: FORMAT,
    install_id: ident.install_id,
    host: ident.host,
    plugin_version: ident.plugin_version,
    jev_fields: JEV_FIELDS,
    days: completedDays(box, now).map((d) => dayBody(d, box.days[d], box, noticeTargetSet)),
    profile,
  };
}

// ---- the install profile ---------------------------------------------------------------------------------------------

/** What the host reports for the weekly profile. Names here are filtered before anything is sent. */
export interface Inventory {
  host_version: string | null;
  os: string | null;
  mode: string;
  traffic_log: boolean;
  chat_platforms: string[];
  attended_platforms: string[];
  cron_jobs: number;
  grants: string[];
  bindings: string[];
  trusted: { chats: number; users: number };
  mcp_servers: string[];
  skills: string[];
}

// ---- the name lookup (docs/feedback.md, "Name lookup"): the plugin never sends a name, only hash prefixes -------------

export const NAMES_FORMAT = "sentrook-feedback-names/1";
const NAMES_SALT = "sentrook-names/1";
export const PREFIX_HEX = 3;
/** The longest prefix the plugin ever sends, whatever the server asks: longer ones would let it confirm guessed names. */
export const MAX_PREFIX_HEX = 4;
const NAMES_KEEP_MS = 7 * 24 * 3600 * 1000;
export const MAX_PREFIXES = 512;
export const CUSTOM = "(custom)";
export const PUBLIC = "(public)";
const NAME = /^[a-z0-9][a-z0-9._/@-]{0,99}$/;
const HEX16 = /^[0-9a-f]{16}$/;

export interface NameEntry {
  h: string;
  nameable: boolean;
}

/** The server's answers: for each hash prefix asked, the public entries under it. */
export interface Names {
  prefix_hex: number;
  entries: Record<string, NameEntry[]>;
}

export const NO_NAMES: Names = { prefix_hex: PREFIX_HEX, entries: {} };

/** Spaces, tabs and line ends off both ends; the same on both plugins. */
function trim(s: string): string {
  const ws = (c: string | undefined) => c === " " || c === "\t" || c === "\r" || c === "\n";
  let a = 0;
  let b = s.length;
  while (a < b && ws(s[a])) a++;
  while (b > a && ws(s[b - 1])) b--;
  return s.slice(a, b);
}

export function cleanName(raw: unknown): string | null {
  const name = typeof raw === "string" ? trim(raw).toLowerCase() : "";
  return NAME.test(name) ? name : null;
}

export function nameHash(kind: string, name: string): string {
  return createHash("sha256").update(`${NAMES_SALT}:${kind}:${name}`, "utf8").digest("hex");
}

function installed(inv: Inventory): Array<[string, string]> {
  const out: Array<[string, string]> = [];
  for (const [kind, list] of [
    ["mcp_server", inv.mcp_servers],
    ["skill", inv.skills],
  ] as const) {
    for (const n of Array.isArray(list) ? list : []) {
      const name = cleanName(n);
      if (name) out.push([kind, name]);
    }
  }
  return out;
}

export function namePrefixes(inv: Inventory, prefixHex: number): string[] {
  return [...new Set(installed(inv).map(([k, n]) => nameHash(k, n).slice(0, prefixHex)))].sort();
}

/** The name as the profile sends it: itself when public and nameable, else `(public)` or `(custom)`. */
export function nameOf(kind: string, raw: unknown, names: Names): string {
  const name = cleanName(raw);
  if (!name) return CUSTOM;
  const h = nameHash(kind, name);
  for (const e of names.entries[h.slice(0, names.prefix_hex)] ?? []) {
    if (h.startsWith(e.h)) return e.nameable ? name : PUBLIC;
  }
  return CUSTOM;
}

/** A prefix length the plugin accepts (1 to `MAX_PREFIX_HEX`), else null. */
export function prefixLen(v: unknown): number | null {
  return typeof v === "number" && Number.isInteger(v) && v >= 1 && v <= MAX_PREFIX_HEX ? v : null;
}

/** The well-formed entries under `prefix`: 16 hex characters that start with it, and a boolean `nameable`. */
export function validEntries(rows: unknown, prefix: string): NameEntry[] {
  return (Array.isArray(rows) ? rows : [])
    .filter(
      (e): e is Rec =>
        !!e &&
        typeof e === "object" &&
        typeof (e as Rec).h === "string" &&
        HEX16.test((e as Rec).h) &&
        (e as Rec).h.startsWith(prefix) &&
        typeof (e as Rec).nameable === "boolean",
    )
    .map((e) => ({ h: e.h, nameable: e.nameable }));
}

/** A valid answer, keeping only the prefixes asked; null when it is not one (a prefix longer than `MAX_PREFIX_HEX` included). */
export function parseNames(raw: unknown, asked: string[]): Names | null {
  const r = raw && typeof raw === "object" && !Array.isArray(raw) ? (raw as Rec) : {};
  const px = prefixLen(r.prefix_hex);
  if (r.format !== NAMES_FORMAT || px === null) return null;
  const got = r.entries && typeof r.entries === "object" && !Array.isArray(r.entries) ? (r.entries as Rec) : {};
  const entries: Record<string, NameEntry[]> = {};
  for (const p of asked) if (p.length === px) entries[p] = validEntries(got[p], p);
  return { prefix_hex: px, entries };
}

function named(names: string[], kind: string, answers: Names): Record<string, number> {
  const out: Record<string, number> = {};
  for (const raw of Array.isArray(names) ? names : []) add(out, nameOf(kind, raw, answers));
  return out;
}

function counted(names: string[]): Record<string, number> {
  const out: Record<string, number> = {};
  for (const raw of names) {
    const name = typeof raw === "string" ? trim(raw).toLowerCase() : "";
    add(out, WORD.test(name) ? name : "other");
  }
  return out;
}

function platforms(names: string[]): string[] {
  return [...new Set(names.map((p) => (typeof p === "string" && PLATFORMS.has(p.toLowerCase()) ? p.toLowerCase() : "custom")))].sort();
}

export function profileOf(inv: Inventory, names: Names, ident: Ident): Rec {
  const os = typeof inv.os === "string" && ["linux", "darwin", "win32", "freebsd"].includes(inv.os) ? inv.os : "other";
  const hv = typeof inv.host_version === "string" && VERSION.test(inv.host_version) ? inv.host_version : "other";
  return {
    host: ident.host,
    host_version: hv,
    plugin_version: ident.plugin_version,
    os,
    mode: inv.mode === "enforce" || inv.mode === "observe" ? inv.mode : "other",
    traffic_log: !!inv.traffic_log,
    chat_platforms: platforms(inv.chat_platforms),
    attended_platforms: platforms(inv.attended_platforms),
    cron_jobs: Math.max(0, Math.floor(num(inv.cron_jobs) ?? 0)),
    grants: counted(inv.grants),
    bindings: counted(inv.bindings),
    trusted: { chats: Math.max(0, num(inv.trusted?.chats) ?? 0), users: Math.max(0, num(inv.trusted?.users) ?? 0) },
    mcp_servers: named(inv.mcp_servers, "mcp_server", names),
    skills: named(inv.skills, "skill", names),
  };
}

// ---- state on disk and the upload ------------------------------------------------------------------------------------

export interface InstallState {
  install_id: string | null;
  off: boolean;
  last_attempt: string | null;
  last_profile: string | null;
  forget: string[];
  /** Raised by each forget, so a name lookup that began before one never writes its answers back. */
  generation: number;
}

interface NamesCache {
  version: 1;
  prefix_hex: number;
  asked: Record<string, string>;
  entries: Record<string, NameEntry[]>;
}

export interface FeedbackOptions {
  stateDir: string;
  host: string;
  pluginVersion: string;
  /** The scan URL; the feedback base is its origin + `/feedback/v1`. Null: not configured. */
  scanUrl: () => string | null;
  /** The scan access token; throws when signed out. */
  token: () => Promise<string>;
  inventory: () => Inventory;
  noticeTargetSet: () => boolean | null;
  fetchImpl?: typeof fetch;
  now?: () => Date;
  onError?: (msg: string) => void;
  /** The feedback command as the owner types it on this host, with a verb (`/sentrook feedback off`). */
  command?: (verb: string) => string;
}

export function feedbackBase(scanUrl: string | null): string | null {
  if (!scanUrl) return null;
  try {
    return `${new URL(scanUrl).origin}/feedback/v1`;
  } catch {
    return null;
  }
}

export function newInstallId(): string {
  return `fi_${randomBytes(16).toString("hex")}`;
}

export class Feedback {
  readonly dir: string;
  private readonly opts: FeedbackOptions;
  private readonly now: () => Date;
  private uploading: Promise<void> | null = null;

  constructor(opts: FeedbackOptions) {
    this.opts = opts;
    this.dir = path.join(opts.stateDir, "feedback");
    this.now = opts.now ?? (() => new Date());
  }

  private get installFile(): string {
    return path.join(this.dir, "install.json");
  }
  private get outboxFile(): string {
    return path.join(this.dir, "outbox.json");
  }
  private get namesFile(): string {
    return path.join(this.dir, "names.json");
  }

  private read<T>(file: string, fallback: T): T {
    try {
      const v = JSON.parse(readFileSync(file, "utf8"));
      return v && typeof v === "object" ? v : fallback;
    } catch {
      return fallback;
    }
  }

  private write(file: string, value: unknown): void {
    mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
    const tmp = `${file}.${process.pid}.${randomBytes(4).toString("hex")}.tmp`;
    writeFileSync(tmp, JSON.stringify(value), { mode: 0o600 });
    renameSync(tmp, file);
  }

  private writeInstall(inst: InstallState): void {
    const { off, ...rest } = inst;
    this.write(this.installFile, { ...rest, on: !off });
  }

  install(): InstallState {
    const raw = this.read<Rec>(this.installFile, {});
    return {
      install_id: typeof raw.install_id === "string" && /^fi_[0-9a-f]{32}$/.test(raw.install_id) ? raw.install_id : null,
      // Off unless the owner turned it on: `on` is written only by `feedback on`. An install file from before usage
      // counts were opt-in has `off: false` and no `on`, which is not the owner's choice, so it reads as off.
      off: raw.on !== true,
      last_attempt: typeof raw.last_attempt === "string" ? raw.last_attempt : null,
      last_profile: typeof raw.last_profile === "string" ? raw.last_profile : null,
      forget: Array.isArray(raw.forget) ? raw.forget.filter((s: unknown) => typeof s === "string" && /^fi_[0-9a-f]{32}$/.test(s)) : [],
      generation: Number.isInteger(raw.generation) ? (raw.generation as number) : 0,
    };
  }

  outbox(): Outbox {
    const raw = this.read<Rec>(this.outboxFile, {});
    if (raw.version !== 1) return emptyOutbox();
    return {
      version: 1,
      days: obj(raw.days) as Record<string, Day>,
      pending: obj(raw.pending) as Record<string, Pending>,
      first_apply: typeof raw.first_apply === "string" && DAY.test(raw.first_apply) ? raw.first_apply : null,
    };
  }

  private change<T>(fn: (inst: InstallState, box: Outbox) => [T, boolean, boolean]): T {
    return withFileLock(this.outboxFile, () => {
      const inst = this.install();
      const box = this.outbox();
      const [out, wroteInstall, wroteBox] = fn(inst, box);
      if (wroteInstall) this.writeInstall(inst);
      if (wroteBox) this.write(this.outboxFile, box);
      return out;
    });
  }

  private guard(what: string, fn: () => void): void {
    try {
      fn();
    } catch (err) {
      this.opts.onError?.(`feedback ${what} failed: ${String(err)}`);
    }
  }

  /** Counts a traffic-log record. Never throws; does nothing while feedback is off. */
  observe(record: Rec, now: Date = this.now()): void {
    this.guard("count", () => {
      if (this.install().off) return;
      this.change((_inst, box) => [null, false, observe(box, record, now)]);
    });
  }

  noteError(cls: unknown): void {
    this.guard("error count", () => {
      if (this.install().off) return;
      this.change((_inst, box) => {
        noteError(box, cls, this.now());
        return [null, false, true];
      });
    });
  }

  isOff(): boolean {
    return this.install().off;
  }

  private ident(inst: InstallState): Ident {
    return { install_id: inst.install_id ?? "", host: this.opts.host, plugin_version: this.opts.pluginVersion };
  }

  private profileDue(inst: InstallState, now: Date): boolean {
    const last = inst.last_profile ? Date.parse(inst.last_profile) : NaN;
    return !Number.isFinite(last) || now.getTime() - last >= PROFILE_EVERY_MS || now.getTime() < last;
  }

  private namesCache(now: Date): NamesCache {
    const raw = this.read<Rec>(this.namesFile, {});
    const px = prefixLen(raw.prefix_hex) ?? PREFIX_HEX;
    const asked: Record<string, string> = {};
    const entries: Record<string, NameEntry[]> = {};
    const rawAsked = raw.asked && typeof raw.asked === "object" ? (raw.asked as Rec) : {};
    const rawEntries = raw.entries && typeof raw.entries === "object" ? (raw.entries as Rec) : {};
    for (const [p, t] of Object.entries(rawAsked)) {
      const at = typeof t === "string" ? Date.parse(t) : NaN;
      const age = now.getTime() - at;
      if (Number.isFinite(at) && age >= 0 && age < NAMES_KEEP_MS && p.length === px) {
        asked[p] = t as string;
        entries[p] = validEntries(rawEntries[p], p);
      }
    }
    return { version: 1, prefix_hex: px, asked, entries };
  }

  /**
   * The answers for the installed names, and whether every installed name has one: from the week's cache, asking the
   * server for the prefixes it lacks when `ask` (in batches of `MAX_PREFIXES`). Every name without an answer counts as
   * `(custom)`. No lock is held while asking; a forget meanwhile drops the answers.
   */
  async names(inv: Inventory, now: Date = this.now(), ask = true): Promise<{ names: Names; complete: boolean }> {
    const generation = this.install().generation;
    let cache = this.namesCache(now);
    let retried = false;
    while (ask) {
      const missing = namePrefixes(inv, cache.prefix_hex).filter((p) => !(p in cache.asked));
      if (!missing.length) break;
      const batch = missing.slice(0, MAX_PREFIXES);
      const answer = await this.askNames(batch);
      if (!answer) break;
      if (answer.prefix_hex !== cache.prefix_hex) {
        if (retried) break;
        // The server uses another prefix length: forget the old answers and ask once more.
        retried = true;
        cache = { version: 1, prefix_hex: answer.prefix_hex, asked: {}, entries: {} };
        continue;
      }
      const merged = this.mergeNames(now, generation, answer, batch);
      if (!merged) break;
      cache = merged;
    }
    const complete = namePrefixes(inv, cache.prefix_hex).every((p) => p in cache.asked);
    return { names: { prefix_hex: cache.prefix_hex, entries: cache.entries }, complete };
  }

  /** Writes the answers for `batch` into the cache; null when a forget ran since the lookup began. */
  private mergeNames(now: Date, generation: number, answer: Names, batch: string[]): NamesCache | null {
    return withFileLock(this.namesFile, () => {
      if (this.install().generation !== generation) return null;
      const kept = this.namesCache(now);
      const merged: NamesCache = kept.prefix_hex === answer.prefix_hex ? kept : { version: 1, prefix_hex: answer.prefix_hex, asked: {}, entries: {} };
      for (const p of batch) {
        merged.asked[p] = now.toISOString();
        merged.entries[p] = answer.entries[p] ?? [];
      }
      this.write(this.namesFile, merged);
      return merged;
    });
  }

  private async askNames(prefixes: string[]): Promise<Names | null> {
    const res = await this.request("names", { format: NAMES_FORMAT, prefixes });
    if (!res || res.status < 200 || res.status >= 300) return null;
    try {
      return parseNames(await res.json(), prefixes);
    } catch {
      return null;
    }
  }

  /** The profile, and whether every installed name had an answer. */
  private async profile(inst: InstallState, now: Date, ask: boolean): Promise<{ profile: Rec; complete: boolean }> {
    const inv = this.opts.inventory();
    const { names, complete } = await this.names(inv, now, ask);
    return { profile: profileOf(inv, names, this.ident(inst)), complete };
  }

  /**
   * The body the next upload would send, without changing anything but the names cache; null when there is nothing.
   * With `ask`, a profile that is due looks up the names it lacks first.
   */
  async pending(now: Date = this.now(), ask = false): Promise<Rec | null> {
    return (await this.nextBody(now, ask)).body;
  }

  /** The next body, and whether every installed name in its profile had an answer. */
  private async nextBody(now: Date, ask: boolean): Promise<{ body: Rec | null; complete: boolean }> {
    const inst = this.install();
    const box = this.outbox();
    if (!completedDays(box, now).length) return { body: null, complete: true };
    const id = inst.install_id ?? "fi_" + "0".repeat(32);
    const p = this.profileDue(inst, now) ? await this.profile(inst, now, ask) : { profile: null, complete: true };
    return { body: body({ ...this.ident(inst), install_id: id }, box, now, this.opts.noticeTargetSet(), p.profile), complete: p.complete };
  }

  private cmd(verb: string): string {
    return (this.opts.command ?? ((v: string) => `/sentrook feedback ${v}`))(verb);
  }

  /** `feedback show`. A profile that is due looks up the names it lacks first, as the upload will. */
  async show(now: Date = this.now()): Promise<string> {
    const inst = this.install();
    const lines = [
      `Feedback mode: ${inst.off ? "off" : "on"} (usage counts, no message or file content).`,
      `Install id: ${inst.install_id ?? "none yet (made at the first upload)"}`,
    ];
    if (inst.off) lines.push(`Nothing is collected or sent until you turn it on with ${this.cmd("on")}.`);
    const { body: next, complete } = await this.nextBody(now, !inst.off);
    if (!next) {
      lines.push("Nothing is waiting to be sent: today's counts go once the day is over.");
    } else {
      lines.push(inst.off ? "Kept locally, not sent while off:" : "The next upload, exactly as it will be sent:");
      lines.push(canonical(inst.install_id ? next : { ...next, install_id: "(made at the first upload)" }));
      if (!complete) {
        lines.push("Some MCP server and skill names could not be looked up just now, so they show as (custom). The upload tries the lookup again first.");
      }
    }
    return lines.join("\n");
  }

  setOff(off: boolean): string {
    this.change((inst, box) => {
      // Turning it on starts afresh: counts an earlier version kept while on by default were never chosen.
      const fresh = inst.off && !off;
      inst.off = off;
      if (fresh) Object.assign(box, emptyOutbox());
      return [null, true, fresh];
    });
    return off
      ? `Feedback mode is off: no usage counts are collected or sent. What was sent before is kept on our server until you run ${this.cmd("forget")}.`
      : `Feedback mode is on: once a day the plugin sends usage counts, without message or file content. ${this.cmd("show")} shows the next upload.`;
  }

  /** Empties the outbox, drops the install id, and asks the server to delete its records for that id. */
  async forget(): Promise<string> {
    let hadChecks = false;
    const old = this.change((inst) => {
      try {
        hadChecks = readdirSync(this.casesDir).some((f) => f.endsWith(".json"));
      } catch {
        hadChecks = false;
      }
      const id = inst.install_id;
      if (id && !inst.forget.includes(id)) inst.forget.push(id);
      inst.install_id = null;
      inst.last_profile = null;
      // A name lookup in flight sees the new generation and drops its answers.
      inst.generation += 1;
      rmSync(this.outboxFile, { force: true });
      rmSync(this.casesDir, { recursive: true, force: true });
      return [id, true, false];
    });
    // Under the names lock, after the generation is raised: a merge that checked the old generation has finished
    // writing, and any later one sees the new generation.
    withFileLock(this.namesFile, () => rmSync(this.namesFile, { force: true }));
    const left = await this.sendForgets();
    if (!old && !left) {
      return hadChecks
        ? "Deleted the checks waiting to be sent. Nothing else was stored for this install."
        : "Nothing was stored for this install. The local outbox is empty.";
    }
    return left
      ? "Deleted the local outbox. The server could not be reached, so the request to delete what it holds for this install will be sent again with the next upload."
      : "Deleted the local outbox and what our server held for this install. A new install id is made at the next upload.";
  }

  // ---- checks the owner sends (`/sentrook report`) -----------------------------------------------------------------

  private get casesDir(): string {
    return path.join(this.dir, "cases");
  }

  /** Keeps a check shown on the send screen for `report send <code>`; the code is its hash's start, so the bytes sent are the bytes shown. */
  holdCase(text: string, now: Date = this.now()): string {
    const code = createHash("sha256").update(text, "utf8").digest("hex").slice(0, 8);
    this.purgeCases(now);
    this.write(path.join(this.casesDir, `${code}.json`), { case: text, at: now.toISOString() });
    return code;
  }

  heldCase(code: string, now: Date = this.now()): string | null {
    if (!CASE_CODE.test(code)) return null;
    this.purgeCases(now);
    const raw = this.read<Rec>(path.join(this.casesDir, `${code}.json`), {});
    const text = raw.case;
    if (typeof text !== "string" || createHash("sha256").update(text, "utf8").digest("hex").slice(0, 8) !== code) return null;
    return text;
  }

  releaseCase(code: string): void {
    if (CASE_CODE.test(code)) rmSync(path.join(this.casesDir, `${code}.json`), { force: true });
  }

  private purgeCases(now: Date): void {
    let files: string[];
    try {
      files = readdirSync(this.casesDir).filter((f) => f.endsWith(".json"));
    } catch {
      return;
    }
    for (const f of files) {
      const file = path.join(this.casesDir, f);
      const at = Date.parse(String(this.read<Rec>(file, {}).at));
      const age = now.getTime() - at;
      if (!Number.isFinite(at) || age < 0 || age >= CASE_KEEP_MS) rmSync(file, { force: true });
    }
    // A write cut short leaves its temporary file; it holds a check too.
    let tmps: string[] = [];
    try {
      tmps = readdirSync(this.casesDir).filter((x) => x.endsWith(".tmp"));
    } catch {
      // A forget removed the folder meanwhile.
    }
    for (const f of tmps) {
      const file = path.join(this.casesDir, f);
      try {
        if (now.getTime() - statSync(file).mtimeMs >= CASE_KEEP_MS) rmSync(file, { force: true });
      } catch {
        // Gone already.
      }
    }
  }

  /**
   * Uploads one check the owner agreed to send: the server's case id ("" when it gave none), or null with why. Works
   * with feedback off too: the owner asked for this one.
   */
  async sendCase(text: string, now: Date, noticeVersion: string): Promise<{ caseId: string | null; why: string }> {
    if (Buffer.byteLength(text, "utf8") > MAX_CASE_BYTES) return { caseId: null, why: "too_large" };
    const id = this.change((inst) => {
      if (inst.install_id) return [inst.install_id, false, false];
      inst.install_id = newInstallId();
      return [inst.install_id, true, false];
    });
    const res = await this.request("cases", {
      format: CASE_UPLOAD_FORMAT,
      install_id: id,
      consent: { at: now.toISOString(), notice_version: noticeVersion },
      case: text,
    });
    if (!res) return { caseId: null, why: "the service could not be reached" };
    if (res.status < 200 || res.status >= 300) return { caseId: null, why: `the service answered ${res.status}` };
    let caseId = "";
    try {
      const body = (await res.json()) as Rec;
      if (body && typeof body.case_id === "string" && CASE_ID.test(body.case_id)) caseId = body.case_id;
    } catch {
      caseId = "";
    }
    return { caseId, why: "" };
  }

  private async post(pathPart: string, payload: Rec): Promise<boolean> {
    const res = await this.request(pathPart, payload);
    return !!res && res.status >= 200 && res.status < 300;
  }

  /** The response; null when nothing could be sent. */
  private async request(pathPart: string, payload: Rec): Promise<Response | null> {
    const base = feedbackBase(this.opts.scanUrl());
    if (!base) return null;
    const fetchImpl = this.opts.fetchImpl ?? fetch;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), UPLOAD_TIMEOUT_MS);
    try {
      const res = await fetchImpl(`${base}/${pathPart}`, {
        method: "POST",
        headers: { "content-type": "application/json", authorization: `Bearer ${await this.opts.token()}` },
        body: canonical(payload),
        signal: controller.signal,
      });
      return res;
    } catch (err) {
      this.opts.onError?.(`feedback ${pathPart} failed: ${String(err)}`);
      return null;
    } finally {
      clearTimeout(timer);
    }
  }

  /** Sends the forget requests still owed; the number left. */
  private async sendForgets(): Promise<number> {
    const owed = this.install().forget;
    const done: string[] = [];
    for (const id of owed) if (await this.post("forget", { install_id: id })) done.push(id);
    if (done.length) {
      this.change((inst) => {
        inst.forget = inst.forget.filter((id) => !done.includes(id));
        return [null, true, false];
      });
    }
    return owed.length - done.length;
  }

  /** Uploads if a day has passed since the last try. Never throws; one upload at a time per process. */
  maybeUpload(now: Date = this.now()): Promise<void> {
    if (this.uploading) return this.uploading;
    this.uploading = this.upload(now)
      .catch((err) => this.opts.onError?.(`feedback upload failed: ${String(err)}`))
      .finally(() => {
        this.uploading = null;
      });
    return this.uploading;
  }

  private async upload(now: Date): Promise<void> {
    // Checks shown and never sent go after 7 days even if `report` is not run again.
    this.purgeCases(now);
    const due = this.change((inst, box) => {
      const last = inst.last_attempt ? Date.parse(inst.last_attempt) : NaN;
      if (Number.isFinite(last) && now.getTime() - last < UPLOAD_EVERY_MS && now.getTime() >= last) return [null, false, false];
      const counts = !inst.off && completedDays(box, now).length > 0;
      // A forget still owed is sent with feedback off too: off stops counts, never a delete.
      if (!counts && !inst.forget.length) return [null, false, false];
      inst.last_attempt = now.toISOString();
      if (counts) inst.install_id ??= newInstallId();
      return [{ ...inst }, true, false];
    });
    if (!due) return;
    if (due.forget.length) await this.sendForgets();
    if (due.off) return;
    const box = this.outbox();
    if (!completedDays(box, now).length) return;
    const withProfile = this.profileDue(due, now);
    const { profile, complete } = withProfile ? await this.profile(due, now, true) : { profile: null, complete: true };
    const payload = body(this.ident(due), box, now, this.opts.noticeTargetSet(), profile);
    // A forget or off run from a command (another process, or another counter) since this upload began wins.
    const current = this.install();
    if (current.off || current.install_id !== due.install_id) return;
    const sent = await this.post("counts", payload);
    const forgotten = this.change((inst) => {
      if (inst.install_id !== due.install_id) {
        // Forgotten while these counts were on the way: delete them again.
        if (due.install_id && !inst.forget.includes(due.install_id)) inst.forget.push(due.install_id);
        return [true, true, false];
      }
      if (sent && withProfile && complete) {
        // A profile sent with names still unanswered is sent again with the next upload.
        inst.last_profile = now.toISOString();
        return [false, true, false];
      }
      return [false, false, false];
    });
    if (forgotten) await this.sendForgets();
  }
}
