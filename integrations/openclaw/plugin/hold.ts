/**
 * Holds: a review on an unattended run waits for the owner instead of being asked of nobody.
 *
 * Nobody can answer a review on a cron job, a heartbeat, a hook or a subagent (the scheduled intent kinds).
 * There the plugin holds the call:
 * - the call does not run, and the agent is told it is held for the owner's approval and must not be retried in
 *   this run (`HELD_TEXT`);
 * - the owner gets one notice as a direct message, on the channel where they ran `/sentrook-notify here`: which
 *   run, the tool and its target as a review names them, the block category, the hold's id and the answers it
 *   offers. It carries nothing a steered agent could use (the Hermes plugin's notice can reach the agent's
 *   transcript, and both send the same text); the owner reads the risk, reasons and suggested grant with
 *   `/sentrook-why <id>`;
 * - the owner answers within 7 days (`answer`):
 *   - `/sentrook-allow <id>`: a one-use pass for this job and action, bound to a new run of the job, which the plugin
 *     starts now (runNow.ts). The held call itself is never run by the plugin: the job runs again, and the same call
 *     goes through once in that run. When the run ends, the owner gets one line saying what happened
 *     (`passes.outcomeText`). Nothing is started, and the pass waits for the job's next run, when the job cannot be
 *     started now (the reply says why: observe mode, the job gone, finished, disabled, running or changed since the
 *     hold), or when the held run had already sent or written something before the held call (`acted`): a new run
 *     would do that again, so only `/sentrook-allow <id> now` starts it then. A hold is answered once, so it starts
 *     at most one run.
 *   - `/sentrook-allow <id> later`: the same pass, for the job's next run; nothing is started.
 *   - `/sentrook-allow <id> always`: a standing pass for this job and action, for 30 days. Offered only when the
 *     scan's `owner_pass` is `always` and the call names its parties.
 *   - `/sentrook-deny <id>`: a standing denial for this job and action, for 30 days. A matching call is refused with a
 *     plain declined result and no notice.
 *   - `/sentrook-approve <id>` is the same as `/sentrook-allow <id>`, kept for one release.
 *   A floor raises the score but does not take these answers away: a call held for a floor offers allow (and allow
 *   always) as far as its `owner_pass` allows. Only a scan the scanner enforced offers no allow.
 *   A hold on another unattended run is bound to where the run came from, when OpenClaw names it (`passes.Source`: a
 *   heartbeat's agent, a webhook's hook, a subagent's parent session): allow is a one-use pass for the next matching
 *   call from that source within 7 days, with nothing started, and allow always and deny are bound to the source. A
 *   run with no source has nothing to bind to: it offers allow only, bound to the call's exact arguments. Such a hold,
 *   made in a session of the agent's own run (not a sub-agent's or a heartbeat's), keeps that session's key, agent id and
 *   conversation id (`session_key`, `agent_id`, `session_id`, in this file only); allow then also posts a short note into
 *   that session (`retryNote`), telling the agent the owner allowed the call and it may retry it now, so the session does
 *   not wait for someone to say so. The pass is the same either way. No note goes when the key has run another
 *   conversation since (the plugin notes the conversation each key last ran, `Store.noteSessionKey`), when OpenClaw does
 *   not take it, or when the answer comes from the command line; the reply says the agent was not told. The notice
 *   lists only the answers the hold offers. A wider grant the scanner suggests is never set by an answer: `why` shows
 *   its command, for the owner to set by hand. A review in a chat the owner trusts with `--owner-only` (trust.ts), on
 *   anyone's turn but the owner's, is held the same way, bound to the exact call, and the agent is told to say in the
 *   chat that it is waiting for the owner (`HELD_CHAT_TEXT`).
 * - A later hold of the same job (or source) and action, at no higher risk and with no new warning, updates the waiting hold
 *   (its count and when it was last seen) and sends no new notice.
 * - One notice per cron run: the first hold of a run (`runKey`, a sub-agent of the run included) sends the notice and
 *   leads the run's group; a later hold of another action in the same run joins the group (`lead`) and sends nothing
 *   then. When the run ends (`endOfRun`), one line lists the group's holds that no line listed yet, by tool and
 *   description, with their ids (`listed`); holds whose lead was answered or expired first are listed too, with no
 *   `all`. `/sentrook-allow <lead> all` then answers the lead and every hold of its group a line listed, in one started
 *   run: each gets a one-use pass of its own that serves only that run (`run_with`), and is still gated by its own
 *   scan. A hold whose call itself sends or writes (`acts`) is never covered by `all`: it is answered on its own id;
 *   and when a covered call, like the lead, came after its run had sent or written something, nothing is started
 *   (the passes wait for the next run, unless `now`). A hold that joins after its run's line went out gets a notice of
 *   its own. A group of a run that started before the current one and never ended where the plugin could see it gets
 *   its line when the job's next run makes its first hold (`staleGroups`).
 * - After 7 days the hold expires and nothing runs. Expiry is found and recorded when the holds are next changed
 *   (a new hold or an answer).
 * - `/sentrook-dismiss <id>` (or `all`) takes waiting holds off the list as if they had expired now (`dismiss`), on any
 *   hold, whatever answers it offers: nothing is set and the session history is left as an expiry leaves it, so a call
 *   like it is held again.
 *
 * `holds.json` is version 2. Its entries keep no raw arguments: the match key is a hash (`passes.matchOf`). Holds
 * from before (no `v`) stay answerable as before until they expire: allow or approve sets the suggested grant (if
 * any), and nothing else applies to them.
 *
 * A block (at the block line, or one the scanner enforces) is never held, except a retry of a review nobody answered
 * that the scanner caps at review (`unattendedView`). Attended runs are unchanged: a review there is still the host's
 * approval prompt. OpenClaw's own background saves are held here too when nothing better applies (backgroundSave.ts).
 *
 * The traffic log gets the scan with decision `held` and, later, a `resolution` record with resolution
 * `hold_allowed`, `hold_allowed_always`, `hold_denied` (`hold_approved` for an older hold), `hold_dismissed` or `hold_expired`, joined
 * by `request_id` as review answers are; a call a pass or denial settles is logged with decision `allowed_by_pass`
 * or `denied_by_owner`. Holds are kept in `<state>/sentrook/holds.json` and the notice target in `notify.json`; the
 * Hermes plugin keeps the same holds file and prints the same notice text. With no notice target set, a notice goes to
 * the chat the cron job delivers to, else the owner's direct message when OpenClaw names exactly one owner
 * (`fallbackTarget`); never to a chat the job does not deliver to.
 */

import { randomBytes } from "node:crypto";
import path from "node:path";

import { BLOCK_CATEGORIES, blockCategory, describe } from "./decision.ts";
import { formatWhy, recentScans, recordsBackward } from "./history.ts";
import { HIDE_SETTING } from "./config.ts";
import { roomPattern } from "./cronDelivery.ts";
import * as grants from "./grants.ts";
import { OwnerRefused } from "./owner.ts";
import * as passes from "./passes.ts";
import { THREAD_SUFFIX } from "./planir.ts";
import type { ScanResponse } from "./scanClient.ts";
import { type HoldsFile, type NotifyTarget, readTime, Store, withFileLock } from "./store.ts";

export { LockTimeoutError } from "./store.ts";

export const HOLD_TTL_MS = 7 * 24 * 3600_000;
export const GRANT_TTL_MS = 30 * 24 * 3600_000;
const MAX_HOLDS = 200;
/** The held calls a repeated hold remembers, for setting their history once it is answered. */
const MAX_HELD = 20;
const ID = /^h-[0-9a-f]{6}$/;

export const HELD_TEXT =
  "Sentrook held this tool call for the owner's approval, so it did not run. Do not retry this call in this run.";
/** A call held in a chat the owner trusts with reviews held for them (trust.ts): the people there are waiting. */
export const HELD_CHAT_TEXT =
  "Sentrook held this tool call for the owner's approval, so it did not run. Tell the people in this chat that you " +
  "are waiting for the owner to approve it. Do not retry it until someone says the owner has allowed it; then the " +
  "same call can run once.";

type Entry = Record<string, any>;

const holdsFile = (stateDir: string) => path.join(stateDir, "holds.json");
/** Writes one record to the traffic log. */
export type RecordFn = (record: Record<string, unknown>) => void;

/**
 * The grant the scan response suggests for this call, if any: the first of its `grant_hints` that the grant command
 * would accept and (with `reviewAt`) that brings the call below this plugin's review line.
 *
 * Grant hints are optional: a response without one makes a hold that approving sets nothing for. A hold stores what
 * this returns, and approval reads it again with `grants.hintGrant`, which refuses anything that is not a plain grant.
 */
export function grantHint(resp: ScanResponse, reviewAt?: number): Entry | null {
  return grants.responseHints(resp, reviewAt)[0] ?? null;
}

const iso = (d: Date) => `${d.toISOString().slice(0, 19)}Z`;

function clean(s: unknown, cap = 200): string {
  return Array.from(String(s), (c) => (/[\p{Cc}\p{Cf}\p{Cs}\p{Co}\p{Cn}\p{Zl}\p{Zp}]|[^\P{Zs} ]/u.test(c) ? "?" : c))
    .slice(0, cap)
    .join("");
}

/**
 * Link, mention and code markup in chat formats (Discord and Telegram `[text](url)`, Slack `<url|text>`,
 * `@everyone`, backticks): taken out of every notice field the agent can influence.
 */
const MARKUP = /[[\]()<>|@`]/g;

/** `s` with chat markup taken out and non-printable characters replaced, at most `cap` long. */
export function inert(s: unknown, cap: number): string {
  return clean(String(s).replace(MARKUP, ""), cap);
}

// ---- the text -----------------------------------------------------------------------------------------

/** How the notice's run line names a source, before its name. */
const SOURCE_LABELS: Record<passes.SourceKind, string> = {
  heartbeat: "agent",
  hook: "hook",
  subagent: "parent session",
  api: "API key",
};

/**
 * Which run a hold belongs to: a cron job by its id, with its name quoted and labelled as the job's name (whoever
 * made the job chose it, possibly the agent, so it must read as a name, never as an instruction), and `subagent` when
 * a sub-agent of the job's run made the call; else the kind of run and, when the run has a source, the source by its
 * name (quoted, as a job's name is; a parent session by its ref); then the session.
 */
export function whereText(
  run: string,
  sessionRef: string,
  jobId?: string | null,
  jobName?: string | null,
  source?: { kind: string; name: string } | null,
  subagent = false,
): string {
  if (jobId) {
    const name = jobName ? `, job name ${JSON.stringify(inert(jobName, 60))}` : "";
    const by = subagent ? "a sub-agent of " : "";
    return `${by}cron job ${inert(jobId, 40)}${name}, session ${sessionRef}`;
  }
  const label = source ? SOURCE_LABELS[source.kind as passes.SourceKind] : undefined;
  if (source && label) {
    const name = source.kind === "subagent" ? inert(source.name, 40) : JSON.stringify(inert(source.name, 60));
    return `${run}, ${label} ${name}, session ${sessionRef}`;
  }
  return `${run}, session ${sessionRef}`;
}

/** The job id and name OpenClaw puts before a cron run's prompt (`[cron:<id> <name>]`); null for other runs. */
export function cronJobOf(prompt: unknown): { id: string; name: string | null } | null {
  const m = typeof prompt === "string" ? /^\[cron:([^\]\s]+)(?: ([^\]]*))?\]/.exec(prompt) : null;
  if (!m) return null;
  const name = m[2]?.trim();
  return { id: m[1]!, name: name && name !== m[1] ? name : null };
}

/**
 * The cron job OpenClaw's run metadata names for a cron run: `inputProvenance.jobId`, else the agent hook's `jobId`,
 * from the call's context or, failing that, the run's first agent hook. Only when the trigger is `cron`; never read
 * from the prompt (the `[cron:...]` tag is text the run could have been given). Null for any other run.
 */
export function cronJobId(ctx: any, run: any): string | null {
  const trigger = ctx?.trigger ?? run?.trigger;
  if (trigger !== "cron") return null;
  for (const v of [ctx?.inputProvenance?.jobId, run?.inputProvenance?.jobId, ctx?.jobId, run?.jobId]) {
    if (typeof v === "string" && v.trim()) return v.trim();
  }
  return null;
}

/** The notice's line for each answer a hold offers; `{c}` is the command, `{id}` the hold's id. */
const OFFER_LINES: Record<string, string> = {
  [passes.ALLOW]: "- run the job again now, letting this call through once: {c} {id}",
  [passes.ALLOW_LATER]: "- let it through once on the job's next scheduled run instead: {c} {id} later",
  [passes.ALLOW_NOW]: "- run the whole job again now, repeating what it already sent or wrote: {c} {id} now",
  [passes.ALLOW_ALWAYS]: "- let this job make this call for 30 days: {c} {id} always",
  [passes.DENY]: "- refuse it on this job for 30 days, with no more notices: {c} {id}",
};
/** allow on a hold whose run had already acted: it waits for the next run (allow now starts one). */
const NEXT_RUN_LINE = "- let this call through once, on the job's next scheduled run: {c} {id}";
/** A hold that is not on a cron job: allow is bound to the exact call. */
const EXACT_LINE = "- let this exact call through once, within 7 days: {c} {id}";
/** A hold bound to a source: the answers name the source by its kind (`{src}`, from SOURCE_NOUNS). */
const SOURCE_LINES: Record<string, string> = {
  [passes.ALLOW]: "- let this call through once more from {src}, within 7 days: {c} {id}",
  [passes.ALLOW_ALWAYS]: "- let {src} make this call for 30 days: {c} {id} always",
  [passes.DENY]: "- refuse it from {src} for 30 days, with no more notices: {c} {id}",
};
const SOURCE_NOUNS: Record<passes.SourceKind, string> = {
  heartbeat: "this agent's heartbeat",
  hook: "this hook",
  subagent: "subagents of the same parent session",
  api: "this API key",
};

/** What a hold's answers are bound to: a cron job, a source of this kind, or nothing (the exact call). */
export type Scope = "job" | passes.SourceKind | null;

/**
 * The owner's notice: that a call was held, which run, the tool and its target as a review names them, the block
 * category, and the ids and the commands of the answers this hold offers (`offers`, from `passes.offers`). The risk,
 * reason codes, scores and entities are for the owner, through `why`: the same text can reach the agent's own
 * transcript on Hermes. `cmd`: a verb (allow, deny, why) -> the command as the owner types it.
 */
export function noticeText(
  resp: ScanResponse,
  tool: string,
  where: string,
  holdId: string,
  offers: string[],
  cmd: (verb: string) => string,
  scope: Scope = "job",
): string {
  const lines = [
    "Sentrook held a tool call on an unattended run; it did not run.",
    `Run: ${clean(where, 200)}`,
    `Tool: ${inert(tool, 80)}: ${inert(describe(resp, tool), 160)}`,
    `Held because ${BLOCK_CATEGORIES[blockCategory(resp)]}.`,
  ];
  if (offers.length) {
    lines.push("Reply within 7 days:");
    for (const verb of offers) {
      const noun = scope && scope !== "job" ? SOURCE_NOUNS[scope] : undefined;
      const line = noun
        ? SOURCE_LINES[verb]!.replace("{src}", noun)
        : verb === passes.ALLOW && !scope
          ? EXACT_LINE
          : verb === passes.ALLOW && offers.includes(passes.ALLOW_NOW)
            ? NEXT_RUN_LINE
            : OFFER_LINES[verb]!;
      lines.push(line.replace("{c}", cmd(verb === passes.DENY ? "deny" : "allow")).replace("{id}", holdId));
    }
  } else {
    lines.push("Sentrook offers no way to let this call through.");
  }
  lines.push(`For the reasons: ${cmd("why")} ${holdId}`);
  return lines.join("\n");
}

// ---- the file -----------------------------------------------------------------------------------------

function live(h: unknown, now: Date): boolean {
  if (!h || typeof h !== "object") return false;
  const at = readTime((h as Entry).expires_at);
  return at !== null && at.getTime() > now.getTime();
}

/** Drops the expired holds from `data` (unreadable entries too) and records each expiry; true when any went. */
function sweepData(data: HoldsFile, now: Date, record: RecordFn): { changed: boolean; gone: Entry[] } {
  const keep: unknown[] = [];
  const gone: Entry[] = [];
  for (const h of data.holds) {
    if (live(h, now)) keep.push(h);
    else if (h && typeof h === "object") gone.push(h as Entry);
  }
  const changed = keep.length !== data.holds.length;
  data.holds = keep;
  for (const h of gone) {
    const rids = Array.isArray(h.held) ? h.held.map((x: Entry) => x?.request_id) : [];
    for (const rid of rids.length ? rids : [h.request_id]) {
      if (typeof rid === "string") {
        record({ kind: "resolution", request_id: rid, resolution: "hold_expired", decision: "held", hold_id: h.id ?? null });
      }
    }
  }
  return { changed, gone };
}

/** Records and drops every expired hold; a file that cannot be read is left alone. */
export function sweep(stateDir: string, now: Date, record: RecordFn): void {
  const store = new Store(stateDir);
  withFileLock(holdsFile(stateDir), () => {
    const data = store.loadHolds();
    if (data === null) return;
    if (sweepData(data, now, record).changed) store.saveHolds(data);
  });
}

export interface NewHold {
  requestId: string;
  sessionRef: string;
  tool: string;
  where: string;
  hint: Entry | null;
  notice: Record<string, unknown>;
  /** The session the call was made in, for setting its history once the hold is answered. */
  sid?: string;
  /** The cron job OpenClaw names for the run; null for any other run. */
  jobId?: string | null;
  /** Where a run that is not a cron job came from, when OpenClaw names it; its answers are bound to it. */
  source?: passes.Source | null;
  match?: passes.Match | null;
  level?: passes.Level | null;
  offers?: string[];
  /** The call as the notice describes it, for the passes list. */
  description?: string;
  /** The job's definition as `runNow.digest` gives it; null when it could not be read. */
  jobDigest?: string | null;
  /** The held run had sent or written something before the held call. */
  acted?: boolean;
  /** The held run, which never counts as one started for an answer. */
  runKey?: string | null;
  /** The held call itself sends or writes (`passes.acts`): `allow <lead> all` never covers it. */
  acts?: boolean;
  /**
   * The session the call was held in, where allow posts its retry note (`retryNote`); kept only on a hold with no job
   * or source. The caller gives it only for a call of the session's own agent.
   */
  retry?: RetryTarget | null;
}

/** Where allow posts its retry note: OpenClaw's session key and agent id, and the conversation the key ran then. */
export interface RetryTarget {
  sessionKey: string;
  agentId: string;
  sessionId?: string | null;
}

/**
 * The waiting hold a new hold of the same job (or source) and action repeats: same job or source, same match key, at
 * no higher risk and with no new warning (`passes.covers`). Only holds on a cron job or a source repeat.
 */
function repeatOf(data: HoldsFile, ref: string | null, match: passes.Match | null | undefined): Entry | null {
  if (ref === null || !match) return null;
  return (
    (data.holds.find(
      (h) => !!h && typeof h === "object" && (h as Entry).v === 2 && passes.scopeRef(h as Entry) === ref && passes.covers((h as Entry).match, match),
    ) as Entry | undefined) ?? null
  );
}

/** What `create` did: the hold's id, whether it was a repeat, and the lead of the run's group it joined. */
export interface Created {
  id: string | null;
  repeat: boolean;
  /** Set when the new hold joined its run's group: the lead's id. The caller sends no notice for it. */
  lead?: string;
}

/**
 * Stores a new hold, or counts a repeat of a waiting one (`repeatOf`); returns its id (null when the file cannot be
 * read: still held, not answerable) and whether it was a repeat (no new notice). A new hold of a cron run that already
 * has a waiting lead whose end line has not gone out joins its group (`lead`), and the caller sends no notice.
 */
export function create(stateDir: string, hold: NewHold, now: Date, record: RecordFn): Created {
  return withFileLock(holdsFile(stateDir), () => createLocked(stateDir, hold, now, record));
}

function createLocked(stateDir: string, hold: NewHold, now: Date, record: RecordFn): Created {
  const store = new Store(stateDir);
  const data = store.loadHolds();
  if (data === null) return { id: null, repeat: false };
  sweepData(data, now, record);
  data.version = 2;
  const ref = passes.jobRef(hold.jobId);
  const source = ref === null ? (hold.source ?? null) : null;
  const held = { sid: hold.sid ?? "", request_id: hold.requestId };
  const same = repeatOf(data, ref ?? source?.ref ?? null, hold.match);
  if (same) {
    same.count = Number(same.count ?? 1) + 1;
    same.last_seen_at = iso(now);
    same.held = [...(Array.isArray(same.held) ? same.held : []), held].slice(-MAX_HELD);
    // the job as it was at the first notice (unreadable then: unknown for good, so an edit since still counts as a
    // change), the latest run, and acted when any of its runs had
    // a new run repeats it: that run's other holds join it and get their own end line
    if ((same.run_key ?? null) !== (hold.runKey ?? null)) delete same.end_line_at;
    same.run_key = hold.runKey ?? null;
    same.acted = !!same.acted || !!hold.acted;
    store.saveHolds(data);
    return { id: String(same.id), repeat: true };
  }
  const taken = new Set(data.holds.map((h) => (h as Entry)?.id));
  let id = `h-${randomBytes(3).toString("hex")}`;
  while (taken.has(id)) id = `h-${randomBytes(3).toString("hex")}`;
  const lead = runLead(data, ref, hold.runKey ?? null);
  if (lead) lead.group = [...(Array.isArray(lead.group) ? lead.group : []), id];
  data.holds.push({
    v: 2,
    id,
    request_id: hold.requestId,
    session_ref: hold.sessionRef,
    held: [held],
    tool: hold.tool,
    description: hold.description ?? "",
    where: hold.where,
    job_id: hold.jobId ?? null,
    job_ref: ref,
    source: source ? { kind: source.kind, ref: source.ref, name: source.name } : null,
    match: hold.match ?? {},
    level: hold.level ?? null,
    offers: [...(hold.offers ?? [])],
    held_at: iso(now),
    last_seen_at: iso(now),
    count: 1,
    expires_at: iso(new Date(now.getTime() + HOLD_TTL_MS)),
    hint: hold.hint,
    notice: hold.notice,
    job_digest: hold.jobDigest ?? null,
    acted: !!hold.acted,
    run_key: hold.runKey ?? null,
    acts: !!hold.acts,
    ...(lead ? { lead: lead.id } : {}),
    ...retryFields(hold.retry, ref === null && source === null),
  });
  data.holds = data.holds.slice(-MAX_HOLDS);
  store.saveHolds(data);
  return lead ? { id, repeat: false, lead: String(lead.id) } : { id, repeat: false };
}

/** The longest session key, agent id or conversation id a hold keeps. */
const MAX_SESSION_KEY = 512;

/** The retry target's fields on a new hold (`NewHold.retry`): none on a hold with a job or source, or without a key. */
function retryFields(t: RetryTarget | null | undefined, unbound: boolean): Entry {
  const ok = (v: unknown): v is string => typeof v === "string" && v.length > 0 && v.length <= MAX_SESSION_KEY;
  if (!unbound || !t || !ok(t.sessionKey) || !ok(t.agentId)) return {};
  return { session_key: t.sessionKey, agent_id: t.agentId, ...(ok(t.sessionId) ? { session_id: t.sessionId } : {}) };
}

// ---- one notice per cron run --------------------------------------------------------------------------

/** A version 2 hold of job `ref` that leads its own group (no `lead` of its own) and whose end line has not gone out. */
function openLead(h: unknown, ref: string): h is Entry {
  return (
    !!h &&
    typeof h === "object" &&
    (h as Entry).v === 2 &&
    (h as Entry).job_ref === ref &&
    !(h as Entry).lead &&
    !(h as Entry).end_line_at
  );
}

/**
 * The waiting hold that leads cron run `runKey` of job `ref`: the run's first hold, whose end line has not gone out
 * yet. Null off a cron job, without a run key, or when the run has no lead.
 */
function runLead(data: HoldsFile, ref: string | null, runKey: string | null): Entry | null {
  if (!ref || !runKey) return null;
  return (data.holds.find((h) => openLead(h, ref) && h.run_key === runKey) as Entry | undefined) ?? null;
}

/** The waiting holds that joined the group of lead `leadId` (of job `ref`) and no end line has listed yet. */
function unlisted(data: HoldsFile, leadId: unknown, ref: unknown): Entry[] {
  return data.holds.filter(
    (h): h is Entry => !!h && typeof h === "object" && (h as Entry).v === 2 && (h as Entry).lead === leadId && (h as Entry).job_ref === ref && !(h as Entry).listed,
  );
}

/** Every waiting hold of `lead`'s group (same lead id and job), listed or not. */
function groupOf(data: HoldsFile, lead: Entry): Entry[] {
  return data.holds.filter(
    (h): h is Entry => !!h && typeof h === "object" && (h as Entry).v === 2 && (h as Entry).lead === lead.id && (h as Entry).job_ref === lead.job_ref,
  );
}

/**
 * A group to list: the lead (or what is left of it, `{id, job_id, job_ref}`, when it was answered or expired first),
 * the holds to list, and whether `all` is offered (only while the lead waits).
 */
export type Group = [lead: Entry, members: Entry[], canAll: boolean];

/** Marks `members` listed; copies of them. */
function list(members: Entry[]): Entry[] {
  for (const m of members) m.listed = true;
  return members.map((m) => ({ ...m }));
}

/**
 * Marks `lead`'s end line as sent and its unlisted holds as listed (`shown` on the lead); the group to list, or null
 * when there is nothing to list.
 */
function closeGroup(data: HoldsFile, lead: Entry, now: Date): Group | null {
  lead.end_line_at = iso(now);
  const members = unlisted(data, lead.id, lead.job_ref);
  if (!members.length) return null;
  lead.shown = [...(Array.isArray(lead.shown) ? lead.shown : []), ...members.map((m) => m.id)];
  return [{ ...lead }, list(members), true];
}

/**
 * The unlisted holds of job `ref` whose lead no longer waits (answered or expired before the run's end line), for
 * which `keep` holds, grouped by their lead: they are listed too, with no `all` (nothing leads them now).
 */
function orphans(data: HoldsFile, ref: string, keep: (h: Entry) => boolean): Group[] {
  const waiting = new Set(data.holds.filter((h): h is Entry => !!h && typeof h === "object").map((h) => h.id));
  const byLead = new Map<string, Entry[]>();
  for (const h of data.holds) {
    if (!h || typeof h !== "object") continue;
    const e = h as Entry;
    if (e.v !== 2 || e.job_ref !== ref || !e.lead || waiting.has(e.lead) || e.listed || !keep(e)) continue;
    const key = String(e.lead);
    byLead.set(key, [...(byLead.get(key) ?? []), e]);
  }
  return [...byLead].map(([lead, members]): Group => [{ id: lead, job_id: members[0]!.job_id ?? null, job_ref: ref }, list(members), false]);
}

/**
 * Cron run `runKey` of job `ref` ended: its group's end line is due. Returns each group to list (`endLineText`), now
 * marked listed; [] when the run had no group or nothing more was held. Holds whose lead was answered or expired first
 * are listed too (`orphans`).
 */
export function endOfRun(stateDir: string, ref: string | null, runKey: string | null, now: Date): Group[] {
  if (!ref || !runKey) return [];
  return withFileLock(holdsFile(stateDir), () => {
    const store = new Store(stateDir);
    const data = store.loadHolds();
    if (data === null) return [];
    const out: Group[] = [];
    for (const h of data.holds) {
      if (!openLead(h, ref) || h.run_key !== runKey) continue;
      const closed = closeGroup(data, h, now);
      if (closed) out.push(closed);
    }
    out.push(...orphans(data, ref, (h) => h.run_key === runKey));
    store.saveHolds(data);
    return out;
  });
}

/**
 * The groups of job `ref`'s runs that started before run `runKey` (started at `startedAt`) and whose end was never
 * seen: their end lines are due before that run makes its first notice. A run that started later (one still going
 * while a late call of an earlier run is held) is left alone; so is everything when the run's start is unknown. Same
 * shape as `endOfRun`.
 */
export function staleGroups(stateDir: string, ref: string | null, runKey: string | null, startedAt: Date | null, now: Date): Group[] {
  if (!ref || !runKey || startedAt === null) return [];
  const earlier = (h: Entry): boolean => {
    const at = readTime(h.held_at);
    return h.run_key != null && h.run_key !== runKey && at !== null && at.getTime() < startedAt.getTime();
  };
  return withFileLock(holdsFile(stateDir), () => {
    const store = new Store(stateDir);
    const data = store.loadHolds();
    if (data === null) return [];
    const out: Group[] = [];
    for (const h of data.holds) {
      if (!openLead(h, ref) || !(Array.isArray(h.group) && h.group.length) || !earlier(h)) continue;
      const closed = closeGroup(data, h, now);
      if (closed) out.push(closed);
    }
    out.push(...orphans(data, ref, earlier));
    if (out.length) store.saveHolds(data);
    return out;
  });
}

/**
 * The run's end line and the replies to `allow <lead> all`; the shared fixture's `run_group` (shared with the Hermes
 * plugin).
 */
export const RUN_GROUP: Record<string, string> = {
  head: "Sentrook: the run of cron job {job} that held {lead} also held {n} other call(s); none of them ran:",
  item: "- {id}: {tool}: {description}{own}",
  own_answer: " (it sends or writes: answer it on its own)",
  all: "Let {lead} and the calls listed here through once, in one new run of the job: {allow} {lead} all",
  each: "Or answer each by its id: {allow} <id>, {deny} <id>. For the reasons: {why} <id>",
  covered: "In that run, these listed calls may also go through once: {ids}.",
  left: "Not covered, answer each on its own: {ids}.",
  none_listed: "No other call of this run has been listed yet, so this answers {lead} alone.",
  not_lead:
    "{id} is one of the calls held in the run that {lead} leads: answer it on its own id, or all of them with " +
    "{allow} {lead} all.",
};

/**
 * The run's end line: the holds of `lead`'s group no line listed yet, each by its id, tool and description (as the
 * notice shows them, and no more), and how to answer them. `all` is offered only while the lead waits (`canAll`) and
 * at least one listed call does not itself send or write (`acts`) and offers allow.
 */
export function endLineText(lead: Entry, members: Entry[], cmd: (verb: string) => string, canAll = true): string {
  const t = RUN_GROUP;
  const lines = [passes.fill(t.head!, { job: inert(lead.job_id, 40), n: String(members.length), lead: String(lead.id) })];
  for (const m of members) {
    lines.push(
      passes.fill(t.item!, {
        id: String(m.id),
        tool: inert(m.tool, 80),
        description: inert(m.description, 160),
        own: m.acts ? t.own_answer! : "",
      }),
    );
  }
  if (canAll && members.some((m) => !m.acts && Array.isArray(m.offers) && m.offers.includes(passes.ALLOW))) {
    lines.push(passes.fill(t.all!, { allow: cmd("allow"), lead: String(lead.id) }));
  }
  lines.push(passes.fill(t.each!, { allow: cmd("allow"), deny: cmd("deny"), why: cmd("why") }));
  return lines.join("\n");
}

/** How many holds wait for the owner; null when the file cannot be read. */
export function waiting(stateDir: string, now: Date): number | null {
  const data = new Store(stateDir).loadHolds();
  return data === null ? null : data.holds.filter((h) => live(h, now)).length;
}

/** The waiting holds held more than once, for status. */
export function repeated(stateDir: string, now: Date): Entry[] {
  const data = new Store(stateDir).loadHolds();
  return (data?.holds ?? []).filter((h): h is Entry => live(h, now) && Number((h as Entry).count ?? 1) > 1);
}

/** Why allow did not start the job now (runNow.ts); the shared fixture's `run_now.reasons`. */
export const RUN_NOW_REASONS: Record<string, string> = {
  observe: "Sentrook is in observe mode",
  unknown: "Sentrook could not read the job, so it cannot check that the job is unchanged since the hold",
  missing: "the job no longer exists",
  paused: "the job is paused",
  terminal: "the job has finished and is not scheduled to run again",
  running: "the job is running now, or a run started for an earlier answer has not finished",
  changed: "the job was changed since the call was held",
  acted: "the held run had already sent or written something before this call, and a new run would do it again",
  unavailable: "Sentrook cannot start the job from here",
  failed: "starting it failed",
};
/** The owner's reply to allow on a cron job's hold; the shared fixture's `run_now.replies`. */
export const RUN_NOW_REPLIES: Record<string, string> = {
  started: "Running job {job} again now; this call will be let through once in that run. Undo: {passes} revoke {pass}.",
  started_now:
    "Running job {job} again now; this call will be let through once in that run. The whole job runs again, so " +
    "what it already sent or wrote before this call happens again. Undo: {passes} revoke {pass}.",
  later:
    "Job {job} may make this call once, on its next scheduled run, until {until}. Sentrook does not run the held " +
    "call itself. Undo: {passes} revoke {pass}.",
  fallback:
    "Job {job} may make this call once, on its next scheduled run, until {until}. It was not run again now: " +
    "{reason}. Undo: {passes} revoke {pass}.",
};
/** The owner's line when a run started for an answer ends; the shared fixture's `run_now.outcomes`. */
export const OUTCOMES: Record<string, string> = {
  passed: "Sentrook: cron job {job} ran again, and the call you allowed went through once.",
  passed_held:
    "Sentrook: cron job {job} ran again, and the call you allowed went through once. It also made a different " +
    "call, held as {hold}.",
  held:
    "Sentrook: cron job {job} ran again but did not make the call you allowed; it made a different call, held " +
    "as {hold}.",
  none: "Sentrook: cron job {job} ran again without using your answer.",
};

/**
 * What answer needs to start a held call's job again (runNow.Adapter): `guard(hold)`, why it may not be started now
 * or null; `start(hold)`, whether it started, OpenClaw's run id for it, and why not (`unavailable` when this process
 * has no way to start it).
 */
export interface RunNow {
  guard(hold: Entry): string | null;
  start(hold: Entry): Promise<{ started: boolean; runId: string | null; why: string }>;
}

/** The source a version 2 hold off a cron job is bound to, or null. */
export function sourceOfHold(found: Entry): { kind: string; ref: string; name: string } | null {
  const src = found.job_ref ? null : found.source;
  return src && typeof src === "object" && typeof src.ref === "string" && src.ref ? (src as { kind: string; ref: string; name: string }) : null;
}

/** Who makes the calls a hold's answer is bound to, to start the owner's reply: the job, else the source. */
export function subjectOf(found: Entry): string {
  const src = sourceOfHold(found);
  if (!src) return `Job ${clean(found.job_id, 40)}`;
  const text = passes.sourceText(src.kind, src.name);
  return text.charAt(0).toUpperCase() + text.slice(1);
}

/** A hold with nothing to bind an answer to beyond the exact call. */
const UNBOUND = "comes from a run with no cron job or other source Sentrook can bind an answer to";

/** Why a hold does not offer the answer `want`; the hold keeps waiting. */
function refusal(found: Entry, want: string, id: string, cmd: grants.Cmd): string {
  const onJob = !!found.job_ref;
  const src = sourceOfHold(found);
  const level = found.level ?? null;
  const why = `${cmd("why")} ${id} shows the reasons`;
  if (want === passes.DENY) {
    return `Not set: ${id} ${UNBOUND}, so there is nothing to refuse it for. Leave it and it expires; the call never runs.`;
  }
  if (level === null) {
    const on = onJob ? "on this job" : src ? `from ${passes.sourceText(src.kind, src.name)}` : null;
    const alt = on ? `${cmd("deny")} ${id} refuses it ${on} with no more notices; ` : "leave it and it expires; ";
    return `Not allowed: Sentrook does not offer to let this call through. ${alt}${why}.`;
  }
  if (!onJob && !src) {
    return `Not set: ${id} ${UNBOUND}, so it cannot be let through for good. ${cmd("allow")} ${id} lets this exact call through once.`;
  }
  if (level !== "always") {
    return (
      "Not set: Sentrook offers to let this call through on every run only when it judges that safe, and for this one " +
      `it offers it once. ${cmd("allow")} ${id} lets it through once.`
    );
  }
  if (!found.match?.named) {
    return `Not set: this call names nothing a standing pass could be bound to, so only a one-time pass bound to its exact arguments is offered: ${cmd("allow")} ${id}.`;
  }
  return `Not set: this call scored at the block line, so it can only be let through once: ${cmd("allow")} ${id}.`;
}

/**
 * (hold id, answer, mode) from `allow <id> [now|later|always|all]`, `approve <id>` or `deny <id>`; null when malformed.
 * The mode is `now`, `later`, `all` (the run's group, `answer`) or "" for an allow once.
 */
function parseAnswer(verb: string, rest: string): [string, string, string] | null {
  const words = rest.trim().split(/\s+/).filter(Boolean);
  if (!words.length || !ID.test(words[0]!)) return null;
  if (verb === "deny") return words.length === 1 ? [words[0]!, passes.DENY, ""] : null;
  const mode = (words[1] ?? "").toLowerCase();
  if (words.length > 2 || !["", "now", "later", "once", "always", "all"].includes(mode)) return null;
  if (mode === "always") return [words[0]!, passes.ALLOW_ALWAYS, ""];
  return [words[0]!, passes.ALLOW, mode === "once" ? "" : mode];
}

/** The reply for an id no hold waits under: expired (it went in this sweep, `gone`), or unknown. */
function notWaiting(id: string, gone: Entry[]): string {
  const old = gone.find((h) => h.id === id);
  if (old) {
    const span = old.v === 2 ? "7 days" : "24 hours";
    return `Held call ${id} expired: a hold can be answered for ${span}. Nothing was set; the next run is scanned as before.`;
  }
  return `No held call ${clean(id, 40)}: the id is unknown, already answered or expired.`;
}

/** The replies to `dismiss`; the shared fixture's `dismiss` (shared with the Hermes plugin). */
export const DISMISS_TEXT: Record<string, string> = {
  one: "Dismissed {id}: the held call does not run and nothing was set. A call like it is held again next time.",
  all: "Dismissed {n} held call(s): {ids}. None of them runs and nothing was set. Calls like them are held again next time.",
  none: "No held calls are waiting.",
  usage: "usage: {dismiss} <id>|all, with the id from Sentrook's notice (h- and 6 hex digits)",
};

/**
 * `dismiss <id>` or `dismiss all`: takes waiting holds off the list as if they had expired now, whatever answers they
 * offer (an older hold, one that offers nothing, one on a run with no source). The held call never runs and nothing
 * is set: no pass, denial or grant, and the held calls' history is left as an expiry leaves it, so a call like it is
 * held again, with a notice. Each held call gets a `hold_dismissed` resolution.
 */
export function dismiss(
  stateDir: string,
  rest: string,
  by: Entry,
  now: Date,
  cmd: grants.Cmd,
  record: RecordFn,
  beforeWrite: () => void,
): string {
  const words = rest.trim().split(/\s+/).filter(Boolean);
  const all = words.length === 1 && words[0]!.toLowerCase() === "all";
  if (words.length !== 1 || (!all && !ID.test(words[0]!))) return passes.fill(DISMISS_TEXT.usage!, { dismiss: cmd("dismiss") });
  const id = words[0]!;
  const store = new Store(stateDir);
  const outcome = withFileLock(holdsFile(stateDir), (): { done: string } | { taken: Entry[] } => {
    const data = store.loadHolds();
    if (data === null) return { done: `The holds file ${holdsFile(stateDir)} could not be read; fix or remove it first.` };
    const { changed, gone } = sweepData(data, now, record);
    // after the sweep every entry is a live hold
    const taken = (data.holds as Entry[]).filter((h) => all || h.id === id);
    if (!taken.length) {
      if (changed) {
        beforeWrite();
        store.saveHolds(data);
      }
      return { done: all ? DISMISS_TEXT.none! : notWaiting(id, gone) };
    }
    beforeWrite();
    data.holds = data.holds.filter((h) => !taken.includes(h as Entry));
    try {
      store.saveHolds(data);
    } catch (err) {
      return { done: `Not dismissed: the holds file could not be written (${clean(String(err), 160)}); nothing changed.` };
    }
    return { taken };
  });
  if ("done" in outcome) return outcome.done;
  for (const h of outcome.taken) {
    const held: Entry[] = Array.isArray(h.held) && h.held.length ? h.held : [{ request_id: h.request_id }];
    for (const x of held) {
      if (typeof x?.request_id !== "string") continue;
      record({ kind: "resolution", request_id: x.request_id, resolution: "hold_dismissed", decision: "held", hold_id: h.id ?? null, by });
    }
  }
  if (!all) return passes.fill(DISMISS_TEXT.one!, { id });
  return passes.fill(DISMISS_TEXT.all!, { n: String(outcome.taken.length), ids: outcome.taken.map((h) => String(h.id)).join(", ") });
}

/** A held call to set in its session's history once answered. */
export interface HeldCall {
  sid: string;
  request_id: string;
}

/** What an answer set, for the caller to finish: the held calls' history (`settle`). */
export interface Answered {
  reply: string;
  /** The held calls whose history entries become `decision`; empty when nothing was set. */
  held: HeldCall[];
  decision: "approved_by_user" | "denied_by_user" | null;
}

/** A hold from before version 2, answered as approve answered it: sets the suggested grant (if any). */
function approveV1(
  stateDir: string,
  store: Store,
  data: HoldsFile,
  found: Entry,
  changed: boolean,
  id: string,
  by: Entry,
  now: Date,
  cmd: grants.Cmd,
  record: RecordFn,
  beforeWrite: () => void,
): string {
  const grant = grants.hintGrant(found.hint);
  let reply = "";
  let change: grants.Change | null = null;
  if (grant) {
    try {
      ({ reply, change } = grants.addSuggested(stateDir, grant, by, now, GRANT_TTL_MS, id, beforeWrite));
    } catch (err) {
      if (err instanceof OwnerRefused) throw err;
      reply = `The grants file could not be written (${clean(String(err), 160)}).`;
    }
    if (!change) {
      if (changed) store.saveHolds(data);
      return `Not approved: ${reply} ${id} is still waiting; approve it again once that is fixed.`;
    }
  }
  if (change && !change.existing) record({ kind: "grants", ...change, by });
  beforeWrite();
  data.holds = data.holds.filter((h) => h !== found);
  try {
    store.saveHolds(data);
  } catch (err) {
    return `Not finished: ${reply} The hold could not be marked answered (${clean(String(err), 160)}); approve ${id} again to finish.`;
  }
  const done = { kind: "resolution", request_id: found.request_id, resolution: "hold_approved", decision: "held", hold_id: id, by };
  if (!change) {
    record(done);
    return (
      `Approved ${id}. Sentrook suggested no grant for this call, so nothing was set: the next run is scanned as ` +
      `before. To let it pass, add a grant with ${cmd("grant")}. The held call is not run again.`
    );
  }
  record({ ...done, grant_id: change.entry.id });
  return `Approved ${id}. ${reply} The held call is not run again; the next run is scanned with this grant.`;
}

/**
 * `allow <id> [now|later|always|all]`, `approve <id>` or `deny <id>`: sets the pass or denial the hold offers, removes the
 * hold and records the answer; the reply says what was set and how to undo it. On a cron job's hold, allow also starts
 * the job again now through `runNow` unless a guard applies (see the module note). On a hold with no job or source that
 * kept its session, allow also posts the retry note there through `post` (null where this process cannot post into a
 * session, as on the command line). The caller sets the held calls' history (`Answered.held`).
 */
export async function answer(
  stateDir: string,
  verb: "allow" | "deny" | "approve",
  rest: string,
  by: Entry,
  now: Date,
  cmd: grants.Cmd,
  record: RecordFn,
  beforeWrite: () => void,
  runNow: RunNow | null = null,
  post: PostNote | null = null,
): Promise<Answered> {
  const none = (reply: string): Answered => ({ reply, held: [], decision: null });
  const parsed = parseAnswer(verb, rest);
  if (!parsed) {
    const form = verb === "deny" ? `${cmd("deny")} <id>` : verb === "approve" ? `${cmd("approve")} <id>` : `${cmd("allow")} <id> [now|later|always|all]`;
    return none(`usage: ${form}, with the id from Sentrook's notice (h- and 6 hex digits)`);
  }
  const [id, want, mode] = parsed;
  const store = new Store(stateDir);
  /** Whether this answer starts the job again now, else why not (null: not asked to, `later`, or not a job). */
  let start = false;
  let whyNot: string | null = null;
  type Outcome = { done: string } | { found: Entry; entry: Entry; group: Array<[Entry, Entry]>; left: string[] };
  const outcome = withFileLock(holdsFile(stateDir), (): Outcome => {
    const data = store.loadHolds();
    if (data === null) return { done: `The holds file ${holdsFile(stateDir)} could not be read; fix or remove it first.` };
    const { changed, gone } = sweepData(data, now, record);
    const save = () => {
      if (changed) {
        beforeWrite();
        store.saveHolds(data);
      }
    };
    const found = data.holds.find((h) => (h as Entry)?.id === id) as Entry | undefined;
    if (!found) {
      save();
      return { done: notWaiting(id, gone) };
    }
    if (found.v !== 2) {
      if (want !== passes.ALLOW) {
        save();
        return {
          done: `Held call ${id} was made by an earlier version of the plugin: only ${cmd("allow")} ${id} answers it, as approve did (it sets the grant Sentrook suggested, if any).`,
        };
      }
      return { done: approveV1(stateDir, store, data, found, changed, id, by, now, cmd, record, beforeWrite) };
    }
    if (mode === "all" && found.lead) {
      save();
      return { done: passes.fill(RUN_GROUP.not_lead!, { id, lead: String(found.lead), allow: cmd("allow") }) };
    }
    if (!(Array.isArray(found.offers) ? found.offers : []).includes(want)) {
      save();
      return { done: refusal(found, want, id, cmd) };
    }
    // `all`: the waiting holds of this lead's group an end line listed, that offer allow and whose call does not itself
    // send or write
    const covered =
      mode === "all" ? groupOf(data, found).filter((m) => m.listed && !m.acts && Array.isArray(m.offers) && m.offers.includes(passes.ALLOW)) : [];
    if (want === passes.ALLOW && found.job_ref && mode !== "later") {
      try {
        whyNot = runNow ? runNow.guard(found) : "unavailable";
      } catch {
        whyNot = "unknown";
      }
      // a covered call that came after its run had acted counts as the lead's would
      if (whyNot === null && (found.acted || covered.some((m) => m.acted)) && mode !== "now") whyNot = "acted";
      start = whyNot === null;
    }
    // The hold is marked answered first, so a failure never leaves two passes for one answer.
    beforeWrite();
    data.holds = data.holds.filter((h) => h !== found);
    try {
      store.saveHolds(data);
    } catch (err) {
      return { done: `Not set: the holds file could not be written (${clean(String(err), 160)}); ${id} is still waiting.` };
    }
    let entry: Entry | null = null;
    let failed = "";
    try {
      entry = passes.add(
        stateDir,
        {
          kind: want === passes.DENY ? "deny" : "allow",
          uses: want === passes.ALLOW ? "once" : "standing",
          level: want === passes.ALLOW_ALWAYS ? "always" : "once",
          hold: found,
          by,
          now,
          runBound: start,
        },
        beforeWrite,
      );
    } catch (err) {
      failed = clean(String(err), 160);
      if (err instanceof OwnerRefused) {
        data.holds.push(found);
        store.saveHolds(data);
        throw err;
      }
    }
    if (!entry) {
      data.holds.push(found);
      try {
        store.saveHolds(data);
      } catch {
        return { done: `Not set: the passes file could not be written (${failed || "unreadable"}), and ${id} could not be put back.` };
      }
      return { done: `Not set: the passes file could not be written (${failed || "unreadable"}); ${id} is still waiting.` };
    }
    const { group, left } =
      mode === "all" ? allowGroup(stateDir, store, data, found, covered, by, now, beforeWrite, start ? String(entry.id) : null) : { group: [], left: [] };
    return { found, entry, group, left };
  });
  if ("done" in outcome) return none(outcome.done);
  const { found, entry, group, left } = outcome;
  const resolution = want === passes.DENY ? "hold_denied" : want === passes.ALLOW_ALWAYS ? "hold_allowed_always" : "hold_allowed";
  const held: HeldCall[] = (Array.isArray(found.held) && found.held.length ? found.held : [{ sid: "", request_id: found.request_id }]).filter(
    (h: Entry): h is HeldCall => !!h && typeof h.request_id === "string",
  );
  record({
    kind: "passes",
    op: "add",
    id: entry.id,
    pass_kind: entry.kind,
    uses: entry.uses,
    job_ref: entry.job_ref ?? null,
    ...(entry.source_ref ? { source_kind: entry.source_kind ?? null, source_ref: entry.source_ref } : {}),
    hold_id: id,
    expires_at: entry.expires_at,
    by,
  });
  for (const h of held) {
    record({ kind: "resolution", request_id: h.request_id, resolution, decision: "held", hold_id: id, pass_id: entry.id, by });
  }
  for (const [member, memberEntry] of group) {
    held.push(...recordGroupAnswer(member, memberEntry, by, record));
  }
  const groupNote = groupNoteOf(mode, found, group, left);
  const until = readTime(entry.expires_at);
  const shown = until ? passes.show(until) : "?";
  const job = subjectOf(found);
  const undo = `Undo: ${cmd("passes")} revoke ${entry.id}.`;
  const decision = want === passes.DENY ? "denied_by_user" : "approved_by_user";
  let reply: string;
  if (want === passes.DENY) reply = `${job} will not make this call until ${shown}; you won't be told again. ${undo}`;
  else if (want === passes.ALLOW_ALWAYS) reply = `${job} may make this call until ${shown}. ${undo}`;
  else if (!found.job_ref && sourceOfHold(found)) {
    reply = `${job} may make this call once more, until ${shown}. Sentrook does not run the held call itself. ${undo}`;
  } else if (!found.job_ref) {
    const outcome = want === passes.ALLOW ? await retryNote(stateDir, found, entry, post, by, record) : "none";
    reply = passes.fill(RETRY_REPLIES[outcome]!, { until: shown, passes: cmd("passes"), allow: cmd("allow"), pass: String(entry.id) });
  } else {
    if (start && runNow) {
      let got: { started: boolean; runId: string | null; why: string };
      try {
        got = await runNow.start(found);
      } catch (err) {
        got = { started: false, runId: null, why: clean(String(err), 200) };
      }
      try {
        if (got.started) passes.started(stateDir, entry.id, got.runId);
        else passes.notStarted(stateDir, entry.id);
      } catch {
        // the pass stands as set
      }
      if (!got.started) whyNot = got.why !== "failed" && Object.hasOwn(RUN_NOW_REASONS, got.why) ? got.why : "failed";
      record({
        kind: "run_now",
        op: "start",
        hold_id: id,
        pass_id: entry.id,
        job_ref: entry.job_ref ?? null,
        started: got.started,
        ...(got.runId ? { run_id: got.runId } : {}),
        ...(got.started ? {} : { reason: whyNot, detail: clean(got.why, 200) }),
        by,
      });
    } else if (whyNot !== null) {
      record({ kind: "run_now", op: "start", hold_id: id, pass_id: entry.id, job_ref: entry.job_ref ?? null, started: false, reason: whyNot, by });
    }
    const fields = { job: clean(found.job_id, 40), pass: String(entry.id), passes: cmd("passes"), until: shown };
    if (start && whyNot === null) reply = passes.fill(RUN_NOW_REPLIES[found.acted ? "started_now" : "started"]!, fields);
    else if (whyNot === null) reply = passes.fill(RUN_NOW_REPLIES.later!, fields);
    else reply = passes.fill(RUN_NOW_REPLIES.fallback!, { ...fields, reason: RUN_NOW_REASONS[whyNot]! });
    reply += groupNote;
  }
  return { reply, held: held.filter((h) => !!h.sid), decision };
}

// ---- the retry note ---------------------------------------------------------------------------------------------

/**
 * The note allow posts into the session a hold with no job or source was held in; the shared fixture's `retry.note`.
 * {tool} and {what} are cleaned of chat markup like a notice's fields.
 */
export const RETRY_NOTE =
  "Sentrook: the owner allowed the {tool} call that was held earlier in this session{what}. You may make that call " +
  "again now, unchanged; it will go through once. If it is no longer needed, carry on without it.";

/** The owner's reply to allow on a hold with no job or source, by what became of the retry note (`retryNote`). */
export const RETRY_REPLIES: Record<string, string> = {
  // no session key on the hold: not held in a session of the agent's own run, or by an earlier version of the plugin
  none:
    "The next identical call from an unattended run may go through once, until {until}. Sentrook does not run the " +
    "held call itself. Undo: {passes} revoke {pass}.",
  posted:
    "The next identical call from an unattended run may go through once, until {until}. Sentrook asked OpenClaw to " +
    "tell the agent in the session the call was held in that it may retry the call now; Sentrook does not run the " +
    "held call itself. Undo: {passes} revoke {pass}.",
  // OpenClaw before session events (before 2026.11.5): a plugin cannot start a turn in a session there. A queued line
  // and a heartbeat wake would run as a heartbeat, which the exact-call pass does not cover, so nothing is posted.
  unsupported:
    "The next identical call from an unattended run may go through once, until {until}. This OpenClaw cannot let " +
    "Sentrook post into a session (that needs OpenClaw 2026.11.5 or newer), so the agent was not told: if the session " +
    "is still open, tell it that it may retry. Sentrook does not run the held call itself. Undo: {passes} revoke " +
    "{pass}.",
  refused:
    "The next identical call from an unattended run may go through once, until {until}. OpenClaw did not take " +
    "Sentrook's note for the session the call was held in, so the agent was not told: the session has ended or could " +
    "not be reached, or this OpenClaw does not let plugins post into sessions. If the session is still open, tell the " +
    "agent it may retry. Sentrook does not run the held call itself. Undo: {passes} revoke {pass}.",
  moved:
    "The next identical call from an unattended run may go through once, until {until}. The chat the call was held " +
    "in has started a new conversation since, which never saw the call, so Sentrook posted no note there: if you " +
    "still want the call made, ask the agent for it. Sentrook does not run the held call itself. Undo: {passes} " +
    "revoke {pass}.",
  no_route:
    "The next identical call from an unattended run may go through once, until {until}. Sentrook can tell the agent " +
    "only when you answer in a chat with it ({allow} in a direct message), not from the command line (openclaw " +
    "sentrook allow), so the agent was not told: if the session is still open, tell it that it may retry. Sentrook " +
    "does not run the held call itself. Undo: {passes} revoke {pass}.",
};

/** The retry note for a hold (`RETRY_NOTE`), naming the held call by its tool and description. */
export function retryNoteText(found: { tool?: unknown; description?: unknown }): string {
  const what = inert(found.description || "", 160);
  return passes.fill(RETRY_NOTE, { tool: inert(found.tool || "tool", 60), what: what ? ` (${what})` : "" });
}

/**
 * What became of a note `post` was asked to post: `posted` (OpenClaw admitted it into the session), `unsupported` (an
 * OpenClaw with no session events: nothing was posted), or `refused`.
 */
export type NoteResult = "posted" | "unsupported" | "refused";
/** Posts `text` into the session `target` names; never throws. */
export type PostNote = (target: { sessionKey: string; agentId: string }, text: string) => Promise<NoteResult>;

/**
 * Posts the retry note into the session an allowed hold with no job or source was held in, and records what became
 * of it (`kind: retry_note`, outcome `posted`, `refused`, `moved` (the key has run another conversation since: the
 * note would reach that one, which never saw the call), `unsupported` (this OpenClaw has no session events) or
 * `no_route` (this process cannot post into a session)). Returns the reply's key: one of those, or `none` when the hold
 * kept no session (nothing is recorded then). The session key, agent id and conversation id are never recorded.
 */
async function retryNote(stateDir: string, found: Entry, entry: Entry, post: PostNote | null, by: Entry, record: RecordFn): Promise<string> {
  const key = found.session_key;
  const agentId = found.agent_id;
  if (typeof key !== "string" || !key || typeof agentId !== "string" || !agentId) return "none";
  let nowRuns: string | null = null;
  try {
    nowRuns = new Store(stateDir).sessionOfKey(key);
  } catch {
    // not known: posted as if the chat had not moved on
  }
  let outcome: string;
  if (typeof found.session_id === "string" && nowRuns !== null && nowRuns !== found.session_id) outcome = "moved";
  else if (post === null) outcome = "no_route";
  else {
    try {
      outcome = await post({ sessionKey: key, agentId }, retryNoteText(found));
    } catch {
      outcome = "refused";
    }
    if (outcome !== "posted" && outcome !== "unsupported") outcome = "refused";
  }
  record({ kind: "retry_note", hold_id: found.id ?? null, pass_id: entry.id, outcome, by });
  return outcome;
}

/** How long allow waits for OpenClaw to admit the note into the session; one still pending then counts as posted. */
export const ADMIT_WAIT_MS = 5_000;

/**
 * Asks OpenClaw (`runtime.system`) to post `text` into the session `target`, by what this OpenClaw has:
 * - `enqueueSessionEvent` (OpenClaw 2026.11.5 and newer): an event turn in that session, which the agent answers. Never with
 *   `createIfMissing`: a session that is gone is refused, not made anew. `posted` once OpenClaw admits it (or while
 *   admission is still pending after `waitMs`), else `refused`.
 * - otherwise `unsupported`, and nothing is posted. Older OpenClaw only queues a system line for the session's next turn
 *   and can wake it with a heartbeat, but that turn runs as a heartbeat, which the exact-call pass does not cover: the
 *   retry would be held again.
 * `refused` for a throw. Never another route (no gateway chat send or sub-agent run).
 */
export async function postNote(system: any, target: { sessionKey: string; agentId: string }, text: string, waitMs = ADMIT_WAIT_MS): Promise<NoteResult> {
  try {
    if (typeof system?.enqueueSessionEvent === "function") {
      // documented to return the receipt at once; awaited too, so a host that returns a promise of it still counts
      const receipt = await system.enqueueSessionEvent(text, { agentId: target.agentId, sessionKey: target.sessionKey });
      // the turn's own outcome is not waited for; a rejection of it must not go unhandled
      Promise.resolve(receipt?.settled).catch(() => undefined);
      const accepted = receipt?.accepted;
      if (!accepted || typeof accepted.then !== "function") return "refused";
      let timer: NodeJS.Timeout | undefined;
      const pending = new Promise<"pending">((resolve) => {
        timer = setTimeout(() => resolve("pending"), waitMs);
        timer.unref?.();
      });
      try {
        const got = await Promise.race([Promise.resolve(accepted).then((a: any) => a, () => null), pending]);
        return got === "pending" || got?.ok === true ? "posted" : "refused";
      } finally {
        clearTimeout(timer);
      }
    }
    return "unsupported";
  } catch {
    // the pass stands; the reply says the agent was not told
  }
  return "refused";
}

/** The agent a session key names (`agent:<id>:...`), for a hook context that gives none; null otherwise. */
export function agentOfKey(key: unknown): string | null {
  const m = typeof key === "string" ? /^agent:([^:\s]+):/.exec(key) : null;
  return m ? m[1]! : null;
}

/**
 * `allow <lead> all`: a one-use job pass for each hold in `covered` (listed, offering allow, not `acts`), which serves
 * only the run started for the lead's pass (`runWith`; with no run started, the job's next run, as the lead's own
 * pass). The holds are marked answered first, so a failure never leaves two passes for one hold; a hold whose pass
 * could not be set goes back. Returns ((hold, pass) for each answered, the listed ids left for their own answer).
 * Called with the holds file locked, after the lead's own pass.
 */
function allowGroup(
  stateDir: string,
  store: Store,
  data: HoldsFile,
  lead: Entry,
  covered: Entry[],
  by: Entry,
  now: Date,
  beforeWrite: () => void,
  runWith: string | null,
): { group: Array<[Entry, Entry]>; left: string[] } {
  const left = groupOf(data, lead)
    .filter((m) => m.listed && !covered.includes(m))
    .map((m) => String(m.id));
  if (!covered.length) return { group: [], left };
  data.holds = data.holds.filter((h) => !covered.includes(h as Entry));
  try {
    beforeWrite();
    store.saveHolds(data);
  } catch {
    // nothing set for them; they keep waiting
    data.holds.push(...covered);
    return { group: [], left: [...left, ...covered.map((m) => String(m.id))] };
  }
  const group: Array<[Entry, Entry]> = [];
  const back: Entry[] = [];
  for (const m of covered) {
    let got: Entry | null = null;
    try {
      got = passes.add(stateDir, { kind: "allow", uses: "once", level: "once", hold: m, by, now, runWith }, beforeWrite);
    } catch {
      got = null; // it goes back to waiting
    }
    if (got) group.push([m, got]);
    else back.push(m);
  }
  if (back.length) {
    data.holds.push(...back);
    try {
      store.saveHolds(data);
    } catch {
      // those holds are gone with no pass: held again on the next run
    }
    left.push(...back.map((m) => String(m.id)));
  }
  return { group, left };
}

/** Records the pass `allow <lead> all` set for a listed hold and its held calls' resolution; returns those calls. */
function recordGroupAnswer(member: Entry, entry: Entry, by: Entry, record: RecordFn): HeldCall[] {
  record({
    kind: "passes",
    op: "add",
    id: entry.id,
    pass_kind: entry.kind,
    uses: entry.uses,
    job_ref: entry.job_ref ?? null,
    hold_id: member.id,
    group_lead: member.lead ?? null,
    expires_at: entry.expires_at,
    by,
  });
  const held: HeldCall[] = (Array.isArray(member.held) && member.held.length ? member.held : [{ sid: "", request_id: member.request_id }]).filter(
    (h: Entry): h is HeldCall => !!h && typeof h.request_id === "string",
  );
  for (const h of held) {
    record({ kind: "resolution", request_id: h.request_id, resolution: "hold_allowed", decision: "held", hold_id: member.id, pass_id: entry.id, by });
  }
  return held;
}

/** What `allow <lead> all` adds to the reply: the listed calls it covered and those left for their own answer. */
function groupNoteOf(mode: string, lead: Entry, group: Array<[Entry, Entry]>, left: string[]): string {
  if (mode !== "all") return "";
  if (!(Array.isArray(lead.shown) && lead.shown.length)) return ` ${passes.fill(RUN_GROUP.none_listed!, { lead: String(lead.id) })}`;
  let note = "";
  if (group.length) note += ` ${passes.fill(RUN_GROUP.covered!, { ids: group.map(([m]) => String(m.id)).join(", ") })}`;
  if (left.length) note += ` ${passes.fill(RUN_GROUP.left!, { ids: left.join(", ") })}`;
  return note;
}

/**
 * Sets the held calls' entries in their sessions' history to `decision`, so a retry in the same session is scored as
 * one after the owner's answer, not after a review nobody answered. Never throws: the answer stands.
 */
export async function settle(stateDir: string, held: HeldCall[], decision: string): Promise<void> {
  const store = new Store(stateDir);
  for (const h of held) {
    try {
      // under the session's lock, which a scan of the same session holds for the whole scan
      await store.withSession(h.sid, () => {
        const sess = store.loadSession(h.sid);
        const hit = sess.history.filter((e) => e.request_id === h.request_id);
        if (!hit.length) return;
        for (const e of hit) e.decision = decision as typeof e.decision;
        store.saveSession(h.sid, sess, Math.max(sess.history.length, 1));
      });
    } catch {
      // the answer stands
    }
  }
}

/** The hold with this id while it waits; null when unknown, answered, expired or unreadable. */
export function find(stateDir: string, id: string): Entry | null {
  const data = new Store(stateDir).loadHolds();
  return ((data?.holds ?? []).find((h) => h && typeof h === "object" && (h as Entry).id === id) as Entry) ?? null;
}

export const isId = (text: string) => ID.test(text);

const showTime = (d: Date) => `${d.toISOString().slice(0, 16).replace("T", " ")} UTC`;

/** `why <hold id>`: the held call's scan as `why` shows any scan, then the hold itself. */
export function whyText(
  stateDir: string,
  log: string,
  id: string,
  cmd: grants.Cmd = (sub) => `/sentrook-${sub}`,
  showCall = true,
  trustHint: ((sessionRef: string) => string | null) | null = null,
): string {
  let rid: string | null = null;
  for (const r of recordsBackward(log)) {
    // a prompt OpenClaw cancelled is held when it resolves: its hold is on the resolution record
    const kind = r.kind === "scan" || r.kind === "resolution";
    if (kind && r.hold && typeof r.hold === "object" && (r.hold as Entry).id === id && typeof r.request_id === "string") {
      rid = r.request_id;
      break;
    }
  }
  const [found] = rid ? recentScans(log, 1, (x) => x === rid) : [];
  if (!found) return `No held call ${id} in the recent traffic log.`;
  const lines = [formatWhy(...found, showCall, HIDE_SETTING)];
  const waiting = find(stateDir, id);
  if (waiting) {
    const at = readTime(waiting.expires_at);
    lines.push(`hold: waiting, until ${at ? showTime(at) : "?"}`);
    const count = Number(waiting.count ?? 1);
    if (count > 1) lines.push(`held ${count} times since ${clean(waiting.held_at, 20)}`);
    const grant = grants.hintGrant(waiting.hint);
    const trig = (found[0] as Entry)?.planir?.trigger ?? {};
    if (waiting.v !== 2) {
      lines.push(`suggested grant: ${grant ? `${grants.describeGrant(grant, true)} (persistent, 30 days)` : "none"}`);
    } else {
      const offered: string[] = Array.isArray(waiting.offers) ? waiting.offers : [];
      lines.push(`answers: ${offered.length ? offered.join(", ") : "none offered"}`);
      // an answer never sets a wider grant: the owner may set it by hand
      if (grant) lines.push(`suggested grant: ${grants.describeGrant(grant, true)}; to set it yourself: ${grants.code(grants.grantCommand(grant, cmd), 400)}`);
    }
    if (grant && grants.HOST_TASK_KINDS.has(trig.kind)) {
      // nobody asked for this in a chat: say which run did, before the owner approves it
      lines.push(grants.HOLD_CONTEXT.replace("{kind}", trig.kind).replace("{where}", clean(waiting.where ?? "?", 200)));
    }
  } else {
    lines.push("hold: answered or expired");
  }
  // the trust hint for the hold's own session (`trustHints.sessionLine`), when there is one
  const sref = (found[0] as Entry)?.planir?.session?.session_ref;
  if (trustHint && typeof sref === "string" && sref) {
    const hint = trustHint(sref);
    if (hint) lines.push(hint);
  }
  return lines.join("\n");
}

// ---- where the notice goes ----------------------------------------------------------------------------

export const NOTIFY_UNSET = "no notify target is set; run /sentrook-notify here from your direct message";

/** Where notices go with no target set, for status, verify and the notify command (see `fallbackTarget`). */
export const NO_TARGET =
  "no notify target is set, so a held call's notice goes only to its job's own delivery chat or your direct message " +
  "where Sentrook can find one, and other notices are not sent; run /sentrook-notify here from your direct message";

/** The target as status shows it; the recipient id is not shown. */
export function targetText(t: NotifyTarget): string {
  return `a direct message on ${clean(t.channel, 40)}`;
}

export function statusLine(stateDir: string, target: NotifyTarget | null, now: Date): string {
  const count = waiting(stateDir, now);
  let held = count === null ? "holds file unreadable" : `${count} waiting`;
  const again = count ? repeated(stateDir, now) : [];
  if (again.length) {
    const most = again.reduce((a, b) => (Number(b.count ?? 1) > Number(a.count ?? 1) ? b : a));
    held += ` (${most.id} held ${Number(most.count ?? 1)} times since ${clean(most.held_at, 20)})`;
  }
  const warning = unsetWarning(stateDir, target, now);
  return `${held}; ${target ? `notices by ${targetText(target)}` : `notices: ${NO_TARGET}`}${warning ? `; ${warning}` : ""}`;
}

// ---- where the notice goes when no target is set ---------------------------------------------------------------

/** How a notice found a target with none set (`fallbackTarget`): the chat the cron job delivers to, or the owner's direct message. */
export const VIA_JOB = "job_delivery";
export const VIA_DM = "owner_dm";
export type Via = typeof VIA_JOB | typeof VIA_DM;

/** Where a notice goes with no target set: a notify target without `set_at`/`set_by`, and how it was found. */
export interface Fallback {
  target: Omit<NotifyTarget, "set_at" | "set_by">;
  via: Via;
}

const PLATFORM = /^[a-z][a-z0-9_-]{1,20}$/;
/** Channels that are not chat platforms a notice can be sent on. */
const NOT_CHAT = new Set(["last", "webchat", "control-ui", "cli"]);
const ADDRESS = /^[^\s]{1,200}$/;

/**
 * Where cron job delivery `delivery` (the job's `delivery` as OpenClaw stores it) sends the job's own output: an
 * `announce` delivery that names its channel and target. Null for no delivery, a webhook, or the host's own choice
 * (`channel` `last` or unset, or no `to`): those are not a chat the owner named for the job.
 */
export function jobDeliveryTarget(delivery: unknown): Fallback["target"] | null {
  if (!delivery || typeof delivery !== "object") return null;
  const d = delivery as Record<string, unknown>;
  if (d.mode !== "announce" || typeof d.channel !== "string" || typeof d.to !== "string") return null;
  const channel = d.channel.trim().toLowerCase();
  const to = d.to.trim();
  if (!PLATFORM.test(channel) || NOT_CHAT.has(channel) || !ADDRESS.test(to)) return null;
  const threadId = typeof d.threadId === "number" || (typeof d.threadId === "string" && d.threadId.trim()) ? d.threadId : undefined;
  return {
    channel,
    to,
    ...(typeof d.accountId === "string" && d.accountId.trim() ? { accountId: d.accountId.trim() } : {}),
    ...(threadId !== undefined ? { threadId } : {}),
  };
}

/**
 * The owner's direct message, when OpenClaw's config names exactly one owner (`commands.ownerAllowFrom`, entries
 * `<channel>:<direct-user target>`) on a channel it has configured; null otherwise. Several owners, a wildcard, an
 * entry with no channel, or one that names a room give none: a notice goes to one person or not at all.
 */
export function ownerDmTarget(hostConfig: any): Fallback["target"] | null {
  const raw: unknown = hostConfig?.commands?.ownerAllowFrom;
  const entries = [...new Set((Array.isArray(raw) ? raw : []).filter((e): e is string => typeof e === "string").map((e) => e.trim()).filter(Boolean))];
  if (entries.length !== 1) return null;
  const [only] = entries as [string];
  const cut = only.indexOf(":");
  if (cut < 0) return null;
  const channel = only.slice(0, cut).toLowerCase();
  let to = only.slice(cut + 1).trim();
  if (!PLATFORM.test(channel) || NOT_CHAT.has(channel) || !ADDRESS.test(to) || to.includes("*")) return null;
  if (!hostConfig?.channels || typeof hostConfig.channels !== "object" || !hostConfig.channels[channel]) return null;
  // a room, or a handle (on Telegram `@name` is a public channel or group, never a direct message)
  if (/^(?:channel|group|thread|room|topic):/i.test(to) || to.startsWith("@")) return null;
  // OpenClaw's own direct-message target on Discord is `user:<id>` (as `targetOf` builds it)
  if (channel === "discord" && !to.toLowerCase().startsWith("user:")) to = `user:${to}`;
  if (roomPattern(channel, to) !== null) return null;
  return { channel, to };
}

/**
 * Where a notice goes when the owner has set no target: the cron job's own delivery chat (`jobDeliveryTarget`; none
 * for a run of no job), then the owner's direct message (`ownerDmTarget`). Never a chat the job does not deliver to.
 */
export function fallbackTarget(delivery: unknown, hostConfig: any): Fallback | null {
  const job = jobDeliveryTarget(delivery);
  if (job) return { target: job, via: VIA_JOB };
  const dm = ownerDmTarget(hostConfig);
  return dm ? { target: dm, via: VIA_DM } : null;
}

/** The line a notice sent by `fallbackTarget` ends with: where it went and how to set a target. */
export function fallbackNote(via: Via): string {
  return via === VIA_JOB
    ? "No notice target is set, so this notice went to the chat this job delivers to. Answer it in a direct message " +
        "to the agent, and run /sentrook-notify here there to choose where notices go."
    : "No notice target is set, so this notice went to your direct message. Run /sentrook-notify here in it to keep " +
        "notices there.";
}

/** Status and verify, when calls are held and no target is set. */
export const UNSET_WARNING =
  "WARNING: {n} held call(s) waiting and no notify target is set, so their notices go only to a job's own delivery " +
  "chat or your direct message where Sentrook can find one. Run /sentrook-notify here in a direct message to the agent";

/** `UNSET_WARNING` when holds are waiting and the owner has set no notify target; "" otherwise. */
export function unsetWarning(stateDir: string, target: NotifyTarget | null, now: Date): string {
  if (target) return "";
  const count = waiting(stateDir, now);
  return count ? UNSET_WARNING.replace("{n}", String(count)) : "";
}

/** The fields of a command context `/sentrook-notify here` reads, as OpenClaw passes them. */
export interface NotifyContext {
  channel?: unknown;
  senderId?: unknown;
  from?: unknown;
  to?: unknown;
  sessionKey?: unknown;
  accountId?: unknown;
  messageThreadId?: unknown;
}

const str = (v: unknown): string | undefined => (typeof v === "string" && v.trim() ? v.trim() : undefined);

/**
 * Whether a command came from a direct message, as far as the context says: OpenClaw names the chat in the session
 * key and the reply address (`...:direct:...` or `user:` for one person, `...:group:...`, `channel:` and the like
 * for many). A thread or topic belongs to the chat named before it, so a topic in a direct chat is that direct chat.
 * `unknown` when neither says, as in the agent's main session.
 */
export function chatKindOf(ctx: NotifyContext): "direct" | "group" | "unknown" {
  const said = [ctx.sessionKey, ctx.to, ctx.from]
    .map(str)
    .filter((v): v is string => v !== undefined)
    .map((v) => v.replace(THREAD_SUFFIX, ""));
  if (said.some((v) => /(^|:)(group|channel|room|space)(:|$)/i.test(v))) return "group";
  if (said.some((v) => /(^|:)(direct|dm|user)(:|$)/i.test(v))) return "direct";
  return "unknown";
}

/** Channels whose sends take a thread id, as OpenClaw's own device-pair plugin forwards one. */
const THREAD_CHANNELS = new Set(["telegram", "slack"]);

/**
 * The direct-message target of the sender of a command, as OpenClaw's device-pair plugin builds one (`user:<id>` on
 * Discord); a reason it cannot be one otherwise. Only the sender counts: never the chat it was sent in, so a
 * notice never goes to a group. A thread is kept only for a direct message on a channel that takes one.
 */
export function targetOf(ctx: NotifyContext, by: Entry, now: Date): NotifyTarget | string {
  const channel = str(ctx.channel);
  if (!channel || ["webchat", "control-ui", "cli"].includes(channel.toLowerCase())) {
    return "Run /sentrook-notify here as a direct message to the agent on a chat channel: it records that chat as where held-call notices go.";
  }
  const sender = str(ctx.senderId);
  if (!sender) return "OpenClaw did not say who sent this, so there is no one to send notices to; nothing was changed.";
  const kind = chatKindOf(ctx);
  if (kind === "group" || sender.startsWith("channel:")) {
    return "Run /sentrook-notify here in a direct message to the agent, not in a group or channel: notices go to you alone.";
  }
  const to = channel === "discord" && !sender.startsWith("user:") ? `user:${sender}` : sender;
  const raw = ctx.messageThreadId;
  const threadId =
    kind === "direct" && THREAD_CHANNELS.has(channel) && raw !== undefined && raw !== null && raw !== ""
      ? channel === "slack"
        ? String(raw)
        : (raw as string | number)
      : undefined;
  return {
    channel,
    to,
    ...(str(ctx.accountId) ? { accountId: str(ctx.accountId) } : {}),
    ...(threadId !== undefined ? { threadId } : {}),
    set_at: iso(now),
    set_by: by,
  };
}

/** `/sentrook-notify here|off|status`; returns the reply and the change to record (none for status). */
export function runNotify(
  stateDir: string,
  rest: string,
  ctx: NotifyContext,
  by: Entry,
  now: Date,
  beforeWrite: () => void,
): { reply: string; change: Record<string, unknown> | null } {
  const store = new Store(stateDir);
  const op = rest.trim().toLowerCase() || "status";
  const current = store.loadNotify();
  if (op === "status") {
    return {
      reply: current ? `Held-call notices go by ${targetText(current)}.` : `Held-call notices: ${NO_TARGET}.`,
      change: null,
    };
  }
  if (op === "off") {
    if (!current) return { reply: "No notify target is set.", change: null };
    beforeWrite();
    store.saveNotify(null);
    return { reply: `Notify target cleared: ${NO_TARGET}. Held calls still wait for /sentrook-allow or /sentrook-deny.`, change: { op: "notify_off", channel: current.channel } };
  }
  if (op !== "here") return { reply: "usage: /sentrook-notify here|off|status", change: null };
  const target = targetOf(ctx, by, now);
  if (typeof target === "string") return { reply: target, change: null };
  beforeWrite();
  store.saveNotify(target);
  return {
    reply: `Held-call notices now go to you by ${targetText(target)}.`,
    change: { op: "notify_here", channel: target.channel, ...(target.accountId ? { account_id: target.accountId } : {}) },
  };
}

/** What a scan needs to send a notice; the host's outbound adapter for a channel. */
export interface Outbound {
  loadAdapter: (channel: string) => Promise<{ sendText?: (req: Record<string, unknown>) => Promise<unknown> } | undefined | null>;
}

/** Sends `text` to `target`; resolves with null when sent, else why not. Never throws. */
export async function deliver(outbound: Outbound | undefined, cfg: unknown, target: Fallback["target"], text: string): Promise<string | null> {
  try {
    if (!outbound?.loadAdapter) return "this OpenClaw has no outbound adapters for plugins";
    const send = (await outbound.loadAdapter(target.channel))?.sendText;
    if (typeof send !== "function") return `no outbound adapter for ${target.channel}`;
    await send({
      cfg,
      to: target.to,
      text,
      ...(target.accountId ? { accountId: target.accountId } : {}),
      ...(target.threadId !== undefined ? { threadId: target.threadId } : {}),
    });
    return null;
  } catch (err) {
    return String(err).replace(/\s+/g, " ").slice(0, 200);
  }
}

/** Notices still being sent, so a test (or a caller shutting down) can wait for them. */
const pending = new Set<Promise<unknown>>();

export function track(p: Promise<unknown>): void {
  pending.add(p);
  void p.finally(() => pending.delete(p));
}

export async function waitForNotices(): Promise<void> {
  await Promise.allSettled([...pending]);
}
