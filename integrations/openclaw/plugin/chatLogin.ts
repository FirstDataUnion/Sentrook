/**
 * `/sentrook-login`: sign in from the owner's own direct message to the agent, for owners who talk to it only from a
 * chat app (or the Control UI) and have no terminal on the gateway machine.
 *
 * The same device sign-in as `openclaw sentrook login` (login.ts): the reply gives the link and the code; the wait for
 * approval runs in the gateway in the background, one sign-in at a time, and ends when the code expires or with
 * `/sentrook-login cancel`. Once approved, the credentials go into OpenClaw's state-dir `.env` and into the running
 * gateway (its environment and the scan token cache), so no restart is needed, and the owner is told in the same direct
 * message, with the FIDU account that approved it when the identity service names one. From the Control UI, which
 * Sentrook cannot send to, `/sentrook status` shows how the last one ended.
 *
 * Owner only, and never in a group or channel room (owner.ts): whoever approves the link chooses the account the
 * plugin scans with, so the link goes only where the owner alone reads it. OpenClaw writes a command's reply into the
 * session transcript, so the agent can see the link; the account shown afterwards is how a wrong approver is noticed.
 *
 * A cancel stops the waiting between polls, never a poll the identity service is answering: once it hands the
 * credentials over, it has already replaced this machine's earlier ones, so they are saved even when a cancel came in
 * meanwhile, and the owner is told so.
 */

import { randomBytes } from "node:crypto";
import { mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import path from "node:path";

import { CLIENT_ID_VAR, CLIENT_SECRET_VAR, clearScanTokenCache } from "./auth.ts";
import { resolveConfig } from "./config.ts";
import * as consent from "./consent.ts";
import {
  accountPhrase,
  Cancelled,
  cleanDeviceName,
  credentialsSetElsewhere,
  deviceId,
  gatewayRestartNeeded,
  LoginError,
  type LoginDeps,
  type Pending,
  rememberDotenvCredentials,
  type Retry,
  saveAccount,
  startSignIn,
} from "./login.ts";
import { trimEndChars } from "./text.ts";

export const CMD = "/sentrook-login";
export const USAGE = `usage: ${CMD} [cancel]`;
export const RETRY: Retry = { again: (sentence) => `${sentence ? "Send" : "send"} ${CMD} again${sentence ? "." : ""}` };
export const CANCELLED = "Sign-in cancelled. Nothing was changed.";
export const NOTHING_WAITING = "No sign-in is waiting.";
export const STARTING = `A sign-in is starting. Send ${CMD} again in a moment to see its link.`;
export const NO_RESTART = "Sentrook checks tool calls from now on; no restart is needed.";
export const RESTART_NEEDED =
  "The gateway still uses the credentials it read from OpenClaw's .env before a sign-in on the gateway machine " +
  "replaced them. Restart the gateway (openclaw gateway restart) so it uses the saved ones; no new sign-in is needed.";
export const APPROVED_BEFORE_CANCEL = "The sign-in was approved before it could be cancelled.";
/** Where the outcome of the last chat sign-in is kept, for status. */
export const OUTCOME_FILE = "chat-login.json";
/** How long status shows an outcome other than connected. */
const OUTCOME_SHOWN_MS = 24 * 3600 * 1000;

/** What a chat sign-in reaches outside itself; tests replace each one. */
export interface ChatLoginRun {
  pluginConfig: Record<string, unknown>;
  /** The environment with OpenClaw's state-dir `.env` filled in (`envWithOpenclawDotenv`). */
  env: NodeJS.ProcessEnv;
  /** The gateway's own environment, to tell values that came from `.env` from values set elsewhere. */
  processEnv: NodeJS.ProcessEnv;
  /** Network, clock, host name and where the credentials are saved; `out` and `verify` are not used. */
  deps: LoginDeps;
  /** Puts the saved values into the running gateway (`applyToGateway`). */
  apply: (values: Record<string, string>) => void;
  /** Sends one message to the owner's direct message; null where there is none to send to (the Control UI). */
  tell: ((text: string) => void) | null;
  /** Checks again, just before saving, that the sender is still the owner; throws when not. */
  beforeWrite?: () => void;
  /** Writes one record to the traffic log (no link, code or account). */
  record?: (record: Record<string, unknown>) => void;
  /** The status command to point to where nothing can be sent. */
  statusCmd?: string;
}

/** Where a sign-in is: getting its code, waiting between polls, or a poll out (or answered) that a cancel cannot stop. */
type Phase = "starting" | "waiting" | "polling" | "answered";

interface Flow {
  phase: Phase;
  stateDir: string;
  url: string;
  userCode: string;
  deadline: number;
  now: () => number;
  /** Stops the requests that get the code (while starting). */
  stopStart: AbortController;
  /** Stops the waiting between polls. */
  stopWait: AbortController;
  /** The chat the sign-in was started from: told how it ends. */
  tell: ((text: string) => void) | null;
  afterwards: string;
  record: (record: Record<string, unknown>) => void;
  /** A cancel came in while a poll was out. */
  cancelLate: boolean;
}

let active: Flow | null = null;
const running = new Set<Promise<void>>();

/** Waits for every sign-in still running in the background (tests, shutdown). */
export async function waitForChatLogins(): Promise<void> {
  await Promise.allSettled([...running]);
}

/** Ends a waiting sign-in without saving anything (tests). */
export function resetChatLogin(): void {
  active?.stopStart.abort();
  active?.stopWait.abort();
  active = null;
}

/** The new credentials in the running gateway: its environment (which wins over `.env`) and a fresh scan token. */
export function applyToGateway(values: Record<string, string>, env: NodeJS.ProcessEnv = process.env): void {
  for (const key of [CLIENT_ID_VAR, CLIENT_SECRET_VAR]) {
    if (typeof values[key] === "string") env[key] = values[key];
  }
  rememberDotenvCredentials(env, values);
  clearScanTokenCache();
}

/** How a chat sign-in ended, as status shows it. */
export type Outcome = "connected" | "expired" | "denied" | "save_failed" | "failed" | "cancelled" | "refused";

const OUTCOME_TEXT: Record<Outcome, string> = {
  connected: "connected",
  expired: "the code expired before it was approved",
  denied: "denied in the browser",
  save_failed: "approved, but the credentials could not be saved",
  failed: "failed",
  cancelled: "cancelled",
  refused: "stopped: the sender is no longer the owner",
};

function saveOutcome(stateDir: string, outcome: Outcome, detail: string | null, now: Date): void {
  const file = path.join(stateDir, OUTCOME_FILE);
  try {
    mkdirSync(stateDir, { recursive: true, mode: 0o700 });
    const tmp = `${file}.${process.pid}-${randomBytes(4).toString("hex")}`;
    writeFileSync(tmp, JSON.stringify({ outcome, detail, at: now.toISOString() }) + "\n", { mode: 0o600 });
    renameSync(tmp, file);
  } catch {
    // status shows nothing about it
  }
}

/**
 * The status line about chat sign-ins, or null: one waiting in this gateway, or how the last one ended when that
 * was not a connection and was less than a day ago (where the chat it started from could not be told, the Control
 * UI, this is where the owner sees it).
 */
export function chatLoginStatus(stateDir: string, now: Date): string | null {
  if (active && active.stateDir === stateDir) return `chat sign-in: waiting for approval (${CMD} cancel stops it)`;
  try {
    const raw = JSON.parse(readFileSync(path.join(stateDir, OUTCOME_FILE), "utf8"));
    const outcome = raw?.outcome as Outcome;
    const at = new Date(raw?.at);
    if (!(outcome in OUTCOME_TEXT) || outcome === "connected" || Number.isNaN(at.getTime())) return null;
    if (now.getTime() - at.getTime() > OUTCOME_SHOWN_MS) return null;
    const detail = outcome === "failed" && typeof raw.detail === "string" ? ` (${raw.detail})` : "";
    return `chat sign-in: the last one ${OUTCOME_TEXT[outcome]}${detail}, ${at.toISOString().slice(0, 16).replace("T", " ")} UTC`;
  } catch {
    return null;
  }
}

/** The outcome a failure message stands for, and its first sentence (written by this plugin, never by the server). */
function failureOf(message: string): { outcome: Outcome; detail: string } {
  const detail = message.split(/(?<=\.)\s/)[0] ?? message;
  if (message.startsWith("The code expired")) return { outcome: "expired", detail };
  if (message.startsWith("Sign-in was denied")) return { outcome: "denied", detail };
  if (message.startsWith("Signed in, but")) return { outcome: "save_failed", detail };
  return { outcome: "failed", detail };
}

const minutesLeft = (seconds: number) => {
  const m = Math.max(1, Math.ceil(seconds / 60));
  return `${m} ${m === 1 ? "minute" : "minutes"}`;
};

function linkLines(url: string, userCode: string, seconds: number, afterwards: string): string {
  return [
    "Sign in to connect Sentrook:",
    "",
    url,
    "",
    `Open the link on any device, sign in or create a free FIDU account, and check the code matches: ${userCode}`,
    `The code expires in ${minutesLeft(seconds)}. ${afterwards}`,
    `To stop: ${CMD} cancel`,
  ].join("\n");
}

const afterwardsText = (run: ChatLoginRun) =>
  run.tell
    ? "Sentrook says here when it is connected."
    : `Once you have approved, send ${run.statusCmd ?? "/sentrook status"} here to check it is connected.`;

function cancel(run: ChatLoginRun): string {
  const flow = active;
  if (!flow) return NOTHING_WAITING;
  flow.stopWait.abort();
  if (flow.phase === "polling" || flow.phase === "answered") {
    // The identity service may be handing the credentials over right now; once it has, the earlier ones are gone.
    flow.cancelLate = true;
    return (
      "The identity service is answering this sign-in right now, so it can no longer be cancelled. If you approved " +
      `it, Sentrook keeps the new credentials and says so ${flow.tell ? "here" : `in ${run.statusCmd ?? "/sentrook status"}`}; ` +
      "if not, nothing is changed."
    );
  }
  flow.stopStart.abort();
  active = null;
  flow.record({ kind: "login", route: "chat", outcome: "cancelled" });
  saveOutcome(flow.stateDir, "cancelled", null, new Date());
  return CANCELLED;
}

/** `/sentrook-login [cancel]` for the owner; returns the reply. */
export async function chatLogin(rest: string, run: ChatLoginRun): Promise<string> {
  const op = rest.trim().toLowerCase();
  if (op === "cancel") return cancel(run);
  if (op) return USAGE;
  if (active) {
    if (active.phase === "starting") return STARTING;
    const left = active.deadline - active.now();
    if (left > 0 || active.phase !== "waiting") {
      return `A sign-in is already waiting for approval.\n\n${linkLines(active.url, active.userCode, Math.max(left, 1), active.afterwards)}`;
    }
    active.stopWait.abort();
    active = null;
  }

  const { deps } = run;
  const cfg = resolveConfig(run.pluginConfig, run.env);
  const issuer = cfg.endpoints.issuer;
  if (!issuer.ok) return `Sign-in failed: the OIDC issuer setting is not usable (${issuer.reason}).`;
  if (gatewayRestartNeeded(run.processEnv, run.env)) return RESTART_NEEDED;
  const elsewhere = credentialsSetElsewhere(run.pluginConfig, run.processEnv, run.env);
  if (elsewhere) {
    return (
      `Sentrook's credentials are already set in ${elsewhere}, which wins over what ${CMD} would store. ` +
      `Remove them there first, then ${RETRY.again(false)}.`
    );
  }
  const name = cleanDeviceName(undefined, deps.hostname());
  const record = run.record ?? (() => undefined);
  // The slot is taken before the first request, so two at once never start two sign-ins.
  const flow: Flow = {
    phase: "starting",
    stateDir: cfg.stateDir,
    url: "",
    userCode: "",
    deadline: 0,
    now: deps.now,
    stopStart: new AbortController(),
    stopWait: new AbortController(),
    tell: run.tell,
    afterwards: afterwardsText(run),
    record,
    cancelLate: false,
  };
  active = flow;
  const { stopStart, stopWait } = flow;
  const flowDeps: LoginDeps = {
    ...deps,
    // Only the requests that get the code are stopped by a cancel; a poll always gets its answer.
    cancel: stopStart.signal,
    fetchImpl: (async (input: any, init?: any) => {
      if (flow.phase === "waiting") flow.phase = "polling";
      try {
        const res = await deps.fetchImpl(input, init);
        if (flow.phase === "polling") flow.phase = res.ok ? "answered" : "waiting";
        return res;
      } catch (err) {
        if (flow.phase === "polling") flow.phase = "waiting";
        throw err;
      }
    }) as typeof fetch,
    sleep: (s) =>
      new Promise((resolve, reject) => {
        if (stopWait.signal.aborted) return reject(new Cancelled());
        const onAbort = () => reject(new Cancelled());
        stopWait.signal.addEventListener("abort", onAbort, { once: true });
        // One listener per wait, removed when it ends: a sign-in polls for up to an hour.
        deps.sleep(s).then(resolve, reject).finally(() => stopWait.signal.removeEventListener("abort", onAbort));
      }),
  };
  let pending: Pending;
  try {
    pending = await startSignIn(trimEndChars(issuer.url, "/"), name, deviceId(cfg.stateDir), flowDeps, RETRY);
  } catch (err) {
    if (active === flow) active = null;
    if (err instanceof Cancelled || stopStart.signal.aborted) return CANCELLED;
    if (err instanceof LoginError) return err.message;
    return `Sign-in failed: could not reach the identity service (${(err as Error)?.name ?? "error"}). Try again later.`;
  }
  if (stopStart.signal.aborted || active !== flow) return CANCELLED;
  flow.url = pending.url;
  flow.userCode = pending.userCode;
  flow.deadline = deps.now() + pending.expiresIn;
  flow.phase = "waiting";
  record({ kind: "login", route: "chat", outcome: "started" });

  const finished = (outcome: Outcome, text: string | null, detail: string | null = null) => {
    if (active === flow) active = null;
    record({ kind: "login", route: "chat", outcome });
    saveOutcome(flow.stateDir, outcome, detail, new Date());
    if (text !== null) flow.tell?.(text);
  };
  const background = (async () => {
    let signedIn;
    try {
      signedIn = await pending.finish();
    } catch (err) {
      if (err instanceof Cancelled) {
        // Cancelled between polls: the cancel already said so, unless it came while a poll was out.
        if (flow.cancelLate) finished("cancelled", null);
        else if (active === flow) active = null;
        return;
      }
      const message =
        err instanceof LoginError
          ? err.message
          : `Sign-in failed: could not reach the identity service (${(err as Error)?.name ?? "error"}). ${RETRY.again(true)}`;
      const { outcome, detail } = failureOf(message);
      return finished(outcome, message, detail);
    }
    // The credentials are handed over: the identity service has replaced this machine's earlier ones, so they are
    // saved even after a late cancel. Only a sender who is no longer the owner stops it here.
    try {
      run.beforeWrite?.();
    } catch {
      return finished("refused", null);
    }
    try {
      deps.save(signedIn.values);
    } catch (err) {
      const message =
        `Signed in, but the credentials could not be written (${(err as NodeJS.ErrnoException)?.code ?? "error"}). ` +
        `${RETRY.again(true)} Or run openclaw sentrook login on the gateway machine as the user that runs the gateway.`;
      return finished("save_failed", message, failureOf(message).detail);
    }
    run.apply(signedIn.values);
    // New credentials: a later withdrawal of consent is announced again.
    consent.reset(cfg.stateDir);
    saveAccount(cfg.stateDir, signedIn.account, new Date(), signedIn.values[CLIENT_ID_VAR] ?? null);
    finished(
      "connected",
      [
        ...(flow.cancelLate ? [APPROVED_BEFORE_CANCEL] : []),
        `Sentrook is connected as "${name}"${accountPhrase(signedIn.account)}. ${NO_RESTART}`,
        "",
        ...consent.signedInLines(signedIn.terms),
      ].join("\n"),
    );
  })();
  running.add(background);
  void background.finally(() => running.delete(background));
  return linkLines(pending.url, pending.userCode, pending.expiresIn, flow.afterwards);
}
