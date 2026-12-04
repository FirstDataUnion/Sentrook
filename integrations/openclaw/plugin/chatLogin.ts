/**
 * `/sentrook-login`: sign in from the owner's own direct message to the agent, for owners who talk to it only from a
 * chat app (or the Control UI) and have no terminal on the gateway machine.
 *
 * The same device sign-in as `openclaw sentrook login` (login.ts): the reply gives the link and the code; the wait for
 * approval runs in the gateway in the background, one sign-in at a time, and ends when the code expires or with
 * `/sentrook-login cancel`. Once approved, the credentials go into OpenClaw's state-dir `.env` and into the running
 * gateway (its environment and the scan token cache), so no restart is needed, and the owner is told in the same direct
 * message, with the FIDU account that approved it when the identity service names one. From the Control UI, which
 * Sentrook cannot send to, `/sentrook status` shows it.
 *
 * Owner only, and never in a group or channel room (owner.ts): whoever approves the link chooses the account the
 * plugin scans with, so the link goes only where the owner alone reads it. OpenClaw writes a command's reply into the
 * session transcript, so the agent can see the link; the account shown afterwards is how a wrong approver is noticed.
 */

import { CLIENT_ID_VAR, CLIENT_SECRET_VAR, clearScanTokenCache } from "./auth.ts";
import { resolveConfig } from "./config.ts";
import * as consent from "./consent.ts";
import {
  accountPhrase,
  Cancelled,
  cleanDeviceName,
  credentialsSetElsewhere,
  deviceId,
  LoginError,
  type LoginDeps,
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
export const NO_RESTART = "Sentrook checks tool calls from now on; no restart is needed.";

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
  /** Writes one record to the traffic log (no link, code or account). */
  record?: (record: Record<string, unknown>) => void;
  /** The status command to point to where nothing can be sent. */
  statusCmd?: string;
}

interface Flow {
  url: string;
  userCode: string;
  deadline: number;
  now: () => number;
  controller: AbortController;
}

let active: Flow | null = null;
const running = new Set<Promise<void>>();

/** Waits for every sign-in still running in the background (tests, shutdown). */
export async function waitForChatLogins(): Promise<void> {
  await Promise.allSettled([...running]);
}

/** Ends a waiting sign-in without saving anything (tests). */
export function resetChatLogin(): void {
  active?.controller.abort();
  active = null;
}

/** The new credentials in the running gateway: its environment (which wins over `.env`) and a fresh scan token. */
export function applyToGateway(values: Record<string, string>, env: NodeJS.ProcessEnv = process.env): void {
  for (const key of [CLIENT_ID_VAR, CLIENT_SECRET_VAR]) {
    if (typeof values[key] === "string") env[key] = values[key];
  }
  clearScanTokenCache();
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

/** `/sentrook-login [cancel]` for the owner; returns the reply. */
export async function chatLogin(rest: string, run: ChatLoginRun): Promise<string> {
  const op = rest.trim().toLowerCase();
  if (op === "cancel") {
    if (!active) return NOTHING_WAITING;
    active.controller.abort();
    active = null;
    run.record?.({ kind: "login", route: "chat", outcome: "cancelled" });
    return CANCELLED;
  }
  if (op) return USAGE;
  if (active) {
    const left = active.deadline - active.now();
    if (left > 0) {
      return `A sign-in is already waiting for approval.\n\n${linkLines(active.url, active.userCode, left, afterwardsText(run))}`;
    }
    active.controller.abort();
    active = null;
  }

  const { deps } = run;
  const cfg = resolveConfig(run.pluginConfig, run.env);
  const issuer = cfg.endpoints.issuer;
  if (!issuer.ok) return `Sign-in failed: the OIDC issuer setting is not usable (${issuer.reason}).`;
  const elsewhere = credentialsSetElsewhere(run.pluginConfig, run.processEnv, run.env);
  if (elsewhere) {
    return (
      `Sentrook's credentials are already set in ${elsewhere}, which wins over what ${CMD} would store. ` +
      `Remove them there first, then ${RETRY.again(false)}.`
    );
  }
  const name = cleanDeviceName(undefined, deps.hostname());
  const controller = new AbortController();
  const flowDeps: LoginDeps = {
    ...deps,
    cancel: controller.signal,
    sleep: (s) =>
      new Promise((resolve, reject) => {
        if (controller.signal.aborted) return reject(new Cancelled());
        const onAbort = () => reject(new Cancelled());
        controller.signal.addEventListener("abort", onAbort, { once: true });
        // One listener per wait, removed when it ends: a sign-in polls for up to an hour.
        deps.sleep(s).then(resolve, reject).finally(() => controller.signal.removeEventListener("abort", onAbort));
      }),
  };
  let pending;
  try {
    pending = await startSignIn(trimEndChars(issuer.url, "/"), name, deviceId(cfg.stateDir), flowDeps, RETRY);
  } catch (err) {
    if (err instanceof LoginError) return err.message;
    return `Sign-in failed: could not reach the identity service (${(err as Error)?.name ?? "error"}). Try again later.`;
  }
  const flow: Flow = {
    url: pending.url,
    userCode: pending.userCode,
    deadline: deps.now() + pending.expiresIn,
    now: deps.now,
    controller,
  };
  active = flow;
  run.record?.({ kind: "login", route: "chat", outcome: "started" });

  const finished = (outcome: string, text: string | null) => {
    if (active === flow) active = null;
    run.record?.({ kind: "login", route: "chat", outcome });
    if (text !== null) run.tell?.(text);
  };
  const background = (async () => {
    let signedIn;
    try {
      signedIn = await pending.finish();
    } catch (err) {
      if (err instanceof Cancelled || controller.signal.aborted) {
        if (active === flow) active = null;
        return;
      }
      if (err instanceof LoginError) return finished("failed", err.message);
      return finished(
        "failed",
        `Sign-in failed: could not reach the identity service (${(err as Error)?.name ?? "error"}). ${RETRY.again(true)}`,
      );
    }
    if (controller.signal.aborted) {
      if (active === flow) active = null;
      return;
    }
    try {
      deps.save(signedIn.values);
    } catch (err) {
      return finished(
        "failed",
        `Signed in, but the credentials could not be written (${(err as NodeJS.ErrnoException)?.code ?? "error"}). ` +
          `${RETRY.again(true)} Or run openclaw sentrook login on the gateway machine as the user that runs the gateway.`,
      );
    }
    run.apply(signedIn.values);
    // New credentials: a later withdrawal of consent is announced again.
    consent.reset(cfg.stateDir);
    saveAccount(cfg.stateDir, signedIn.account, new Date());
    finished(
      "connected",
      [
        `Sentrook is connected as "${name}"${accountPhrase(signedIn.account)}. ${NO_RESTART}`,
        "",
        ...consent.signedInLines(signedIn.terms),
      ].join("\n"),
    );
  })();
  running.add(background);
  void background.finally(() => running.delete(background));
  return linkLines(pending.url, pending.userCode, pending.expiresIn, afterwardsText(run));
}
