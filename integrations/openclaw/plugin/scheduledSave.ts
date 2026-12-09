/**
 * A memory save inside one of the agent's own cron jobs, let through without asking when the scanner vouches for it.
 *
 * A job that reports "if anything changed" saves what it saw to memory so its next run can compare. The run is
 * unattended, so a save the scanner reviews would be held for an owner who is not there, and the job's next run would
 * have nothing to compare against. The scanner reports such a save as `scheduled_save` (only on a request with trigger
 * `scheduled`, which is how this plugin sends a cron run's calls) and marks it `lenient` only when the saved text adds
 * nothing (no command, link, host, address or other destination, secret or permission change), the rules found nothing
 * but the write into memory, no floor applies, and the self-edit judge found no instruction taken from what the job
 * read, no loosened oversight and no claim about the owner.
 *
 * A review the scanner marks that way (`lenientOf`), on an ok scan, below the block line and not enforced, runs on a
 * cron run the plugin knows the job of, and the owner gets a notice (`letThroughText`), at most once per job in the
 * scan-failure notices' quiet period. The owner's denial for the job and action still refuses it, and their pass
 * still lets it through, as for any held call. Anything else stays held as before. A sub-agent of a cron job, a hook
 * run, a heartbeat and OpenClaw's own background saves are not cron runs here; the background saves have their own
 * policy (`backgroundSave.ts`). The decisions and the notice's fixed lines are shared with the Hermes plugin
 * (`integrations/fixtures/scheduled-save`).
 */

import { inert } from "./hold.ts";
import type { ScanResponse } from "./scanClient.ts";
import { QUIET_MS } from "./scanFailureNotice.ts";

/** How the owner's notices name the save. */
export const WHAT = "memory save in a scheduled job";

/** The notice's first line. */
export const FIRST_LINE =
  `Sentrook let a ${WHAT} through without asking, though it would normally hold a save like this for you: the ` +
  "saved text adds no command, link, address, secret or permission change.";

/**
 * Whether the scanner marks this reviewed save of a cron run as one to let through: `scheduled_save.lenient` is a JSON
 * true on an ok scan of a request sent with trigger `scheduled`, and the review is not enforced and under the block
 * line. A missing or malformed field (an older scanner) is not lenient.
 */
export function lenientOf(resp: ScanResponse, triggerKind: string, blockAt: number): boolean {
  const block: unknown = (resp as { scheduled_save?: unknown }).scheduled_save;
  if (triggerKind !== "scheduled" || !block || typeof block !== "object" || Array.isArray(block)) return false;
  return (
    (block as { lenient?: unknown }).lenient === true &&
    resp.status === "ok" &&
    resp.enforced !== "review" &&
    resp.enforced !== "block" &&
    typeof resp.risk === "number" &&
    resp.risk < blockAt
  );
}

/** What the notice's quiet period is kept by: the cron job. */
export function quietKey(jobId: string): string {
  return `scheduled_save:job:${jobId}`;
}

/**
 * The owner's notice that a reviewed memory save of a cron run ran without asking. Built as the background-save notices
 * are: fixed words, the run (`hold.whereText`'s, already inert), the tool and its description as a review card shows
 * it, and the call (`history.callLines`, empty when the owner hid calls). `requestId` is null when the traffic log is
 * off.
 */
export function letThroughText(
  tool: string,
  shown: string,
  where: string,
  requestId: string | null,
  call: readonly string[] = [],
): string {
  const id = requestId === null ? null : inert(requestId, 36).slice(0, 8);
  return [
    FIRST_LINE,
    `Run: ${where}`,
    `Save: ${inert(tool, 80)}: ${inert(shown, 160)}`,
    ...call,
    ...(id ? [`Details: /sentrook why ${id}; every call is in /sentrook history.`] : []),
    `More saves let through in this job are not announced for ${QUIET_MS / 3600_000} hours.`,
  ].join("\n");
}
