/**
 * Whether OpenClaw lets the plugin read the conversation (`plugins.entries.sentrook.hooks.allowConversationAccess`).
 *
 * Without it OpenClaw drops the plugin's `before_prompt_build` and `before_agent_run` hooks, so a scan carries no
 * request text and no trigger, and the scanner cannot tell whether a call follows from what the owner asked for.
 * Scanning itself goes on, so nothing else shows that the setting is missing.
 */

/** `missing`: never set, which OpenClaw reads as no. `off`: the owner set it to false. */
export type ConversationAccess = "on" | "off" | "missing";

/** The setting in OpenClaw's config; null when the config cannot be read. */
export function conversationAccess(hostConfig: unknown): ConversationAccess | null {
  if (!hostConfig || typeof hostConfig !== "object") return null;
  const value = (hostConfig as any).plugins?.entries?.sentrook?.hooks?.allowConversationAccess;
  return value === true ? "on" : value === false ? "off" : "missing";
}

/** What the owner reads when the setting is missing: what goes wrong, and the line to run. */
export const ACCESS_WARNING =
  "OpenClaw does not let Sentrook read the conversation, so Sentrook cannot see what you asked your agent for and " +
  "flags more of your routine work. Turn it on: in a terminal on the gateway machine, run openclaw config set " +
  "plugins.entries.sentrook.hooks.allowConversationAccess true && openclaw gateway restart";

/** The setting in one line, for status and verify. */
export function accessText(access: ConversationAccess): string {
  if (access === "missing") return ACCESS_WARNING;
  if (access === "on") return "on";
  return (
    "off, as set in OpenClaw's config (plugins.entries.sentrook.hooks.allowConversationAccess): Sentrook cannot see " +
    "what you asked your agent for, so it flags more of your routine work"
  );
}
