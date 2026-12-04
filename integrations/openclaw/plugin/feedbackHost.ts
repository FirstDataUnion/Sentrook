/**
 * Feedback mode on OpenClaw: the counter for a plugin config (`feedback.ts`), and what the weekly install profile
 * reads from the host. Names read here (chat apps, MCP servers, skills) are filtered by `feedback.profileOf` before
 * anything is sent: only public catalog names and known chat platforms leave the machine.
 */

import { readdirSync } from "node:fs";
import os from "node:os";
import path from "node:path";

import { pluginRoot } from "./agentSkills.ts";
import { getScanAccessToken, resolveOidcCredentials } from "./auth.ts";
import type { PluginConfig } from "./config.ts";
import { listCronJobs } from "./cronDelivery.ts";
import { Feedback, type Inventory } from "./feedback.ts";
import * as grants from "./grants.ts";
import { PLUGIN_VERSION } from "./planir.ts";
import { Store } from "./store.ts";
import * as trust from "./trust.ts";

/** The bundled public catalog, at the plugin's root (beside `agent-rules.txt`); none: every name is `custom`. */
export function catalogFile(root: string | null = pluginRoot()): string {
  return root ? path.join(root, "feedback-catalog.json") : "";
}

const isObj = (v: unknown): v is Record<string, any> => !!v && typeof v === "object" && !Array.isArray(v);

function dirNames(dir: string): string[] {
  try {
    return readdirSync(dir, { withFileTypes: true })
      .filter((d) => d.isDirectory() && !d.name.startsWith("."))
      .map((d) => d.name);
  } catch {
    return [];
  }
}

export interface HostView {
  hostConfig?: unknown;
  openclawDir?: string;
  hostVersion?: unknown;
}

export function inventory(cfg: PluginConfig, host: HostView): Inventory {
  const hc = isObj(host.hostConfig) ? host.hostConfig : {};
  const channels = isObj(hc.channels) ? hc.channels : {};
  const chat = Object.keys(channels).filter((app) => !(isObj(channels[app]) && channels[app].enabled === false));
  const data = grants.load(cfg.stateDir);
  const kindOf = (e: unknown) => (isObj(e) && typeof e.kind === "string" ? e.kind : "other");
  const t = trust.of(cfg);
  const skills = new Set<string>([
    ...(isObj(hc.skills) && isObj(hc.skills.entries) ? Object.keys(hc.skills.entries) : []),
    ...(host.openclawDir ? dirNames(path.join(host.openclawDir, "skills")) : []),
  ]);
  let cron = 0;
  try {
    cron = host.openclawDir ? listCronJobs(host.openclawDir).filter((j) => j.enabled).length : 0;
  } catch {
    cron = 0;
  }
  return {
    host_version: typeof host.hostVersion === "string" ? host.hostVersion : null,
    os: os.platform(),
    mode: cfg.mode,
    traffic_log: cfg.trafficLog.enabled,
    chat_platforms: chat,
    attended_platforms: [],
    cron_jobs: cron,
    grants: (data?.grants ?? []).map(kindOf),
    bindings: (data?.bindings ?? []).map(kindOf),
    trusted: { chats: t.chats.size, users: trust.userCount(t) },
    mcp_servers: isObj(hc.mcp) && isObj(hc.mcp.servers) ? Object.keys(hc.mcp.servers) : [],
    skills: [...skills],
  };
}

/** The counter for this config. `host` is read only when a profile is built. */
export function feedbackFor(
  cfg: PluginConfig,
  pluginConfig: Record<string, unknown>,
  env: NodeJS.ProcessEnv,
  host: () => HostView,
  onError?: (msg: string) => void,
  fetchImpl?: typeof fetch,
): Feedback {
  return new Feedback({
    stateDir: cfg.stateDir,
    host: "openclaw",
    pluginVersion: PLUGIN_VERSION,
    scanUrl: () => (cfg.endpoints.scan.ok ? cfg.endpoints.scan.url : null),
    token: async () => {
      const issuer = cfg.endpoints.issuer;
      const oidc = issuer.ok ? resolveOidcCredentials(pluginConfig, env, issuer.url) : null;
      if (!oidc) throw new Error("not signed in");
      return getScanAccessToken(oidc, fetchImpl);
    },
    inventory: () => inventory(cfg, host()),
    noticeTargetSet: () => {
      try {
        return new Store(cfg.stateDir).loadNotify() !== null;
      } catch {
        return null;
      }
    },
    catalogFile: catalogFile(),
    fetchImpl,
    onError,
    command: (verb) => `/sentrook-feedback ${verb}`,
  });
}
