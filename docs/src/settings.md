# Settings and files: Sentrook for {{host}}

Every Sentrook setting on {{host}}, the credentials, what the plugin sends and keeps on the machine, and how to update
or remove it.

## Settings

{{#hermes}}
- Set: `{{config_set}}.<key> <value>`, then restart Hermes.
- Env var: read from the environment Hermes starts with. Setting and variable both set → the setting wins.
- The scan credentials are not settings: [Credentials](#credentials).
{{/hermes}}
{{#openclaw}}
- Set: `{{config_set}}.<key> <value>`, then restart the gateway.
- Env var: read from the gateway's environment, then from `~/.openclaw/.env`. Config value and variable both set →
  the config value wins.
- Sentrook checks these settings itself; OpenClaw accepts any value for them.
- A setting Sentrook cannot read as written (a misspelt key, a value of the wrong type or out of range) → ignored or
  replaced, the stricter way where there is one. It never turns scanning off.
- Such a setting is reported in the gateway log at start, on the `settings` line of `{{cli verify}}` and
  `{{cmd status}}`, and in a notice to you at most every 6 hours while it stands.
- `openclaw doctor --fix` leaves Sentrook's settings alone.
{{/openclaw}}

| Key | Env var | Type | Default | Values | Effect |
| --- | --- | --- | --- | --- | --- |
{{#hermes}}
| `mode` | `SENTROOK_MODE` | string | `enforce` | `enforce`, `observe` | [Observe mode](behaviour.md#observe-mode) scores and logs, never blocks or asks |
| `review_at` | `SENTROOK_REVIEW_AT` | number | `45` | 0 to 100 | Review at or above this risk ([decision order](behaviour.md#how-enforce-mode-decides)) |
| `block_at` | `SENTROOK_BLOCK_AT` | number | `80` | 0 to 101; never below `review_at` | Block at or above this risk |
| `on_scan_error` | `SENTROOK_ON_SCAN_ERROR` | string | `review` | `allow`, `deny`, `review` | The decision when [the scan fails](behaviour.md#when-the-scan-service-fails) |
| `timeout_ms` | `SENTROOK_SCAN_TIMEOUT_MS` | integer | `30000` | at least 1000 | Milliseconds to wait for a scan |
| `attended_platforms` | `SENTROOK_ATTENDED_PLATFORMS` | list | none | session platforms, such as `api_server` | Extra [attended platforms](behaviour.md#attended-platforms) |
| `skill_review` | `SENTROOK_SKILL_REVIEW` | string | `allow` | `allow`, `review` | [Skill review](#skill-review) |
| `owner_channel` | `SENTROOK_OWNER_CHANNEL` | string | none | a platform, such as `telegram` | Its home channel gets the notices, unless `{{cmd notify}}` set a target ([Where notices go](behaviour.md#where-notices-go)) |
| `hide_tool_calls` | `SENTROOK_HIDE_TOOL_CALLS` | boolean | `false` | `true`, `false` | [Hide tool calls](#hide-tool-calls) |
| `dashboard_show_calls` | | | | | Replaced by `hide_tool_calls`; does nothing |
| `trusted_chats` | `SENTROOK_TRUSTED_CHATS` | list | none | `<platform>:<chat id>`, `discord:server:<server id>`, `{chat, owner_only: true}` | [Trusted chats](commands.md#trusted-chats-and-users) |
| `trusted_senders` | `SENTROOK_TRUSTED_SENDERS` | list | none | `<platform>:<user id>` | [Trusted users](commands.md#trusted-chats-and-users) |
| `grants` | | list | none | `{kind, pattern, allows?, scope?}` | Standing grants ([in config](commands.md#grants-and-bindings-in-config)) |
| `channel_bindings` | | list | none | channel patterns | Channels this deployment normally delivers to ([in config](commands.md#grants-and-bindings-in-config)) |
| `history_limit` | | integer | `20` | 1 to 200 | Earlier calls of the session a scan sends |
| `input_cap_bytes` | | integer | `262144` | at least 1024 | Largest tool input sent in full; beyond it, head and tail |
| `history_args_cap_bytes` | | integer | `4096` | at least 256 | Largest earlier-call arguments sent in full |
| `packs` | | list | `tier1` | pack names | Scan packs sent with each scan |
| `traffic_log.enabled` | `SENTROOK_TRAFFIC_LOG_ENABLED` | boolean | `true` | `true`, `false` | Keep the traffic log. `false`: `history`, `why` and the dashboard show nothing, and `report` cannot prepare a scan |
| `traffic_log.path` | `SENTROOK_TRAFFIC_LOG` | string | `traffic.jsonl` in `state_dir` | a path | Where the traffic log is written |
| `traffic_log.max_bytes` | | integer | `52428800` | at least 1024 | Size at which the traffic log is rotated |
| `state_dir` | | string | `sentrook/` in Hermes's home | a path | The plugin's folder ([Files on disk](#files-on-disk)) |
| `scan_url` | `SENTROOK_SCAN_URL` | string | hosted service | https on a `firstdataunion.org` host | Scan service |
| `oidc_issuer` | `SENTROOK_OIDC_ISSUER` | string | hosted service | https on a `firstdataunion.org` host | Identity service |
| `rookery_url` | `SENTROOK_ROOKERY_URL` | string | hosted service | https on a `firstdataunion.org` host | Rookery service |
| `oidc_audience` | `SENTROOK_OIDC_AUDIENCE` | string | `sentrook` | text | Token audience |
| `oidc_scope` | `SENTROOK_OIDC_SCOPE` | string | `sentrook.scan` | text | Token scope |
| | `SENTROOK_SETUP_WINDOW` | | on | `off`, `0`, `false`, `no` | A new install starts no [setup mode](behaviour.md#setup-mode) |
{{/hermes}}
{{#openclaw}}
| `mode` | `SENTROOK_MODE` | string | `enforce` | `enforce`, `observe` | [Observe mode](behaviour.md#observe-mode) scores and logs, never blocks or asks |
| `reviewAt` | `SENTROOK_REVIEW_AT` | number | `45` | 0 to 100 | Review at or above this risk ([decision order](behaviour.md#how-enforce-mode-decides)) |
| `blockAt` | `SENTROOK_BLOCK_AT` | number | `80` | 0 to 101; never below `reviewAt` | Block at or above this risk |
| `onScanError` | `SENTROOK_ON_SCAN_ERROR` | string | `review` | `allow`, `deny`, `review` | The decision when [the scan fails](behaviour.md#when-the-scan-service-fails) |
| `timeoutMs` | `SENTROOK_SCAN_TIMEOUT_MS` | number | `30000` | at least 1000 | Milliseconds to wait for a scan |
| `approval.interactiveTimeoutMs` | `SENTROOK_APPROVAL_TIMEOUT_MS` | integer | `300000` | at least 1 | Milliseconds a review in a chat waits for your answer |
| `approval.scheduledIntentKinds` | | list | `cron`, `subagent` | `user`, `cron`, `subagent`, `system` | Kinds of run counted as [unattended](behaviour.md#attended-and-unattended-runs). Runs OpenClaw shows no prompt in are held whatever it says; it can only add runs (`user`, `system`) |
| `skillReview` | `SENTROOK_SKILL_REVIEW` | string | `allow` | `allow`, `review` | [Skill review](#skill-review) |
| `hideToolCalls` | `SENTROOK_HIDE_TOOL_CALLS` | boolean | `false` | `true`, `false` | [Hide tool calls](#hide-tool-calls) |
| `dashboardShowCalls` | | | | | Replaced by `hideToolCalls`; still accepted, does nothing |
| `trustedChats` | `SENTROOK_TRUSTED_CHATS` | list | none | `<platform>:<chat id>`, `discord:server:<server id>`, `{ "chat": ..., "owner_only": true }` | [Trusted chats](commands.md#trusted-chats-and-users) |
| `trustedSenders` | `SENTROOK_TRUSTED_SENDERS` | list | none | `<platform>:<user id>` | [Trusted users](commands.md#trusted-chats-and-users) |
| `trustedRoles` | `SENTROOK_TRUSTED_ROLES` | list | none | chat role ids (Discord roles, for example) | Members' messages count as trusted. No command sets these |
| `grants` | | list | none | `{kind, pattern, allows?, scope?}` | Standing grants ([in config](commands.md#grants-and-bindings-in-config)) |
| `channelBindings` | | list | none | channel patterns | Channels this deployment normally delivers to ([in config](commands.md#grants-and-bindings-in-config)) |
| `historyLimit` | | number | `20` | 1 to 200 | Earlier calls of the session a scan sends |
| `inputCapBytes` | | number | `262144` | at least 1024 | Largest tool input sent in full; beyond it, head and tail |
| `historyArgsCapBytes` | | number | `4096` | at least 256 | Largest earlier-call arguments sent in full |
| `packs` | | list | `tier1` | pack names | Scan packs sent with each scan |
| `trafficLog.enabled` | `SENTROOK_TRAFFIC_LOG_ENABLED` | boolean | `true` | `true`, `false` | Keep the traffic log. `false`: `history`, `why` and the dashboard show nothing, and `report` cannot prepare a scan |
| `trafficLog.path` | `SENTROOK_TRAFFIC_LOG` | string | `traffic.jsonl` in `stateDir` | a path | Where the traffic log is written |
| `trafficLog.maxBytes` | | number | `52428800` | at least 1024 | Size at which the traffic log is rotated |
| `stateDir` | | string | `~/.openclaw/sentrook` | a path | The plugin's folder ([Files on disk](#files-on-disk)) |
| `scanUrl` | `SENTROOK_SCAN_URL` | string | hosted service | https on a `firstdataunion.org` host | Scan service |
| `oidcIssuer` | `SENTROOK_OIDC_ISSUER` | string | hosted service | https on a `firstdataunion.org` host | Identity service |
| `rookeryUrl` | `SENTROOK_ROOKERY_URL` | string | hosted service | https on a `firstdataunion.org` host | Rookery service |
| `clientId` | `SENTROOK_SCAN_CLIENT_ID` | string or env reference | none | | Scan client ID ([Credentials](#credentials)) |
| `clientSecret` | `SENTROOK_SCAN_CLIENT_SECRET` | string or env reference | none | | Scan client secret. Text is accepted; an env reference keeps the value out of `openclaw.json` |
| `oidcAudience` | `SENTROOK_OIDC_AUDIENCE` | string or env reference | `sentrook` | | Token audience |
| `oidcScope` | `SENTROOK_OIDC_SCOPE` | string or env reference | `sentrook.scan` | | Token scope |
| | `SENTROOK_SETUP_WINDOW` | | on | `off`, `0`, `false`, `no` | A new install starts no [setup mode](behaviour.md#setup-mode) |
{{/openclaw}}

### Hide tool calls

`{{hide_key}}`, default `false`. With `true`, the call itself (tool and arguments, secrets masked, long text cut)
is left out of the three places that show it: `{{cmd why}}`, background-save notices and the dashboard's
**Show the call**.

{{#hermes}}
- A shown call is read by anyone who can read your chat or open the dashboard: set `true` where others can.
- Set: `{{config_set}}.hide_tool_calls true`.
{{/hermes}}
{{#openclaw}}
- A shown call is read by anyone who can read your chat or open the tab, and anyone with gateway access can open the
  tab: set `true` on a gateway you share.
- Set: `{{config_set}}.hideToolCalls true`.
{{/openclaw}}

### Skill review

| Value | {{host}}'s background skill and memory saves | Conversation |
| --- | --- | --- |
{{#hermes}}
| `allow` (default) | Declared to Sentrook as Hermes's own saves | The redacted recent conversation is sent with each save; a redacted copy of recent messages is kept in `conversations/` |
{{/hermes}}
{{#openclaw}}
| `allow` (default) | Declared to Sentrook as OpenClaw's own saves | The redacted part of the conversation is sent with each save; a redacted copy is kept in `selfedit/` for up to 7 days |
{{/openclaw}}
| `review` | Sent like any other call | Not sent; the kept copies are deleted |

- Either value: these saves never ask
  ([Background skill and memory saves](behaviour.md#background-skill-and-memory-saves)).
{{#hermes}}
- A YAML `false` (`off`, `no`) reads as `review`; `true` reads as `allow`.
{{/hermes}}
- Any other value reads as `allow`, and `status` names it.
{{#hermes}}

### Notes into a session

A Hermes setting, beside the plugin's `settings` block, not inside it:

```yaml
plugins:
  entries:
    sentrook:
      allow_gateway_injection: true
```

```bash
hermes config set plugins.entries.sentrook.allow_gateway_injection true
```

- Default: off. Hermes accepts a message a plugin posts into a session only with this set.
- Used for one thing: after `/sentrook allow <id>` on a
  [hold in a session that is still open](behaviour.md#a-hold-in-a-session-that-is-still-open), a note telling the
  agent there that it may retry the call.
- Off: the pass is still set; the reply says the agent was not told.
{{/hermes}}

## Requirements

{{#hermes}}
- Hermes Agent **v0.23.0 or newer** (`hermes --version`), the oldest version the plugin declares. Tested on {{tested_floor}}
  and {{tested_latest}}. On an older Hermes, update Hermes first (`hermes update`).
- Plugins loaded inside Hermes: `plugins.isolation: in_process`, the default ([Plugin isolation](#plugin-isolation)).
- A shell on the machine that runs Hermes, as the user that runs it. In Docker, run the commands inside the
  container (`docker exec -it <container> sh`).
- A FIDU account. It is free, and you can create one while signing in.
- Hermes's home: `~/.hermes` (`/opt/data` in the Docker image), or where `HERMES_STATE_DIR` or, failing that,
  `HERMES_HOME` points. `hermes config path`
  prints the settings file inside it.

### Plugin isolation

With `plugins.isolation: host` Hermes runs plugins in a separate process.

| Area | With `plugins.isolation: host` |
| --- | --- |
| Scanning | Every call is still scanned |
| Background skill and memory saves | Not recognised: the plugin cannot tell one from your own call. Scanned like any other call of your session, without the conversation; none of [Background skill and memory saves](behaviour.md#background-skill-and-memory-saves) applies |
| A background save Sentrook would ask about | An ordinary approval prompt in your session. On the local terminal it is refused by Hermes's background review, which cannot ask you; history shows it as denied, not as auto-denied by the review loop |
| Status and log | `/sentrook status` shows `background saves: not recognised`. The plugin logs a warning when it starts, in Hermes's `agent.log`, as a line from the plugin host |
| Command line | No `hermes sentrook` commands (`verify`, `history` and the rest). Use `/sentrook` in a chat or the terminal session; check the setup with `/sentrook status` |
| Sign-in | No `hermes sentrook login`: send `/sentrook login` or [set the credentials by hand](#set-the-credentials-by-hand). Hermes's writer stores the credentials from the plugin host, where the plugin reads them. The cards and the agent name `/sentrook login` first |
| Agent tools | `sentrook_setup_report` and `sentrook_propose_setup`: the whole answer is "Setup needs the owner in a direct chat." |

Set it back, then restart Hermes:

```bash
hermes config set plugins.isolation in_process
```

{{/hermes}}
{{#openclaw}}
- OpenClaw **2026.9.5 or newer** (`openclaw --version`). Tested on {{tested_floor}} and {{tested_latest}}. Older releases refuse to
  install the plugin.
- A shell on the machine that runs the OpenClaw gateway, as the user that runs it.
- A FIDU account. It is free, and you can create one while signing in.
- OpenClaw's home: `~/.openclaw` unless `OPENCLAW_STATE_DIR` or `OPENCLAW_HOME` says otherwise. The paths on this page
  assume the default.

{{/openclaw}}
## Credentials

The scan credentials: `SENTROOK_SCAN_CLIENT_ID` and `SENTROOK_SCAN_CLIENT_SECRET`, from the identity service. Set
them with `{{cli login}}` ([quick start, step 2](quick-start.md#2-sign-in)), with `{{cmd login}}` in a chat,
or by hand.

{{#hermes}}
- Stored: by Hermes, with its own writer, in its `.env`.
- Written by: `hermes sentrook login`, or `/sentrook login` from the running gateway. Both contact the identity
  service.
- Read: through Hermes only. The plugin never reads `.env`, `auth.json` or any other credential file.
{{/hermes}}
{{#openclaw}}
- Stored: as two lines in `~/.openclaw/.env` (mode 600).
- Written by: `openclaw sentrook login`, or `/sentrook login` from the running gateway. Both contact the identity
  service, replace earlier lines and leave every other line as it was.
- Read: the plugin reads `~/.openclaw/.env` itself, at each scan and command, whether or not `clientId` and
  `clientSecret` are set. It uses only its own `SENTROOK_*` entries (the credentials, and settings such as
  `SENTROOK_MODE`), and only where its config and OpenClaw's environment do not already set them. It reads no other
  credential file.
{{/openclaw}}

### Sign in from a chat

{{#hermes}}
1. Send `/sentrook login` to the bot in a direct message.
2. The reply gives the same link and code as `hermes sentrook login`. Approve as in the
   [quick start, step 2](quick-start.md#2-sign-in).
3. Sentrook has Hermes store the credentials with its own writer and uses them at once, with no restart.
4. Sentrook says in the same chat that it is connected, naming the FIDU account that approved it when the identity
   service gives one (masked, such as `m…@example.com`).

- Only you, in your direct message with the bot. In a group chat or server channel → refused, so the link never
  reaches a room. Cron jobs, sub-agents, webhooks, the API server and the agent cannot run it.
- One sign-in waits at a time. Sending `/sentrook login` again → the same link.
- `/sentrook login cancel`, or a code that expires → the sign-in stops and nothing is stored.
- A cancel that arrives while the identity service is already answering → cannot stop it. If you had approved, the
  identity service has replaced this machine's earlier credentials, so Sentrook keeps the new ones and says so.
- In `hermes chat` or the desktop app → it works, but Sentrook cannot send there. `/sentrook status` shows a sign-in
  that is waiting and, for a day, how the last one ended if it did not connect.
- `/sentrook status` shows the approving account after either way of signing in, as long as those are the credentials
  in use (not after you set others by hand).
- Hermes cannot store the credentials from a chat → the reply says so:
  [set them by hand](#set-the-credentials-by-hand).
- On a gateway that serves several profiles, a command run for a profile other than the gateway's own → refused. Run
  `hermes sentrook login` for that profile instead.

{{/hermes}}
{{#openclaw}}
1. Send `/sentrook login` to the agent in a direct message, or in the Control UI.
2. The reply gives the same link and code as `openclaw sentrook login`. Approve as in the
   [quick start, step 2](quick-start.md#2-sign-in).
3. Sentrook saves the credentials to `~/.openclaw/.env` and uses them at once, with no gateway restart.
4. Sentrook says in the same chat that it is connected, naming the FIDU account that approved it when the identity
   service gives one (masked, such as `m…@example.com`).

- Only you (OpenClaw's owner check, as for the other owner commands), in your direct message or the Control UI. In a
  group or channel room → refused, so the link never reaches a room. Cron jobs, heartbeats, subagents and the agent
  cannot run it.
- You stop being the owner before you approve → nothing is saved.
- One sign-in waits at a time. Sending `/sentrook login` again → the same link.
- `/sentrook login cancel`, or a code that expires → the sign-in stops and nothing is saved.
- A cancel that arrives while the identity service is already answering → cannot stop it. If you had approved, the
  identity service has replaced this machine's earlier credentials, so Sentrook keeps the new ones and says so.
- In the Control UI → Sentrook cannot send a message afterwards. `/sentrook status` shows a sign-in that is waiting
  and, for a day, how the last one ended if it did not connect.
- `/sentrook status` shows the approving account after either way of signing in, as long as those are the credentials
  the gateway uses (not after you set others by hand, or while a sign-in on the machine waits for a gateway restart).
- The credentials are set somewhere that wins over `.env` → it says where and starts no sign-in, as
  `openclaw sentrook login` does.
- The gateway still uses credentials from `.env` that `openclaw sentrook login` has since replaced → it says to
  restart the gateway instead.

{{/openclaw}}
### Set the credentials by hand

1. Sign in at <https://identity.firstdataunion.org>, open the **Sentrook** tab and click **Create Credentials**.
   Copy the **Client ID** and **Client Secret** somewhere private; the secret will not be shown again, and it is a
   password: never paste it into a chat with your agent.
{{#hermes}}
2. Paste this into the shell. It asks for the Client ID and then the Client Secret (the secret is not shown as you
   paste it), hands them to Hermes, and keeps both out of your shell history:

   ```bash
   { printf 'Client ID: '; read -r id; printf 'Client secret: '; stty -echo; read -r secret; stty echo; echo
     hermes config set SENTROOK_SCAN_CLIENT_ID "$id" && hermes config set SENTROOK_SCAN_CLIENT_SECRET "$secret"
     unset id secret; }
   ```

   Both lines should end `Set ... in .../.hermes/.env`.
3. Restart Hermes: the plugin sees new credentials after Hermes restarts, not before.

{{/hermes}}
{{#openclaw}}
2. Add them as two lines at the end of `~/.openclaw/.env` (create it if it doesn't exist), then
   `chmod 600 ~/.openclaw/.env`:

   ```
   SENTROOK_SCAN_CLIENT_ID=your-client-id
   SENTROOK_SCAN_CLIENT_SECRET=your-client-secret
   ```

3. Optionally point the plugin at them with references in `openclaw.json` (the values stay in `.env`, which the
   agent cannot read through config; the plugin also finds the two lines without them):

   ```bash
   openclaw config set plugins.entries.sentrook.config.clientId --ref-provider default --ref-source env --ref-id SENTROOK_SCAN_CLIENT_ID
   openclaw config set plugins.entries.sentrook.config.clientSecret --ref-provider default --ref-source env --ref-id SENTROOK_SCAN_CLIENT_SECRET
   ```

4. Restart the gateway.

{{/openclaw}}
## What the plugin does

### A scan, end to end

1. **Hook.** {{host}} calls the plugin before every tool call (`{{hook_before}}`). Other hooks record the turn's
   request, incoming messages and each tool result in the plugin's session files, for the next scan. Not scanned:
   the plugin's own two setup tools, which it gates
   itself{{unscanned_extra}}.
2. **Build the request.** One scan request holds:
   - the pending call: tool, arguments (up to 256 KB, head and tail kept; `{{k_input_cap}}`), the other calls in the
     same batch and the agent's narration before it (up to 4,000 characters);
   - the request that started the turn, what started it (owner message, scheduled job, subagent, another sender,
     {{host}}'s own background run), the kind of channel, and the sender's relation to the owner;
   - on a short owner reply, the agent's previous message;
   - tool results since the last scan, up to 256 KB each;
   - the session's last 20 calls (`{{k_history}}`): arguments capped at 4 KB, risk and tier scores, decision,
     outcome;
   - the signed session state token from the previous response;
   - for an MCP tool, the server's name and what it runs (remote host, package, or a hash of a local command);
   - host facts: operating system, home and workspace paths, {{plugin_facts}}, {{host}} version, approval
     settings;
   - the grants and channel bindings whose pattern fits the call;
   - session, run, chat and agent references, as HMAC-SHA256 hashes keyed with a random value kept on the machine;
   - the owner's user id, display name and added addresses, as SHA-256 hashes with a new random salt per scan.
3. **Redact.** Recognised secrets in arguments, request text, narration and tool results are replaced with
   placeholders (`⟦secret:<kind>:…⟧`). Hosts, recipients, email addresses and file paths are kept. Best effort.
4. **Authenticate.** The plugin gets a short-lived access token from the identity service
   (`identity.firstdataunion.org`) with the scan credentials, reuses it, and refreshes it 60 seconds before it
   expires. The token request has its own 30-second budget. With no credentials, no request is sent and the scan
   counts as failed.
5. **Send.** `POST <scan URL>/scan`, with a 30-second timeout (`{{k_timeout}}`). One HTTP 429 is retried when its
   `Retry-After` fits in the time left.
6. **Score.** The scan service runs its rules, looks up the hosts, packages and services the call names in the
   entity library, and reads the call with an AI model through OpenRouter and TypeSafe. Past the free daily limit
   it uses the rules only. It returns a risk from 0 to 100, the tier scores from 0 to 1 (suspicion, consequence,
   confidence), reason codes, the entities found, any enforced review or block, any ceiling, any grant it suggests,
   a new session state token, and `status: degraded` when a check did not run. It does not store scan content.
7. **Decide.** The plugin maps the response to allow, review or block:
   [decision order](behaviour.md#how-enforce-mode-decides), [snoozes](behaviour.md#snooze-and-setup-mode).
8. **Act.** Allow: the call runs. Review: {{host}}'s approval prompt, or on an unattended run a
   [held call](behaviour.md#held-calls-on-unattended-runs). Block: the call does not run. Scan failed:
   [`{{k_scan_error}}` decides](behaviour.md#when-the-scan-service-fails). Plugin error: the call is blocked with
   "Sentrook plugin error".
9. **Record.** The redacted request and the response are appended to the [traffic log](#traffic-records); an
   approval answer follows as a `resolution` record. If the owner turned feedback on, the day's usage counts are
   updated.
10. **After the call.** The plugin records whether the call succeeded and how much it returned. The next scan sends
    that in the session history, and the result itself as a new input.

[Privacy and data](../privacy.md) lists every field that is sent.

### Network

Both services are run by First Data Union.

| Destination | When | What |
| --- | --- | --- |
| Scan service, `sentrook.firstdataunion.org` | Once per tool call | The redacted scan request |
| Identity service, `identity.firstdataunion.org` | A token is needed; `{{cli login}}` or `{{cmd login}}` | Exchanges the scan credentials for a short-lived token; the sign-in |
| Scan service, `/healthz` | `{{cli verify}}` | Health check. Carries nothing about you |
| A trusted folder's own Git remote | A [folder grant](commands.md#trusted-folders) set with `--follow`, at most every 5 minutes | `git ls-remote`, for the branch tip |
| Scan service's feedback address | Daily, only after `{{cmd feedback}} on` | Usage statistics, with a weekly install profile and a name lookup that sends only short hash prefixes |
| Scan service's feedback address | `{{cmd feedback}} forget` | Asks it to delete what it holds for this install |
| Scan service's feedback address | You confirm a [report](commands.md#report-a-wrong-scan) | The scan you chose to send. Nothing is sent before you confirm |

### Calls and messages

A call: the plugin allows it, blocks it, or hands it to {{host}}'s own approval prompt. It never approves a call on
your behalf.
{{#openclaw}}
Turning a reviewed background skill save into a Skill Workshop draft is the only change it makes to a call.
{{/openclaw}}

Messages it sends (where: [Notices](behaviour.md#notices); how often: [Rate limits](behaviour.md#rate-limits)):

| Message | When |
| --- | --- |
| Held-call notice | A review on an unattended run holds the call |
| Run's end line | A run with held calls ends |
| Outcome line | A run started by your `allow` ends |
| Scan-failure notice | A call on an unattended run is blocked because the scan failed |
| Background-save notice | A background skill or memory save is let through, held or blocked without asking |
| Background-run notice | Another call of a background run is held |
| Let-through notice | A cron job's memory save of its last run is let through |
| Free-limit notice | The first scan over the free daily limit, once per UTC day |
| Consent notice | You withdraw consent on the FIDU portal: one, saying scans stopped |
| Sign-in result | After `{{cmd login}}` in a direct message: in that chat, when the sign-in completes or fails |
{{#hermes}}
| Test notice | `/sentrook notify here` sets a new target |
{{/hermes}}
{{#openclaw}}
| Settings notice | A setting cannot be read as written. Goes only to the `/sentrook notify here` target; with none set it is not sent |
{{/openclaw}}

### Programs

{{#hermes}}
The plugin runs no shell commands. Programs it starts:

| Program | When | For |
| --- | --- | --- |
| `hermes send` | A notice is due | Sends it. The notice text goes to it on standard input |
| `hermes cron run <job>` | You allow a call held on a cron job | The job runs again at once |
| `git` | A folder grant you set | Records what the folder holds; with `--follow`, asks its remote for the branch tip |
| `ps` | On a system without `/proc`, such as macOS | Reads when a Hermes process started, so `verify` and `status` can name the processes on an older build |
{{/hermes}}
{{#openclaw}}
The plugin runs no shell commands and starts no background processes. Programs it runs:

| Program | When | For |
| --- | --- | --- |
| `git` | A folder grant you set | Records what the folder holds; with `--follow`, asks its remote for the branch tip |
| `openclaw cron run <job>` | You allow a call held on a cron job | The job runs again at once |
{{/openclaw}}

## Files on disk

{{#hermes}}
The plugin writes only to its own folder in Hermes's home, `~/.hermes/sentrook/` (`/opt/data/sentrook/` in Docker),
or to the paths you set with `state_dir` and `traffic_log.path`. When one Hermes serves several profiles, each
profile's turns use that profile's own home, so each profile keeps its own grants, held calls, logs and keys, unless
`HERMES_STATE_DIR` names one home for all of them. It never writes Hermes's own files, its pending list included.
{{/hermes}}
{{#openclaw}}
The plugin writes only to its own folder, `~/.openclaw/sentrook/`, or to the paths you set with `stateDir` and
`trafficLog.path`.
{{/openclaw}}
It deletes what is past its time when it starts and at most once an hour while it runs.

| File or folder | Holds | Kept |
| --- | --- | --- |
| `traffic.jsonl` | [Traffic records](#traffic-records). Readable only by your user. Never uploaded | Records 30 days. Rotated at 50 MB, one `.1` copy kept |
{{#hermes}}
| `sessions/` | Per session: the recent calls, buffered tool results, the state token | 7 days after the last change |
| `session-keys/` | Which conversation each Hermes session last ran in, named by a salted hash of the session key. Read before a note is posted into a session | 7 days after the last change |
| `turns/` | Per turn: the request and the agent's reply | 7 days after the last change |
| `conversations/` | With `skill_review: allow`: each session's last 200 or so messages and tool results, redacted | Each entry 7 days; the 100 most recently changed logs. All deleted with `review` |
| `grants.json` | Grants and channel bindings set by command | A grant until you revoke it, or until its end date |
| `always-allows.json` | Always answers | 30 days each |
| `folders/` | Per folder grant: each file's path and content digest | |
| `scripts/` | Per script grant: each file in the script's folder and its digest; a grant waiting for your confirmation | |
| `settings.json` | Set by command: the notice target, attended platforms, trusted chats and users, your added addresses | |
| `snooze.json`, `setup-window.json` | Snoozes; that this install's setup mode has started | |
| `holds.json`, `passes.json` | Held calls; the passes and denials your answers set | [Held calls](behaviour.md#held-calls-on-unattended-runs) |
| `reviews.json` | Reviews waiting for an answer: session and request id | |
| `setup.json`, `proposals.json` | The last `/sentrook setup` list with its code; the agent's setup proposals | A proposal: a day; at most three open |
| `trust-hints.json` | Folders of instruction files read as outside content, for the hint in `status` | |
| `scan-failure-notices.json`, `consent-notice.json`, `notice-retries.json` | When each job last had a scan-failure notice; whether the consent notice was sent; notices being sent again | A retry: up to 10 minutes |
| `processes/` | One `<pid>.json` per running Hermes process, removed when it exits | |
| `run-now.log` | Output of `hermes cron run` started by your `allow` | |
| `free-limit.json` | The day's count of AI checks and its time | |
| `chat-login.json` | How the last chat sign-in ended | Shown by `status` for a day |
{{/hermes}}
{{#openclaw}}
| `sessions/` | Per session: the recent calls, buffered tool results, the state token | 7 days after the last change |
| `runs/`, `assistant/` | Per run: the request and what started it. Per session: the agent's last message | 7 days after the last change |
| `session-keys/` | Which conversation each OpenClaw session key last ran, named by a salted hash of the key. Read before a note is posted into a session | 7 days after the last change |
| `selfedit/` | With `skillReview: allow`: the redacted conversation of each background run that saves skills or memory | 7 days after the last change; the 100 most recent. All deleted with `review` |
| `grants.json` | Grants and channel bindings set by command | A grant until you revoke it, or until its end date |
| `always-allows.json` | Always answers | 30 days each |
| `folders/` | Per folder grant: each file's path and content digest | |
| `trust.json`, `me.json`, `notify.json` | Set by command: trusted chats and users; your added addresses; the notice target | |
| `servers.json` | The server OpenClaw named for each group room | |
| `subagents.json`, `jobruns.json` | Each subagent session's parent; the cron run a session serves | |
| `snooze.json`, `setup-window.json` | Snoozes; that this install's setup mode has started | |
| `holds.json`, `passes.json` | Held calls; the passes and denials your answers set | [Held calls](behaviour.md#held-calls-on-unattended-runs) |
| `setup.json`, `proposals.json` | The last `/sentrook setup` list with its code; the agent's setup proposals | A proposal: a day; at most three open |
| `trust-hints.json` | Folders of instruction files read as outside content, for the hint in `status` | |
| `foreign-tools.json` | The plugin's agent tools that another plugin's tool of the same name ran in place of | |
| `report-tool.json` | The same, left by an earlier beta; still read | |
| `scan-failure-notices.json`, `consent-notice.json` | When each job or run last had a notice with a quiet period; whether the consent notice was sent | |
| `free-limit.json` | The day's count of AI checks and its time | |
| `chat-login.json` | How the last chat sign-in ended | Shown by `status` for a day |
{{/openclaw}}
| `feedback/install.json`, `feedback/outbox.json`, `feedback/names.json` | The random install id; the usage counts for the next upload; the name-lookup cache | Until `{{cmd feedback}} forget` |
| `feedback/cases/` | Report drafts waiting for you to confirm | 7 days, or until `{{cmd feedback}} forget` |
| `salt` | The random value that keys the hashes of session, run, chat and agent references | |
| `device-id` | A random id for this machine, so signing in again replaces this machine's credentials | |
| `account.json` | The masked FIDU account that approved the sign-in, when the identity service gives one | |
{{#hermes}}
| `*.lock` | Lock files | |
{{/hermes}}
{{#openclaw}}
| `*.lockdb` | Lock files beside the files above | |
{{/openclaw}}

Read outside the folder:

{{#hermes}}
| File | Reads |
| --- | --- |
| Hermes's `config.yaml` | Whether approvals and secret redaction are on. When you open `/sentrook setup`: your MCP servers |
| `cron/jobs.json` | A running job's own prompt. On `allow` of a held call: the job. When you open `/sentrook setup`: every job's delivery. For the weekly install profile: the number of enabled jobs |
| `skills/**/SKILL.md` in Hermes's home | Installed skills |
| Hermes's pending list (`get_pending`) | What became of a save an earlier version of the plugin staged |
| `.install-metadata.json` in the plugins folder | The revision Hermes installed the plugin at |
| `/proc/<pid>/stat`, `/proc/stat` | When a Hermes process started |
| A trusted folder's files | In full, to record their digests |
{{/hermes}}
{{#openclaw}}
| File | Reads |
| --- | --- |
| OpenClaw's live config | How commands are run and which memory writers are on |
| `~/.openclaw/state/openclaw.sqlite`, or `~/.openclaw/cron/jobs.json` on releases without it | On a cron run, read-only: that job's definition, for its delivery target |
| A skill's `SKILL.md` | To turn a reviewed background change to that skill into a draft |
| The path a `read` call named | Resolved, to tell a read of the plugin's own [skill files](commands.md#agent-skills) from any other read |
| The skill folders OpenClaw loads | `{{cli verify}}` lists them for a skill with the name of one of the plugin's own |
| `~/.openclaw/.env` | Its own `SENTROOK_*` entries ([Credentials](#credentials)) |
| A trusted folder's files | In full, to record their digests |
{{/openclaw}}

### Traffic records

- `scan`: one per scan, the redacted request and the response.
- `resolution`: one per approval answer, and one when a held call is allowed, denied, dismissed or expires
  (`hold_allowed`, `hold_approved`, `hold_denied`, `hold_dismissed`, `hold_expired`).
- Other kinds, one per change or event: `grants`, `passes`, `settings`, `setup`, `setup_report`, `setup_proposal`,
  `login`, `run_now`, `run_group`.

`decision` on a scan record:

| `decision` | Meaning |
| --- | --- |
| `allowed` | The call ran. With `snoozed: true` a snooze allowed it (`snooze_scope: "setup"` for setup mode); in observe mode `verdict` holds what enforce mode would have decided |
| `blocked` | The call did not run |
| `review_timed_out` | A review was asked. Provisional: the `resolution` record carries the answer (`approved_by_user`, `denied_by_user`, or `review_timed_out` when nobody answered) |
{{#hermes}}
| | A subagent's review nobody could answer resolves as `held`, or `blocked` when nobody was asked |
{{/hermes}}
| `held` | A review on an unattended run was held |
| `allowed_by_pass`, `denied_by_owner` | A pass or a denial from an earlier held call decided |
| `allowed_on_error`, `blocked_on_error` | The scan failed |
{{#hermes}}
| `staged` | Earlier versions: a background save was staged in Hermes's pending list |
| `host_staging` | A change to memory entries was left to Hermes. Resolves as `host_staged`, `host_saved`, `host_unknown` or `host_not_saved` |
{{/hermes}}
{{#openclaw}}
| `drafted`, `draft_failed` | A background skill save was saved as a draft; the draft was refused and nothing was saved |
{{/openclaw}}

## Updating

```bash
{{update}}
```

{{#hermes}}
- A Hermes process keeps the plugin it loaded when it started. After any install or update of the plugin, restart
  every Hermes process that was running, not just the gateway: hermes-serve (the desktop app's backend), the
  dashboard and any `hermes chat` still open. If you run them as services, restart all of them.
- Until then: `hermes sentrook verify` fails its `running build` line, `/sentrook status` says `restart needed` and
  names each process still on the old plugin, and such a process logs a warning on its next scan.
- `/sentrook status` shows the running process's `plugin build`. Each scan in the traffic log carries it as
  `host.plugin_build`.
- After a Hermes update, check that `hermes plugins list` still shows `sentrook` as enabled.

{{/hermes}}
## Uninstall

```bash
{{uninstall}}
```

{{#hermes}}
- Removed: the plugin and its settings, including grants and bindings kept in `config.yaml`.
- Left: the plugin's folder `~/.hermes/sentrook/` (the traffic log, the grants and bindings set by command, the
  snooze state) and the credentials Hermes keeps in its `.env`.

To remove what is left:

1. Delete `~/.hermes/sentrook/`.
2. Delete the two `SENTROOK_SCAN_CLIENT_*` lines from the file `hermes config env-path` prints.
3. Remove this machine on the identity service's **Sentrook** tab.
{{/hermes}}
{{#openclaw}}
- Removed: the plugin and its settings, including grants and bindings kept in `openclaw.json`.
- Left: the plugin's folder `~/.openclaw/sentrook/` (the traffic log, the grants and bindings set by command, the
  snooze state, any kept conversations) and the credentials in `~/.openclaw/.env`.

To remove what is left:

1. Delete `~/.openclaw/sentrook/`.
2. Delete the two `SENTROOK_SCAN_CLIENT_*` lines from `~/.openclaw/.env`.
3. Remove this machine on the identity service's **Sentrook** tab.
{{/openclaw}}

To install again later, start from the [quick start](quick-start.md).
