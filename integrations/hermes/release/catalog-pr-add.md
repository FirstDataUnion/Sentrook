**What it does.** Sentrook scans each tool call the agent is about to make (terminal, file, web, messaging, MCP and so on) in the context of what the owner asked for and what the session has done so far. Depending on the risk score it allows the call, hands it to Hermes's own approval prompt, or blocks it with a short reason for the agent. It is a security tool and is proposed as one: it sends redacted tool calls to a hosted scanner.

**Hermes surfaces used.**

- Hooks: {{hooks}}. `pre_llm_call` gives the owner's request for the turn, `post_api_request` the model's narration and batched calls, `pre_tool_call` runs the scan and returns the allow / approval / block directive, `post_tool_call` keeps tool results for the next scan, `post_approval_response` keeps the owner's answer in the session history.
- `ctx.register_command` (`/sentrook status|login|history|why|report|grants|grant|revoke|bind|snooze|allow|deny|dismiss|approve|passes|notify|attended|me|trust-chat|trust-user|setup|feedback|help`) and `ctx.register_cli_command` (`hermes sentrook login`, `hermes sentrook verify` and the same subcommands). Owner-only subcommands check the sender.
- `ctx.register_tool`: two tools (toolset `sentrook`) for when the owner asks the agent for help setting Sentrook up. `sentrook_setup_report` is read-only: it tells the agent what Sentrook has set and seen, with counts of grants, never the grants themselves, and no call's arguments. `sentrook_propose_setup` adds grants and channel bindings the owner mentioned to the owner's `/sentrook setup` list, each checked by the grant and bind commands' own rules; it sets nothing, and only the owner applies the list, with the code the screen shows. The plugin's own `pre_tool_call` refuses both outside the owner's own direct chat or terminal.
- `ctx.get_config` for settings; `agent.secret_scope.get_secret` for the two scan credentials (`SENTROOK_SCAN_CLIENT_ID`, `SENTROOK_SCAN_CLIENT_SECRET`), declared as `type: secret` settings. No `requires_env`: the install would prompt for values the user does not have yet; `after-install.md` points to `hermes sentrook login` instead.
- `hermes_cli.gateway_setup_wizard.save_env_values` (on the public plugin API list), used only by `hermes sentrook login`, which the user runs themselves, and `/sentrook login`, which only the owner can send, only in a direct message: it stores the two credentials the identity service hands over after a browser sign-in, then reads them back through `get_secret`. The plugin never opens `.env`.
- `hermes send` (Hermes's own `hermes` command, the text on standard input) for the one notice to the owner's home channel when a call is held on an unattended run, or blocked there because the scan failed. Hermes 0.23 registers no `send_message` tool for `ctx.dispatch_tool`; the plugin uses that tool only on a Hermes that registers it and has no `hermes send`.
- Validate warnings (rule 9): the plugin reads, but never patches, some undocumented core modules; the warnings name each one by file and line. Each read is guarded: if Hermes moves the symbol, the plugin falls back to the more cautious reading instead of failing. We would rather use public seams for these and are glad to open issues for them.

**Disclosures.**

- Network: one request per tool call to `sentrook.firstdataunion.org` (First Data Union's scan service) with the pending call, its arguments, recent tool results (capped at 256 KB), a short session history and host facts. Secrets the plugin recognises are replaced with placeholders before sending; other content, including personal data in files and messages, is sent as it is. Token mint at `identity.firstdataunion.org`.
- With `skill_review: allow` (default), Hermes's own background skill and memory saves are sent with the redacted recent conversation so they can be judged against it; the plugin keeps that conversation, redacted, under `HERMES_HOME/sentrook/conversations/` (pruned after 7 days). `skill_review: review` stops both and deletes the logs.
- Can block a call or route it to Hermes's approval. It never approves anything itself. Where nobody can answer (cron, webhooks, the API server unless configured as attended), a review holds the call and sends the owner one notice on a home channel; those notices, and one per job when a scan failure blocks a call there, are the only messages it sends.
- Files: only its own folder, `HERMES_HOME/sentrook/` (a local traffic log of the redacted scans, rotated at 50 MB; grants; snooze state; held calls), or paths the owner sets. Reads Hermes's config.yaml for approval and redaction settings. No shell commands, no self-update; the only process it starts is `hermes send`, for a notice.
- Credentials: stored by Hermes, read with `get_secret`. The plugin never reads `.env` or `auth.json`.
- Usage statistics (feedback mode, on by default): once a day, counts of scans and of how the owner answered reviews, without message or file content, and once a week an install profile, to `sentrook.firstdataunion.org/feedback/v1` with a random install id. Installed skill and MCP server names are checked by a short hash prefix against Sentrook's list of public names, and a name is sent only if it is public and widely used. `/sentrook feedback off` stops it, `show` prints the next upload exactly, `forget` deletes the local counts and the server's copy.
- A check the owner thinks was wrong is sent only when the owner runs `/sentrook report <id>` and confirms the send screen, which shows the check exactly as it will be uploaded, with names and contact details masked, and tool results and file contents left out, on the machine first.
- Off switches: observe mode (`settings.mode observe`) scores and logs without ever blocking or asking; `hermes plugins disable sentrook` stops all scanning.

**This release ({{version}}).**

{{changelog}}

**Checks.** {{checks}}

Pinned commit: `{{sha}}` ({{tag}}).

Submitted by First Data Union, the plugin's owner.
