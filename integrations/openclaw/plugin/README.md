# Sentrook for OpenClaw

Sentrook is a security plugin. Before each tool call your OpenClaw agent makes (shell commands, file reads and writes,
web fetches, messages and so on), it sends the call, redacted, to the hosted Sentrook scanner, which scores it against
what you asked for and what the agent did on the way. Depending on the score the plugin allows the call, asks you to
approve it, or blocks it.

This is a beta (2.0.0-beta). It needs OpenClaw 2026.9.5 or newer and a free FIDU account for scan credentials.

**Set-up guide:** <https://github.com/FirstDataUnion/Sentrook/tree/main/integrations/openclaw> takes you from
credentials to the first scan, and covers grants, channel bindings, commands and settings. Report problems at
<https://github.com/FirstDataUnion/Sentrook/issues>.

## What the plugin does on your machine

<!-- disclosure: start (copied from integrations/docs/disclosure.md by docs.py sync; edit it there) -->
**Disclosure:** sends each pending tool call, with its recent inputs and session history, to the hosted Sentrook scan
service (sentrook.firstdataunion.org), run by First International Data Union Ltd. Recognised secrets (API keys, tokens,
passwords) are replaced with placeholders first; other personal data, including other people's, is sent as it is. The
service may pass the call to OpenRouter and TypeSafe (United States) to judge it. The scanner does not store scan
content. Unless turned off, the plugin also sends daily usage statistics, including counts of how the owner answers
reviews, without message or file content. A short hash prefix of each installed skill and MCP server name is checked
against our list of public names; a name is sent only if it is public and widely used. The owner can choose to send a
check they think was wrong, with personal details removed on their machine first. It mints a short-lived token from
identity.firstdataunion.org with the scan credentials kept in OpenClaw's ~/.openclaw/.env (SENTROOK_SCAN_CLIENT_ID /
SENTROOK_SCAN_CLIENT_SECRET). openclaw sentrook login, run by the user (or /sentrook-login, sent by the owner in a
direct message), signs in through identity.firstdataunion.org in a browser, writes those two lines there and keeps a
random id for the machine in ~/.openclaw/sentrook/device-id. With skillReview: allow (default) the redacted conversation
goes with OpenClaw's own background skill and memory saves and is kept redacted on disk for up to 7 days for that. Its
session, run and message files are deleted 7 days after their last change, and expired grants as they expire. Apart from
those two lines, writes only its own folder (~/.openclaw/sentrook). Its other network calls: the scan service's health
check when the user runs openclaw sentrook verify; for a folder grant the owner sets with --follow, git ls-remote to
that repository's own remote at most every 5 minutes; and the scan service's feedback address
(sentrook.firstdataunion.org/feedback/v1), for the usage statistics and the name lookup unless the owner runs
/sentrook-feedback off, for /sentrook-feedback forget, and for a check the owner sends. The programs it runs are git,
for folder grants the owner sets, and OpenClaw's own openclaw cron run, when the owner allows a held cron call; it runs
no shell commands and starts no background processes. Sentrook is a beta and does not guarantee protection.
<!-- disclosure: end -->

In short, for anyone deciding whether to install it:

- **Network:** it calls two services run by First Data Union: the scan service (`sentrook.firstdataunion.org`), once per
  tool call, and the identity service (`identity.firstdataunion.org`), to exchange your scan credentials for a
  short-lived token. Each scan carries the pending call and its arguments, the request you gave the agent this turn, the
  tool results since the last scan (capped at 256 KB), a short history of the session's earlier calls, and host facts
  (platform, versions, home and workspace paths, how OpenClaw is set to run commands). Secrets the plugin recognises
  (API keys, tokens, passwords, private keys) are replaced with placeholders before anything is sent; other content,
  including personal data in files and messages, is sent as it is. Its other network calls are the scan service's health
  check when you run `openclaw sentrook verify`; for a folder grant you set with `--follow`, `git ls-remote` to that
  repository's own remote at most every 5 minutes; and the scan service's feedback address: unless you run
  `/sentrook-feedback off`, once a day usage statistics, including counts of how you answer reviews, without message or
  file content, and once a week an install profile; `/sentrook-feedback forget`, which deletes what the server holds for
  this install; and a check you choose to send with `/sentrook-report <id>`, only when you confirm it. A short hash
  prefix of each installed skill and MCP server name is checked against our list of public names; a name is sent only if
  it is public and widely used. `/sentrook-feedback show` prints the next upload exactly as it will be sent.
- **OpenClaw's own saves:** with `skillReview: allow` (the default), the skill and memory saves OpenClaw makes on its
  own (the Skill Workshop review, the memory flush) are sent with the redacted part of the conversation they came
  from, and the plugin keeps that conversation, redacted, on disk for up to 7 days to send with them. Set `skillReview`
  to `review` to stop both.
- **What it can do to a call:** allow it, block it, or ask you through OpenClaw's own approval prompt. It never
  approves a call on your behalf. Where nobody can answer (cron jobs, subagents), a review holds the call: it does not
  run, and you get one notice as a direct message, on the chat you chose with `/sentrook-notify here`, with an id to
  answer within 7 days: `/sentrook-allow` runs the job again now and lets that call through once in that run (`later`:
  on the job's next run instead; `always`: for 30 days, where offered), and `/sentrook-deny` refuses it on that job for 30 days with no more notices; `/sentrook-dismiss` (or `/sentrook-dismiss all`) takes it off the list unanswered, as if it had expired. On a heartbeat or subagent run the answers are bound to the heartbeat's agent or the subagent's parent session instead, and nothing is started. A call blocked there because the scan failed sends you a notice on
  the same chat, at most once per job (per session for other runs) every 6 hours.
- **Trusted users and chats:** by default a message from anyone but you in a group counts as a stranger's. You can
  mark a group chat or server channel where you know every member as trusted (`/sentrook-trust-chat add
  <platform>:<chat id> [--owner-only] --confirm`, or `trustedChats` in the config, a list of `<platform>:<chat id>` or
  `{ chat, owner_only }`), and a person you know (`/sentrook-trust-user add <platform>:<user id> --confirm`, or
  `trustedSenders`). Their messages then count as from someone you trust, never as yours: grants, settings and every
  Sentrook command stay yours, and Sentrook still stops anything risky. A thread or topic in a trusted chat is covered;
  a direct chat is never a trusted chat. A whole Discord server, every channel and thread in it including ones created
  later, is `discord:server:<server id>` (Discord's **Copy Server ID**): it matches once OpenClaw has named that server
  on a message in the room (OpenClaw 2026.11.2 or later), never a direct message, and `openclaw sentrook verify` says
  whether a server has been seen yet. Reviews there are answered as OpenClaw allows (its approvers); a chat added
  with `--owner-only` holds them for you instead, answered with `/sentrook-allow`. Each command warns first, runs only
  where the other owner commands run (never in a group), and lists with `list` and undoes with `remove`; each change is
  logged by platform, never by id.
- **Background skill and memory saves:** OpenClaw's own saves (the Skill Workshop review, the memory flush, the skill
  collection review) are never asked about, because nobody can answer a prompt in those runs. A save Sentrook would
  ask about is let through when it can be, saved as a Skill Workshop draft for you to apply (a new skill, or a change
  to a skill's `SKILL.md` applied to the live skill, OpenClaw 2026.11.5 or newer), or held; a blocked or reviewed save
  sends you a notice on the same chat, at most one of each
  kind per run every 6 hours. Turning a save into a draft is the only change the plugin makes to a call, and these
  notices are the only messages it sends.
- **Files:** it writes only to its own folder, `~/.openclaw/sentrook/` (a local traffic log of the redacted scans,
  whose records are kept for 30 days: older ones are deleted from the log and its rotated copy as it writes, and it
  is rotated at 50 MB; grants and channel bindings set by command; trusted chats and users set by command; snooze state; held calls, the passes and denials your answers set, and where their notices go; when each job or run last had a notice with a quiet period; the
  agent's setup proposals and the last `/sentrook-setup` list with its code; the conversations above), or to the paths
  you set for them. It reads OpenClaw's live config for how commands are run and which memory writers are on; on a
  cron run, that job's definition from OpenClaw's job store (read-only), for the channel the job delivers to; when you
  open `/sentrook-setup`, every job's delivery and the MCP servers in OpenClaw's config; and, to
  turn a reviewed background change to a skill into a draft, that skill's `SKILL.md`. To tell a read of its own skill
  files from any other read, it resolves the path a `read` call named; `verify` also lists the skill folders OpenClaw
  loads for a skill with the name of one of its own. It runs no shell commands and starts no background processes;
  the programs it runs are `git`, for a folder grant you set, and OpenClaw's own `openclaw cron run <job>`, when you
  allow a call held on a cron job.
- **Agent skills:** it ships two skills, `sentrook-guide` (how Sentrook works, for the agent to explain it) and
  `sentrook-setup` (the agent asks what is routine for you and adds it to your `/sentrook-setup` list), two agent
  tools offered only to the owner (`sentrook_setup_report`, read-only, and `sentrook_propose_setup`, which adds items
  to that list and sets nothing), and a few rules in the agent's system prompt: never run the commands that change
  Sentrook, never edit its settings, never disable it.
- **Credentials:** the scan credentials (`SENTROOK_SCAN_CLIENT_ID`, `SENTROOK_SCAN_CLIENT_SECRET`) belong in
  OpenClaw's `~/.openclaw/.env`. `openclaw sentrook login`, which you run yourself, or `/sentrook-login`, which you
  send to the agent in a direct message, signs in through the identity service and writes those two lines there
  (mode 600), keeping every other line, and keeps a random id for the
  machine in `~/.openclaw/sentrook/device-id` so a later sign-in replaces them. The plugin also reads
  `~/.openclaw/.env` itself, at each scan and command, whether or not the references are set: it uses only its own
  `SENTROOK_*` entries from it, and only where its config and OpenClaw's environment do not already set them (the
  credentials, and settings such as `SENTROOK_MODE`). It reads no other credential file.
- **Turning it down or off:** observe mode (`openclaw config set plugins.entries.sentrook.config.mode observe`) scores
  and logs every call without ever blocking or asking, and `openclaw plugins disable sentrook` stops it sending
  anything.

## Quick start

1. Let it read what you asked the agent for (without this, more routine work asks for approval):

   ```bash
   openclaw config set plugins.entries.sentrook.hooks.allowConversationAccess true
   ```

2. Install it with the command in the guide (step 2), then enable it and restart the gateway:

   ```bash
   openclaw plugins enable sentrook && openclaw gateway restart
   ```

3. Sign in: `openclaw sentrook login`. Open the link it prints on any device, sign in or create a free FIDU account,
   and approve. Until you do, Sentrook cannot check any call: it asks you about each tool call where you can answer
   and blocks it where nobody can. No terminal on the gateway machine? Send `/sentrook-login` to the agent in a
   direct message instead: the reply gives the same link, and no restart is needed.
4. Check: `openclaw sentrook verify`. Every line should start with `ok`.

License: MIT. The Sentrook name and logo, including the package icon, are trademarks of First International Data
Union Ltd and are not covered by the licence: see [TRADEMARKS.md](https://github.com/FirstDataUnion/Sentrook/blob/main/TRADEMARKS.md).
