<!-- Generated from integrations/docs/store-page.md by integrations/docs/pages.py. Edit the template, then render. -->

# Sentrook for OpenClaw

**A second opinion before your AI agent acts.**

Your agent can do a lot: it sends messages, runs commands, and reads your files and secrets. That is real power.
And anything it reads while doing its job, such as a web page, an email or an issue, can try to turn that power
against you.

Sentrook is a security plugin for OpenClaw that guards against that. It checks every action your agent is about to take against what you asked for, what the agent has read and what it
has already done this session. No single check decides: fixed rules, an AI model and knowledge shared by every
install combine into one risk score. Then Sentrook lets the action run, stops it, or asks you first, and it shows
you exactly why.

![The Sentrook dashboard showing one check, with its risk broken down into signals](https://raw.githubusercontent.com/FirstDataUnion/Sentrook/main/docs/images/dashboard-risk.png)

Sentrook is in public beta. It needs OpenClaw 2026.9.5 or newer and a free FIDU account.

## Why Sentrook

- **It judges in context.** Sentrook compares each action with your request, with what the agent has read and with
  what it has already done in the session. The same command can be fine in one conversation and stopped in another.
- **Three kinds of check, one clear verdict.** Fixed rules, an AI model and a shared library of known services each
  feed one risk score. Every check shows you the score and the signals behind it.
- **It watches for hidden instructions.** When a page or message the agent read is what set an action off, and not
  you, Sentrook counts that against the action and tells you so.
- **It stays quiet on routine work.** Most actions pass without a word. A short setup, led by your agent, tells
  Sentrook which destinations, folders and tools are normal for you.
- **It covers the runs you don't watch.** On scheduled jobs and other runs nobody is watching, a risky action is
  held. You get one
  notice and answer it when you are ready.
- **Your secrets stay on your machine.** API keys, tokens and passwords that the plugin recognises are replaced
  with placeholders before anything is sent for checking.
- **You stay in charge.** Sentrook never approves an action for you, and it blocks your agent from changing
  Sentrook's settings or turning it off.
- **Every install draws on shared knowledge.** Sentrook checks the services, packages and addresses an action
  names against a library shared by every install, and the false alarms users report lead to fixes for everyone.
- **It is open source.** The plugin and the scan service are on [GitHub](https://github.com/FirstDataUnion/Sentrook) under the MIT licence.

## Quick start

1. **Install.** The first line lets Sentrook read what you asked your agent for.

   ```bash
   openclaw config set plugins.entries.sentrook.hooks.allowConversationAccess true
   openclaw plugins install clawhub:@firstdataunion/sentrook-openclaw
   openclaw plugins enable sentrook && openclaw gateway restart
   ```

2. **Sign in.** Open the link it prints on any device, sign in to your FIDU account (or create one) and approve.

   ```bash
   openclaw sentrook login
   ```

3. **Check.** Every line should start with `ok`.

   ```bash
   openclaw sentrook verify
   ```

   A `chat owner` line that is not `ok` means OpenClaw does not know you are its owner in a chat app, so it refuses
   Sentrook's commands there. The [quick start](https://firstdataunion.org/sentrook/docs/openclaw/quick-start/#set-yourself-as-the-owner) says
   how to set it. A `conversation access` line that is not `ok` means Sentrook cannot see what you asked your agent
   for: run the first command of step 1 again, then `openclaw gateway restart`.

4. **Set up.** Start a chat in the terminal and ask your agent: "Help me set up Sentrook." It proposes what is
   routine for you, and nothing is set until you apply it.

   ```bash
   openclaw tui
   ```

Until you have signed in, Sentrook cannot check anything: it asks you about every action where you can answer, and
blocks actions where nobody can.

The [full quick start](https://firstdataunion.org/sentrook/docs/openclaw/quick-start/) has more on each step.

## What you'll see

Most actions pass silently. When Sentrook steps in, you see one of these:

| What happens | What it means |
| --- | --- |
| **A check card** in your chat | Sentrook wants your decision. The action waits until you answer, and it does not run if you don't. |
| **A block** | The action did not run. Your agent is told it was a security block and asked not to work around it. |
| **A held-action notice** | An action on a run nobody is watching needs your decision. It is held for up to 7 days. |

A check card says what the action does, why Sentrook is asking, and what your answer will set:

```text
🪶 Sentrook security check · risk 62/100

Sends ~/notes/q3-plan.md to paste.example.net.
Because paste.example.net is new to Sentrook as a place to send data.
"Always allow" also trusts paste.example.net until you revoke it.
Details: /sentrook why 3f9c2a1b
```

Every check is in the dashboard, and in `/sentrook history` and `/sentrook why`. In observe mode, Sentrook scores and
records every action without asking or blocking.

## What is sent

To check an action, Sentrook has to see it. Each check sends one request to the scan service at
`sentrook.firstdataunion.org`, run by First International Data Union Ltd:

- your request to the agent, and what started the run (you, a scheduled job, a sub-agent or someone else);
- the action about to run and its details;
- what the agent has read since the last check, such as tool results, web pages and files;
- the session's recent actions and how each was decided;
- facts about the host: the platform, versions, and the home and workspace paths. Folder paths can identify you.

Before anything leaves your machine, the plugin replaces the secrets it recognises (API keys, tokens, passwords,
private keys) with placeholders. This is best effort and can miss some. Hosts, recipients and file paths are kept,
because they are what the check judges. Other personal data, including other people's, is sent as it is.

To judge an action, the service may pass it to an AI model through OpenRouter and TypeSafe, in the United States.
The scan service does not store the content of checks. A redacted copy of each check stays on your machine for 30
days so that you can review it.

Usage statistics are off until you turn them on with `/sentrook feedback on`. Then the plugin sends daily usage
statistics, including counts of how you answer checks, without message or file content. Leaving them off is free
and the same for everyone. `/sentrook feedback show` prints the next upload exactly as it will be sent. With them on,
once a week the plugin also checks a short hash prefix of each installed skill and MCP server name against our list of public names. A name is sent only
if it is public and widely used. A check you think was wrong is sent only when you choose to report it and confirm.

Sentrook is a beta. It can miss a harmful action or flag a harmless one, and it does not guarantee protection.

[Privacy and data](https://firstdataunion.org/sentrook/docs/privacy/) has the full list of what is sent, what is kept and for how long.

## What the plugin does on your machine

- **What it can do to an action:** allow it, block it, or ask you through OpenClaw's own approval prompt. It never
  approves an action for you. Where nobody can answer, it holds the action and sends you one notice.
- **What it adds to your agent:** two skills (one to explain Sentrook, one to lead setup), two setup tools, and a
  short set of rules in the agent's instructions.
- **Network:** it calls the scan service (`sentrook.firstdataunion.org`) once per action, and the identity service
  (`identity.firstdataunion.org`) to sign in and to exchange your scan credentials for a short-lived token. Its only
  other calls are the scan service's health check when you run `openclaw sentrook verify`, the usage statistics and name check
  (only after you turn them on) and the reports described above, and `git ls-remote` for a trusted folder that you asked it to follow.
- **Files:** it writes only to its own folder, `~/.openclaw/sentrook/`, and the two credential lines that
  `openclaw sentrook login` puts in `~/.openclaw/.env`. It reads OpenClaw's configuration and, on a scheduled run, that job's
  definition.
- **Programs:** it runs no shell commands and starts no background processes. The only programs it starts
  are `git`, for a trusted folder
  you set, and `openclaw cron run`, when you allow an action held on a scheduled job.
- **Credentials:** the scan credentials live in `~/.openclaw/.env`. The plugin uses only its own `SENTROOK_*`
  entries from that file and reads no other credential file.
- **OpenClaw's background saves:** to judge the skill and memory saves OpenClaw makes in the background, the plugin
  keeps the redacted conversation on disk for up to 7 days and sends it with them. The `skillReview` setting stops
  both. A save Sentrook would ask about can be turned into a Skill Workshop draft: that is the only change the
  plugin makes to an action.
- **Messages:** the only messages it sends are notices to you, such as a held action, a failed scan on a run
  nobody is watching, or the result of a sign-in you started from a chat.
- **Turning it down or off:** observe mode records without ever asking or blocking, and `openclaw plugins disable sentrook` stops the
  plugin sending anything.

## Beta and limits

Each FIDU account includes 300 checks a day with the AI model. Beyond that, until midnight UTC, checks use
Sentrook's rules only, so protection is weaker. A paid FIDU membership removes the limit.

Sentrook works alongside OpenClaw's own safeguards and does not replace them. Keep them on.

## Documentation

| Page | What it is for |
| --- | --- |
| [Quick start](https://firstdataunion.org/sentrook/docs/openclaw/quick-start/) | Install, sign in, set up and see your first check |
| [How Sentrook works](https://firstdataunion.org/sentrook/docs/how-it-works/) | What it looks at, how it decides and where its limits are |
| [Everyday use](https://firstdataunion.org/sentrook/docs/openclaw/guide/) | Answering checks, setting up routine work, held actions, snoozes and group chats |
| [Commands](https://firstdataunion.org/sentrook/docs/openclaw/commands/) | Every chat and command-line command in full |
| [How Sentrook decides](https://firstdataunion.org/sentrook/docs/openclaw/behaviour/) | Reviews, held actions, notices, background saves and scan failures in full |
| [Settings](https://firstdataunion.org/sentrook/docs/openclaw/settings/) | Every setting, its default and the files the plugin keeps |
| [Privacy and data](https://firstdataunion.org/sentrook/docs/privacy/) | What is sent, what stays on your machine and how to turn things off |

## Update and uninstall

```bash
openclaw plugins update sentrook && openclaw gateway restart
```

```bash
openclaw plugins uninstall sentrook --force && openclaw gateway restart
```

Uninstalling leaves the plugin's own folder and your scan credentials in place. The
[settings page](https://firstdataunion.org/sentrook/docs/openclaw/settings/) says how to remove those too.

## Help and feedback

- **Something isn't working:** open an [issue](https://github.com/FirstDataUnion/Sentrook/issues).
- **A check got it wrong:** send `/sentrook report <id>`. It shows you exactly what would be sent, with
  names and contact details masked on your machine, and sends nothing until you confirm.
- **You found a vulnerability:** please don't open a public issue. Follow the
  [security policy](https://github.com/FirstDataUnion/Sentrook/blob/main/SECURITY.md).

## Disclosure

<!-- disclosure: start (copied from integrations/docs/disclosure.md by docs.py sync; edit it there) -->
**Disclosure:** sends each pending tool call, with its recent inputs and session history, to the hosted Sentrook scan
service (sentrook.firstdataunion.org), run by First International Data Union Ltd. Recognised secrets (API keys, tokens,
passwords) are replaced with placeholders first; other personal data, including other people's, is sent as it is. The
service may pass the call to OpenRouter and TypeSafe (United States) to judge it. The scanner does not store scan
content. Only if the owner turns them on does the plugin also send daily usage statistics, including counts of how the
owner answers reviews, without message or file content; with them on, a short hash prefix of each installed skill and
MCP server name is checked against our list of public names, and a name is sent only if it is public and widely used.
The owner can choose to send a check they think was wrong, with names and contact details masked, and tool results and
file contents left out, on their machine first. It mints a short-lived token from identity.firstdataunion.org with the
scan credentials kept in OpenClaw's ~/.openclaw/.env (SENTROOK_SCAN_CLIENT_ID / SENTROOK_SCAN_CLIENT_SECRET). openclaw
sentrook login, run by the user (or /sentrook login, sent by the owner in a direct message), signs in through
identity.firstdataunion.org in a browser, writes those two lines there and keeps a random id for the machine in
~/.openclaw/sentrook/device-id. With skillReview: allow (default) the redacted conversation goes with OpenClaw's own
background skill and memory saves and is kept redacted on disk for up to 7 days for that. Its session, run and message
files are deleted 7 days after their last change, and expired grants as they expire. Apart from those two lines, writes
only its own folder (~/.openclaw/sentrook). Its other network calls: the scan service's health check when the user runs
openclaw sentrook verify; for a folder grant the owner sets with --follow, git ls-remote to that repository's own remote
at most every 5 minutes; and the scan service's feedback address (sentrook.firstdataunion.org/feedback/v1), for the
usage statistics and the name lookup only after the owner runs /sentrook feedback on (both are off until then), for
/sentrook feedback forget, and for a check the owner sends. The programs it runs are git, for folder grants the owner
sets, and OpenClaw's own openclaw cron run, when the owner allows a held cron call; it runs no shell commands and starts
no background processes. Sentrook is a beta and does not guarantee protection.
<!-- disclosure: end -->

## Licence

MIT. The licence does not cover the Sentrook name or logo: see [TRADEMARKS.md](https://github.com/FirstDataUnion/Sentrook/blob/main/TRADEMARKS.md).
