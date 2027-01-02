<p align="center">
  <img src="brand/sentrook-mark.svg" alt="Sentrook" width="96">
</p>

# Sentrook

**A second opinion before your AI agent acts.**

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![npm](https://img.shields.io/npm/v/@firstdataunion/sentrook-openclaw.svg)](https://www.npmjs.com/package/@firstdataunion/sentrook-openclaw)
![Status: public beta](https://img.shields.io/badge/status-public%20beta-blue.svg)

Your agent can do a lot: it sends messages, runs commands, and reads your files and secrets. That is real power.
And anything it reads while doing its job, such as a web page, an email or an issue, can try to turn that power
against you.

Sentrook is a security plugin for [OpenClaw](https://github.com/openclaw/openclaw) and
[Hermes Agent](https://github.com/NousResearch/hermes-agent) that guards against that. It checks every action your agent is about to take against what you asked for, what the agent has read and what it
has already done this session. No single check decides: fixed rules, an AI model and knowledge shared by every
install combine into one risk score. Then Sentrook lets the action run, stops it, or asks you first, and it shows
you exactly why.

![The Sentrook dashboard showing one check, with its risk broken down into signals](docs/images/dashboard-risk.png)

## Why Sentrook

- **It judges in context.** Sentrook compares each action with your request, with what the agent has read and with
  what it has already done in the session. It is not a fixed list of dangerous commands, so the same command can be
  fine in one conversation and stopped in another.
- **Three kinds of check, one clear verdict.** Fixed rules, an AI model and a shared library of known services each
  feed one risk score. Every check shows you the score and the signals behind it.
- **It watches for hidden instructions.** When a page or message the agent read is what set an action off, and not
  you, Sentrook counts that against the action and tells you so on the card.
- **It stays quiet on routine work.** Most actions pass without a word. A short setup tells Sentrook which
  destinations, folders and tools are normal for you, and those stop asking.
- **It covers the runs you don't watch.** On scheduled jobs and other runs nobody is watching, a risky action is
  held. You get one notice and answer it when you are ready.
- **Your secrets stay on your machine.** API keys, tokens and passwords that the plugin recognises are replaced
  with placeholders before anything is sent for checking.
- **You stay in charge.** Sentrook never approves an action for you. It blocks your agent from changing Sentrook's
  settings, granting itself anything or turning Sentrook off.
- **Every install draws on shared knowledge.** Sentrook checks the services, packages and addresses an action
  names against a library shared by every install, and the false alarms users report lead to fixes for everyone.
  See [Shared knowledge](#shared-knowledge-keeps-the-flock-safer).
- **It is open source.** The plugins and the scan service are in this repository under the MIT licence. Checks run
  on FIDU's hosted service with a free account.

## How it works

```mermaid
flowchart LR
    A["Your agent is about<br>to take an action"] --> B["The plugin replaces secrets<br>with placeholders"]
    B --> C["The scan service scores<br>the risk from 0 to 100"]
    C --> D["Allowed"]
    C --> E["Asks you"]
    C --> F["Blocked"]
```

The plugin runs inside your agent's host and sends each action to the Sentrook scan service before it runs. By
default Sentrook asks you at 45 and blocks at 80. A few safety rules apply whatever the score. For example, reading
your SSH keys and sending them somewhere is always blocked.

[How Sentrook works](docs/how-it-works.md) explains this in more detail.

## Quick start

You need a free FIDU account. You can create one while you sign in.

<!-- The two install commands are best guesses until the store listings are live. -->

### OpenClaw (2026.9.5 or newer)

1. **Install.** The first line lets Sentrook read what you asked your agent for.

   ```bash
   openclaw config set plugins.entries.sentrook.hooks.allowConversationAccess true
   openclaw plugins install clawhub:@firstdataunion/sentrook-openclaw
   openclaw plugins enable sentrook && openclaw gateway restart
   ```

2. **Sign in.** Open the link it prints on any device, sign in and approve.

   ```bash
   openclaw sentrook login
   ```

3. **Check.** Every line should start with `ok`.

   ```bash
   openclaw sentrook verify
   ```

4. **Set up.** Start a chat in the terminal and ask your agent: "Help me set up Sentrook."

   ```bash
   openclaw tui
   ```

   Ask: "Help me set up Sentrook"

### Hermes Agent (0.23.0 or newer)

1. **Install.** The second line lets Sentrook tell your agent when you allow an action it was waiting on.

   ```bash
   hermes plugins install sentrook --enable
   hermes config set plugins.entries.sentrook.allow_gateway_injection true
   ```

2. **Sign in.** Open the link it prints on any device, sign in and approve. Then restart Hermes.

   ```bash
   hermes sentrook login
   hermes gateway restart
   ```

3. **Check.** Every line should start with `ok`.

   ```bash
   hermes sentrook verify
   ```

4. **Set up.** Start a chat in the terminal and ask your agent: "Help me set up Sentrook."

   ```bash
   hermes chat
   ```

   Ask: "Help me set up Sentrook"

Until you have signed in, Sentrook cannot check anything: it asks you about every action where you can answer, and
blocks actions where nobody can.

More on each step: [OpenClaw](docs/openclaw/quick-start.md) · [Hermes](docs/hermes/quick-start.md).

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

![A Sentrook check card in a Discord direct message](docs/images/card-discord.png)

Every check is in the dashboard, and in the `history` and `why` commands. In observe mode, Sentrook scores and
records every action without asking or blocking.

## Shared knowledge keeps the flock safer

One agent owner sees only their own agent. Sentrook is built so that what is known in one place protects everyone.



- **A shared library of known names.** Sentrook keeps a library of well-known services, packages and tools
  and of known-bad addresses, and uses it to spot look-alikes of real ones. Every check on every install is judged against the same
  library, and an update to it reaches everyone at once, with no plugin update.
- **Feedback from real use.** Your reports of wrong checks, and the usage counts the plugin sends if you turn them
  on, show people at FIDU where Sentrook raises false alarms. They fix the rules and the library for everyone.
  Nothing changes automatically.

We plan to grow this, towards warning signs shared between installs with their owners' agreement. Today nothing
from your checks is shared with other users, and the scan service does not store their content.

## Your data

To check an action, Sentrook has to see it. Each check sends your request, the action and its details, what the
agent has read since the last check and the session's recent actions to the scan service at
`sentrook.firstdataunion.org`, run by First International Data Union Ltd. To judge an action, the service may pass
it to an AI model through OpenRouter and TypeSafe, in the United States.

Before anything leaves your machine, the plugin replaces the secrets it recognises (API keys, tokens, passwords)
with placeholders. This is best effort and can miss some. Hosts, recipients and file paths are kept, because they
are what the check judges. Other personal data, including other people's, is sent as it is.

The scan service does not store the content of checks. A redacted copy of each check stays on your machine for 30
days so that you can review it. If you turn them on with `/sentrook feedback on`, the plugin also sends daily usage
statistics, without message or file content; they are off until you do.

[Privacy and data](docs/privacy.md) has the full list of what is sent, what is kept and for how long.

## Beta and limits

Sentrook is in public beta. It can miss a harmful action, and it can flag a harmless one. It does not guarantee
protection, so keep using your host's own safeguards alongside it.

Each FIDU account includes 300 checks a day with the AI model. Beyond that, until midnight UTC, checks use
Sentrook's rules only, so protection is weaker. A paid FIDU membership removes the limit.



## Documentation

The same pages are on the docs site: <https://firstdataunion.org/sentrook/docs/>.

| Page | What it is for |
| --- | --- |
| Quick start: [OpenClaw](docs/openclaw/quick-start.md) · [Hermes](docs/hermes/quick-start.md) | Install, sign in and see your first check |
| [How Sentrook works](docs/how-it-works.md) | What it looks at, how it decides and where its limits are |
| Everyday use: [OpenClaw](docs/openclaw/guide.md) · [Hermes](docs/hermes/guide.md) | Answering checks, setting up routine work, held actions, snoozes and group chats |
| Commands: [OpenClaw](docs/openclaw/commands.md) · [Hermes](docs/hermes/commands.md) | Every chat and command-line command in full |
| How Sentrook decides: [OpenClaw](docs/openclaw/behaviour.md) · [Hermes](docs/hermes/behaviour.md) | Reviews, held actions, notices, background saves and scan failures in full |
| Settings: [OpenClaw](docs/openclaw/settings.md) · [Hermes](docs/hermes/settings.md) | Every setting, its default and the files the plugin keeps |
| [Privacy and data](docs/privacy.md) | What is sent, what stays on your machine and how to turn things off |
| [FAQ](docs/faq.md) | Common questions and fixes |
| [Running the scan service yourself](docs/self-hosting.md) | What works today. Self-hosting is not supported yet |

The same pages are on the docs site at <https://firstdataunion.org/sentrook/docs/>.

## Help and feedback

- **Something isn't working:** open an [issue](https://github.com/FirstDataUnion/Sentrook/issues).
- **A check got it wrong:** send the report command with the check's id. It shows you exactly what would be sent,
  with personal details removed on your machine, and sends nothing until you confirm.
- **You found a vulnerability:** please don't open a public issue. Follow [SECURITY.md](SECURITY.md).
- **You want to contribute:** see [CONTRIBUTING.md](CONTRIBUTING.md), which also describes the repository layout.

## Licence

MIT. See [LICENSE](LICENSE). The licence does not cover the Sentrook name or logo: see [TRADEMARKS.md](TRADEMARKS.md).
