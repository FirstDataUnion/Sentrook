<!-- Generated from docs/src/quick-start.md by integrations/docs/pages.py. Edit the template, then render. -->

# Quick start: Sentrook for Hermes

This takes about five minutes. By the end, Sentrook checks every action your Hermes agent takes.

Using OpenClaw? Its quick start is [here](../openclaw/quick-start.md).

## Before you start

- **Hermes 0.23.0 or newer.** Check with `hermes --version`.
- **A terminal on the machine that runs Hermes.** No terminal there? You can still sign in from a chat: see step 2.
- **A free FIDU account.** You can create one while you sign in.

## 1. Install

Find Sentrook in the Hermes plugin catalog and choose **Install in Hermes**, or run:

```bash
hermes plugins install sentrook --enable
```

Then run this, whichever way you installed:

```bash
hermes config set plugins.entries.sentrook.allow_gateway_injection true
```

It lets Sentrook post a note into a session. When an action was held in a session and you allow it, Sentrook then
tells the agent there that it may try again. Without it, you have to tell the agent yourself.

Until you sign in, Sentrook cannot check anything. It asks you about every action where you can answer, and blocks
actions where nobody can. So go straight on to step 2.

## 2. Sign in

```bash
hermes sentrook login
```

The command prints a link and a short code.

1. Open the link on any device. Your phone is fine.
2. Sign in to your FIDU account, or create one.
3. Check that the code on the page matches the one in your terminal.
4. Read what Sentrook sends and the terms, then choose **Approve**.

There is nothing to copy back. The command saves the sign-in on this machine.

Then restart Hermes so that it uses the new sign-in:

```bash
hermes gateway restart
```

**No terminal on that machine?** Send `/sentrook login` to the bot in a direct message. The reply gives you the same
link and code, and no restart is needed.

**Running Hermes in Docker?** Run the command inside the container: `docker exec -it <container> hermes sentrook login`.

## 3. Check

```bash
hermes sentrook verify
```

Every line should start with `ok`:

```text
ok   scan URL: https://sentrook.firstdataunion.org
ok   Rookery URL: https://rookery.firstdataunion.org
ok   OIDC issuer: https://identity.firstdataunion.org
ok   credentials: client sentrook-scan-xxxxxxxx-xxxxxxxx, audience sentrook
ok   scanner health: HTTP 200 version=2.0.0a1 env=production
ok   token mint: issued by https://identity.firstdataunion.org
ok   policy: mode=enforce review>=45.0 block>=80.0 on_scan_error=review
ok   traffic log: /home/you/.hermes/sentrook/traffic.jsonl
…
```

The real list is longer and changes between versions. A line that does not start with `ok` says what is wrong. The
most common fixes:

| Line | What to do |
| --- | --- |
| `credentials` or `token mint` | Sign in again (step 2), then run `hermes gateway restart`. |
| `scanner health` | This machine cannot reach `sentrook.firstdataunion.org`. Check its internet connection and firewall. |


## 4. Set up with your agent

Sentrook does not yet know what is routine for you, so it may ask about everyday work. A short setup, led by your
agent, fixes that. Start a chat in the terminal:

```bash
hermes chat
```

Then ask it:

```text
Help me set up Sentrook.
```

Your agent looks at its own scheduled jobs, skills and tools, then shows you a short list of what it would let
through without asking, such as a service it sends to or a folder it works in. You say what to keep.

The agent sets nothing itself. It sends you to `/sentrook setup`, where Sentrook lists the items, and they take
effect only when you send the `/sentrook setup apply` command shown there.

Your agent also asks you to send `/sentrook notify here` as a direct message in the chat app where you want to hear
from Sentrook, for example when a scheduled job tries something that needs your decision.

> **Why the terminal?** Sentrook's check cards always reach you there, and in the Hermes desktop app. Setup works
> in a chat app too, but a card that cannot reach you there leaves a step stuck.

You can skip this step and come back to it later. Until you do, expect Sentrook to ask more often.

## 5. See your first check

Ask your agent for something small that uses a tool, such as "list the files in your home folder". Then, in another terminal, look at
what Sentrook recorded:

```bash
hermes sentrook history 5
```

Each row is one check: the time, the tool, the risk score and what Sentrook did. For the detail behind the latest
one, run `hermes sentrook why last`.

An empty list means your agent has not used a tool since the restart. Ask it again.

## 6. Optional: share usage statistics

Usage statistics are off until you turn them on. With them on, the plugin sends us daily counts of what Sentrook
checked and how you answered, never your messages, files or the actions themselves. They show us where Sentrook asks
too often or misses something, so we can fix it for everyone. To turn them on:

```bash
hermes sentrook feedback on
```

`hermes sentrook feedback show` prints the next upload exactly as it will be sent, and `hermes sentrook feedback off` stops it.
[Privacy and data](../privacy.md) lists everything they contain.

## What happens next

**A new install starts in setup mode.** Actions your own messages set off, which Sentrook would otherwise
ask about, are allowed and recorded. Blocked actions are still blocked. Setup mode ends after one hour, or sooner once
you have chosen where notices go and cards can reach you in every chat app you use. Your agent's reply tells you when. From then on, an action that needs your decision shows a check card
and waits for your answer.

**Sentrook changes only when you change it.** Approving the same kind of action many times does not make it stop
asking. If it asks about routine work, run setup again or add a grant yourself. The
[everyday-use guide](guide.md) explains both.

**Would you rather watch first?** In observe mode Sentrook scores and records every action and never asks or blocks.
Switch with the command below, then run `hermes gateway restart`:

```bash
hermes config set plugins.entries.sentrook.settings.mode observe
```

## Where to go from here

- [Everyday use](guide.md): answering checks, setting up routine work, held actions and snoozes
- [How Sentrook works](../how-it-works.md): what it looks at and how it decides
- [Commands](commands.md): every command in full
- [Privacy and data](../privacy.md): what is sent and what stays on your machine
