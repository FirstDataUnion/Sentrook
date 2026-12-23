# Quick start: Sentrook for {{host}}

This takes about five minutes. By the end, Sentrook checks every action your {{host}} agent takes.

Using {{other_host}}? Its quick start is [here](../{{other_host_dir}}/quick-start.md).

## Before you start

- **{{host}} {{min_version}} or newer.** Check with `{{version_command}}`.
- **A terminal on the machine that runs {{host}}.** No terminal there? You can still sign in from a chat: see step 2.
- **A free FIDU account.** You can create one while you sign in.
{{#openclaw}}
- **You, set as OpenClaw's owner in your chat apps.** Sentrook's commands, such as `/sentrook status`, work only for
  OpenClaw's owner. OpenClaw sets you as the owner when you approve your own pairing in a direct message. If you let
  yourself in another way, such as an `allowFrom` list, set it yourself (see
  [Set yourself as the owner](#set-yourself-as-the-owner)).
{{/openclaw}}

## 1. Install

{{#openclaw}}
Find Sentrook in {{store}} and choose **{{store_button}}**, or run:

```bash
openclaw config set plugins.entries.sentrook.hooks.allowConversationAccess true
{{install}}
{{enable}}
```

The first line lets Sentrook read what you asked your agent for. Without it, Sentrook cannot tell whether an action
matches your request, and it asks you about much more of your routine work.
{{/openclaw}}
{{#hermes}}
Find Sentrook in {{store}} and choose **{{store_button}}**, or run:

```bash
{{install}}
```

Then run this, whichever way you installed:

```bash
hermes config set plugins.entries.sentrook.allow_gateway_injection true
```

It lets Sentrook post a note into a session. When an action was held in a session and you allow it, Sentrook then
tells the agent there that it may try again. Without it, you have to tell the agent yourself.
{{/hermes}}

Until you sign in, Sentrook cannot check anything. It asks you about every action where you can answer, and blocks
actions where nobody can. So go straight on to step 2.

## 2. Sign in

```bash
{{cli login}}
```

The command prints a link and a short code.

1. Open the link on any device. Your phone is fine.
2. Sign in to your FIDU account, or create one.
3. Check that the code on the page matches the one in your terminal.
4. Read what Sentrook sends and the terms, then choose **Approve**.

There is nothing to copy back. The command saves the sign-in on this machine.

{{#hermes}}
Then restart Hermes so that it uses the new sign-in:

```bash
{{restart}}
```

{{/hermes}}
**No terminal on that machine?** Send `{{cmd login}}` to {{agent}} in a direct message. The reply gives you the same
link and code, and no restart is needed.

**Running {{host}} in Docker?** Run the command inside the container: `{{docker_login}}`.

## 3. Check

```bash
{{cli verify}}
```

Every line should start with `ok`:

{{#openclaw}}
```text
ok   scan URL: https://sentrook.firstdataunion.org
ok   Rookery URL: https://rookery.firstdataunion.org
ok   OIDC issuer: https://identity.firstdataunion.org
ok   credentials: client sentrook-scan-xxxxxxxx-xxxxxxxx, audience sentrook
ok   settings: all read as written
ok   scanner health: HTTP 200 version=2.0.0a1 env=production
ok   token mint: issued by https://identity.firstdataunion.org
ok   policy: mode=enforce review>=45 block>=80 onScanError=review
ok   traffic log: /home/you/.openclaw/sentrook/traffic.jsonl
…
```
{{/openclaw}}
{{#hermes}}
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
{{/hermes}}

The real list is longer and changes between versions. A line that does not start with `ok` says what is wrong. The
most common fixes:

| Line | What to do |
| --- | --- |
| `credentials` or `token mint` | Sign in again (step 2), then run `{{restart}}`. |
| `scanner health` | This machine cannot reach `sentrook.firstdataunion.org`. Check its internet connection and firewall. |
{{#openclaw}}
| `chat owner` | OpenClaw does not know you are its owner in that chat app: see [Set yourself as the owner](#set-yourself-as-the-owner). |
| `conversation access` | Sentrook cannot see what you asked your agent for. Run the first line of step 1 again, then `{{restart}}`. |
{{/openclaw}}

{{#openclaw}}
### Set yourself as the owner

In a chat app, OpenClaw runs Sentrook's commands only for its owner, the accounts listed in
`commands.ownerAllowFrom`. OpenClaw fills this in when you approve your first pairing in a direct message. If you let
yourself in another way, such as an `allowFrom` list or an open direct-message policy, the list is empty. Then every
`/sentrook` command in that app gets OpenClaw's reply "This command requires gateway scope: operator.admin", and
Sentrook cannot change that reply.

See what is set, then add your account to it, keeping any entries it already has:

```bash
openclaw config get commands.ownerAllowFrom
openclaw config set commands.ownerAllowFrom '["telegram:<your Telegram user id>"]'
```

Use your own app and user id, such as `discord:<your Discord user id>`. Until it is set, run Sentrook's commands in the
Control UI (`openclaw dashboard`) or as `openclaw sentrook <command>` in a terminal.
{{/openclaw}}

## 4. Set up with your agent

Sentrook does not yet know what is routine for you, so it may ask about everyday work. A short setup, led by your
agent, fixes that. Start a chat in the terminal:

```bash
{{terminal_chat}}
```

Then ask it:

```text
Help me set up Sentrook.
```

Your agent looks at its own scheduled jobs, skills and tools, then shows you a short list of what it would let
through without asking, such as a service it sends to or a folder it works in. You say what to keep.

The agent sets nothing itself. It sends you to `{{cmd setup}}`, where Sentrook lists the items, and they take
effect only when you send the `{{cmd setup}} apply` command shown there.

Your agent also asks you to send `{{cmd notify}} here` as a direct message in the chat app where you want to hear
from Sentrook, for example when a scheduled job tries something that needs your decision.

{{#openclaw}}
> **Why the terminal?** Sentrook's check cards always reach you there, and in the Control UI
> (`openclaw dashboard`). Discord, Telegram, WhatsApp and Signal may need OpenClaw settings first, which
> your agent gives you during setup.
{{/openclaw}}
{{#hermes}}
> **Why the terminal?** Sentrook's check cards always reach you there, and in the Hermes desktop app. Setup works
> in a chat app too, but a card that cannot reach you there leaves a step stuck.
{{/hermes}}

You can skip this step and come back to it later. Until you do, expect Sentrook to ask more often.

## 5. See your first check

Ask your agent for something small that uses a tool, such as "{{first_prompt}}". Then, in another terminal, look at
what Sentrook recorded:

```bash
{{cli history}} 5
```

Each row is one check: the time, the tool, the risk score and what Sentrook did. For the detail behind the latest
one, run `{{cli why}} last`.

An empty list means your agent has not used a tool since the restart. Ask it again.

## 6. Optional: share usage statistics

Usage statistics are off until you turn them on. With them on, the plugin sends us daily counts of what Sentrook
checked and how you answered, never your messages, files or the actions themselves. They show us where Sentrook asks
too often or misses something, so we can fix it for everyone. To turn them on:

```bash
{{cli feedback}} on
```

`{{cli feedback}} show` prints the next upload exactly as it will be sent, and `{{cli feedback}} off` stops it.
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
Switch with the command below, then run `{{restart}}`:

```bash
{{observe}}
```

## Where to go from here

- [Everyday use](guide.md): answering checks, setting up routine work, held actions and snoozes
- [How Sentrook works](../how-it-works.md): what it looks at and how it decides
- [Commands](commands.md): every command in full
- [Privacy and data](../privacy.md): what is sent and what stays on your machine
