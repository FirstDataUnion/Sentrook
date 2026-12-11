# FAQ and troubleshooting

Commands are shown as `/sentrook …`; on OpenClaw most of them are written `/sentrook-…`. On the command line
they are `hermes sentrook …` or `openclaw sentrook …`.

## About Sentrook

**What does it do?**
It checks each action your agent is about to take, then allows it, asks you or blocks it.
[How Sentrook works](how-it-works.md) explains how it decides.

**Which agents does it work with?**
OpenClaw 2026.9.5 or newer and Hermes 0.23.0 or newer.

**Who can use the beta?**
Individuals aged 18 or over, in the UK, running their own agents.

**What does it cost?**
Nothing. A free FIDU account includes 300 checks a day with the AI model. Beyond that, until midnight UTC, checks
use Sentrook's rules only, so protection is weaker; Sentrook tells you once that day. A paid FIDU membership removes
the limit.

**Can I run it myself?**
The scan service is open source, but self-hosting is not supported yet: the plugins connect only to the hosted
service. We may add support later and cannot say when. [Running the scan service yourself](self-hosting.md) says
what works today.

**Does it replace my agent's own approvals and safeguards?**
No. It works alongside them. Keep them on.

**Can it guarantee my agent never does harm?**
No. It can miss a harmful action or flag a harmless one. It reduces risk and is a beta.

**Does it adapt to me over time?**
No. Sentrook changes only when you change it. Approving the same kind of action many times does not stop it
asking; a grant does.

**Does it slow my agent down?**
Each action waits for its check. If the scan service has not answered within 30 seconds, the check counts as
failed (see "The scan service cannot be reached" below).

**Can my agent switch Sentrook off or give itself a grant?**
No. Only you can run a command that changes Sentrook, from your own direct chat or the terminal. An agent's attempt
to change Sentrook's settings or files is blocked or put to you.

## Privacy

**What leaves my machine?**
Each check: the action, your request, what the agent has read since the last check, and recent history, with the
secrets the plugin recognises replaced first. [Privacy and data](privacy.md) lists everything.

**Does it see my passwords and API keys?**
The plugin replaces the ones it recognises before anything is sent. This is best effort and can miss one in an
unusual format.

**Is my data stored or used to train AI models?**
The scan service does not store the content of checks, and FIDU does not use it to train models. A redacted copy of
each check stays on your machine for 30 days.

**Does Sentrook send usage statistics?**
Only if you turn them on with `/sentrook feedback on`. `/sentrook feedback off` turns them off again. Either way is
free and changes nothing else.

## Day to day

**It asks about routine work. How do I stop that?**
Ask your agent "Help me set up Sentrook", or add a grant yourself. `/sentrook why <id>` on a check you keep
approving names the grant that would cover it.

**It blocked something I need now.**
Send `/sentrook snooze`, then ask your agent again in your own direct chat. Most blocks become a question with a
warning.

**A scheduled job was stopped. Where did the action go?**
Nobody was there to answer, so Sentrook held it and sent you a notice. Answer with `/sentrook allow <id>` or
`/sentrook deny <id>`. If you got no notice, send `/sentrook notify here` in a direct message in the chat app where
you want them.

**A check got it wrong. How do I tell you?**
`/sentrook report <id>` shows the check as it would be sent, with names and contact details masked on your machine. Nothing
is sent until you confirm with the code it gives.

**I would rather watch before it can stop anything.**
Use observe mode: Sentrook scores and records every action and never asks or blocks. The quick start shows the
command.

The everyday-use guide covers all of this: [OpenClaw](openclaw/guide.md) · [Hermes](hermes/guide.md).

## Troubleshooting

Start with `verify` on the command line. Every line should start with `ok`; one that does not says what is wrong.

| What you see | What to do |
| --- | --- |
| `credentials` or `token mint` is not `ok` | Sign in again with `login`, then restart the gateway |
| `scanner health` is not `ok` | This machine cannot reach `sentrook.firstdataunion.org`. Check its connection and firewall |
| Every action asks or is blocked, straight after installing | You are not signed in yet. Run `login` |
| Every action asks or is blocked, after working before | Your sign-in was refused, for example because you withdrew consent in your FIDU account. Sign in again |
| "Ran without some checks, so protection was weaker" | Part of the check did not run: you are over the free daily limit, or the AI model or another part failed or timed out. The action is still decided |
| No check card appears in a chat app | OpenClaw needs approval settings for Discord, Telegram, WhatsApp and Signal; your agent gives them during setup. On Hermes only Feishu needs anything: its card callback. Until then, answer in the terminal chat |
| Nothing is asked in the first hour | A new install starts in setup mode, which allows what it would otherwise ask about. It ends after an hour, or sooner once setup is complete |
| A Sentrook command is refused | Commands that show or change your setup work only in your own direct chat with the agent, or the terminal |
| `history` is empty | Your agent has not used a tool since you installed Sentrook, or the traffic log is turned off |
| An update seems to have changed nothing | Restart the gateway. On Hermes, `status` names any process still running the old version |

**The scan service cannot be reached.** Sentrook never lets an action through silently by default. Where you can
answer, it asks whether to run the action unchecked. On a run nobody is watching, it blocks the action and sends
you one notice.

## Still stuck?

- **Something isn't working:** open an [issue](https://github.com/FirstDataUnion/Sentrook/issues).
- **A security problem:** follow the [security policy](https://github.com/FirstDataUnion/Sentrook/blob/main/SECURITY.md),
  not a public issue.
- **Your data:** [privacy@firstdataunion.org](mailto:privacy@firstdataunion.org).
