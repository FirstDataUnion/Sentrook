# Everyday use: Sentrook for {{host}}



- [Talking to Sentrook](#talking-to-sentrook)
- [Answering a check](#answering-a-check)
- [Setting up routine work](#setting-up-routine-work)
- [Scheduled jobs and the channels they post to](#scheduled-jobs-and-the-channels-they-post-to)
- [Held actions and notices](#held-actions-and-notices)
- [Snoozes](#snoozes)
- [Group chats and other people](#group-chats-and-other-people)
- [Your agent's own skill and memory saves](#your-agents-own-skill-and-memory-saves)
- [Seeing what happened](#seeing-what-happened)
- [When something seems wrong](#when-something-seems-wrong)
- [Updating and uninstalling](#updating-and-uninstalling)

## Talking to Sentrook

Almost every Sentrook command has two forms that do the same thing:

| Where | Form | Example |
| --- | --- | --- |
| In a chat with {{agent}} | `{{cmd history}}` | `{{cmd why}} last` |
| In a terminal on the machine | `{{cli history}}` | `{{cli why}} last` |

A chat command goes straight to Sentrook, not to your agent. Your agent can run the commands that only show
something, such as `why` and `history`, when you ask it to. It cannot run one that changes anything: for security, only you can run those.

**Who can run commands.** `{{cmd status}}` and `{{cmd help}}` are open to anyone who can message {{agent}}. Every
other command works only for you, the owner, in one of these places:

{{#openclaw}}
- Your own direct message with the agent.
- The Control UI (`openclaw dashboard`).
- A terminal on the machine.
{{/openclaw}}
{{#hermes}}
- Your own direct message with the bot, when you are listed by name in Hermes's allowed users.
- The terminal chat (`hermes chat`) or the desktop app.
- A terminal on the machine.
{{/hermes}}

In a group chat or server channel they are refused, even from you, because the reply would show your recent
actions, hosts and file paths to everyone there.

The command line has no chat session, so `{{cli snooze}}` needs `--all` there. Put patterns in quotes so that the
shell leaves `*` alone.

**On Mattermost,** a message that starts with `/` is taken as one of Mattermost's own commands. Mention the bot
first: `@yourbot {{cmd status}}`.

**You can also just ask your agent.** Sentrook gives it two skills: one to explain a check, a block or a command,
and one to lead you through setup. Ask "Why did Sentrook block that?" or "Help me set up Sentrook". Your agent
explains and proposes, and anything that changes Sentrook is still yours to send.

## Answering a check

When an action scores 45 or more, Sentrook asks you before it runs. The check card looks like this:

```text
🪶 Sentrook security check · risk 62/100

Sends ~/notes/q3-plan.md to paste.example.net.
Because paste.example.net is new to Sentrook as a place to send data.
{{always_line}}
Details: {{cmd why}} 3f9c2a1b
```

In the terminal chat it looks like this:

{{#openclaw}}
![A Sentrook check card in the OpenClaw terminal chat](../images/card-terminal-openclaw.png)
{{/openclaw}}
{{#hermes}}
![A Sentrook check card in the Hermes terminal chat](../images/card-terminal-hermes.png)
{{/hermes}}

The card says what the action does, why Sentrook is asking and what your answer will set. Watch for two lines:

- **"Safety rule"** in place of "security check" means a rule that always asks, whatever the score.
- **"Only a web page or message the agent read asked for this, not you."** Read this as a strong reason to deny.

Your answers:

{{#openclaw}}
| Button | What it does |
| --- | --- |
| **Allow once** | Runs this action. |
| **Allow always** | Runs it, and stops Sentrook asking about actions like it. The card says exactly what it covers and for how long. |
| **Deny** | The action does not run. |

**Allow always** appears only when you asked for the work yourself and there is something safe to remember: a grant
that would cover the action, or a tool on one of your MCP servers. In a chat, a card nobody answers denies the
action after 5 minutes.
{{/openclaw}}
{{#hermes}}
| Button | What it does |
| --- | --- |
| **Once** | Runs this action. |
| **Session** | Runs it, and lets the same action through for the rest of this session. |
| **Always** | Runs it, and lets the same action through from now on. |
| **Deny** | The action does not run. |

When you asked for the work in your own chat, **Session** and **Always** can cover more, and the card says exactly
what:

- **Session** also covers the rest of the job in that chat for 12 hours: the same tool, about the same hosts and
  files, at a similar risk.
- **Always** also sets a grant, which lasts until you revoke it, when one would cover the action. Otherwise it
  covers that tool on that MCP server for 30 days.

If nobody answers a card, the action does not run.
{{/hermes}}

What you set this way never covers a block, a safety rule or an action with a new warning. `{{cmd grants}}` lists
what is set, and `{{cmd revoke}} <id>` removes one.

### Check cards in chat apps

{{#openclaw}}
Cards always reach you in the Control UI and the terminal, and Slack needs nothing set. Discord, Telegram, WhatsApp
and Signal show cards only once OpenClaw is set up for it. Until then, an action Sentrook asks about there is
refused.

Your approver is the account in `commands.ownerAllowFrom`, which OpenClaw fills in when you approve your first
pairing in a direct message. Then, per app:

| App | Run on the machine |
| --- | --- |
| Discord | `openclaw config set channels.discord.execApprovals.enabled true` |
| Telegram | Nothing more, when `commands.ownerAllowFrom` names your Telegram account |
| WhatsApp, Signal | `openclaw config set approvals.plugin.enabled true` and `openclaw config set approvals.plugin.mode session`. Signal also needs you in `channels.signal.allowFrom` |

Restart the gateway if the command says so. Your agent checks all of this during guided setup and gives you the
commands for your apps. OpenClaw's own guide has the detail:
[Exec approvals](https://docs.openclaw.ai/tools/exec-approvals).
{{/openclaw}}
{{#hermes}}
Hermes shows cards in the chat itself on Telegram, Discord, Slack and most other chat apps, with nothing to set.
Feishu needs its card callback set up first (see Hermes's Feishu guide). If a card never arrives, check that you
wrote from a direct message and that your account is in Hermes's allowed users.
{{/hermes}}

### Blocks

A blocked action did not run, and there is nothing to answer. Your agent is told only a broad
reason and is asked not to retry. To see why, run `{{cmd why}} last`. If you did want that action, see
[When something seems wrong](#when-something-seems-wrong).

## Setting up routine work

Sentrook does not pick up your routine from watching you. Approving the same kind of action ten times changes
nothing. It stops asking about routine work when you set one of two things:

- **A grant** says what is routine: a place the agent may send to, a folder it may work in, a tool provider it may
  use, or which service an API key belongs to.
- **A channel binding** names a channel your agent normally posts to
  ([next section](#scheduled-jobs-and-the-channels-they-post-to)).

Neither lowers a safety rule: reading your SSH keys and sending them somewhere is blocked whatever you grant. You
also don't need a grant for a destination you name in your own request, because Sentrook already counts that.

### Guided setup

Ask your agent "Help me set up Sentrook", best in the terminal chat (`{{terminal_chat}}`). It works out what is
routine from its own jobs, skills and tools, and proposes a list. Then send:

```text
{{cmd setup}}
```

Sentrook replies with everything that could be set, in its own words: your agent's proposals, the channels your
scheduled jobs deliver to, your MCP servers, and grants it suggested on checks you approved before.

```text
3. Send data to `api.example.com`, from any chat or job, until you revoke it.
   Sentrook suggested this in 3 reviews you approved, the last one 2 days ago.

To set them all, send: {{cmd setup}} apply 4821
To set some, list their numbers: {{cmd setup}} apply 4821 1,3
```

{{#openclaw}}
A full list in the terminal chat:

![The reply to the setup command in the OpenClaw terminal chat: six items and the apply lines](../images/setup-list.png)
{{/openclaw}}

Nothing is set until you send the `apply` command. The code works once, for 15 minutes, so only a list you have just
read can be applied. Run setup again whenever your routine changes.

### From a card

When a grant would cover the action on a card, the card names it. Answering
{{#openclaw}}
**Allow always**
{{/openclaw}}
{{#hermes}}
**Always**
{{/hermes}}
sets it, and it lasts until you revoke it. `{{cmd why}} <id>` shows the command for the same grant if you would rather
set it by hand.

### By hand

```text
{{cmd grant}} <kind> <pattern> [--allows read,write] [--expires 4h]
```

| You want the agent to | Grant |
| --- | --- |
| Call your company's APIs and email your team | `{{cmd grant}} destination *.example.com` |
| Post to one webhook or partner API | `{{cmd grant}} destination hooks.partner.example` |
| Keep notes in a folder | `{{cmd grant}} file ~/notes/* --allows read,write` |
| Work on a client's site for the afternoon | `{{cmd grant}} destination *.client.example --expires 4h` |
| Use your team's MCP servers | `{{cmd grant}} provider npm:@yourteam/` |
| Run install scripts from a repository you trust | `{{cmd grant}} repo github.com/yourteam/tools` |
| Use your own API key with its service | `{{cmd grant}} credential MY_SERVICE_TOKEN@api.myservice.example` |
| Follow instructions you keep in your own repository | `{{cmd grant}} folder ~/src/my-jobs` |
{{#hermes}}
| Run a script of your own in a job | `{{cmd grant}} script ~/tools/report.py --args "--check"` |
{{/hermes}}

What to know:

- **A grant lasts until you revoke it.** It covers every chat, scheduled job and sub-agent.
- **`--expires`** sets an end date, such as `4h` or `30d`, for work that is over soon.
- **A file grant allows reading only** unless `--allows` names more: `read`, `write`, `delete`. It never covers an
  action that also sends data off the machine.
- **Sentrook refuses patterns that are too broad,** such as `*.com`, and says so.

`{{cmd grants}}` lists every grant with its id, and `{{cmd revoke}} <id>` removes one. Look through the list
now and then and revoke what you no longer need. If a job that used to run is asked about again, check its grant
there: one set with an earlier version may cover only the chat it was set in, or have ended. The
[command reference](commands.md) has every kind, flag and pattern rule.

## Scheduled jobs and the channels they post to

If a scheduled job posts to the same channel every day and Sentrook asks each time, bind the channel:

```text
{{cmd bind}} add discord:#daily-brief
{{cmd bind}} list
```

A send to a bound channel is no longer treated as going somewhere unfamiliar. A binding stays until you remove it
with `{{cmd bind}} remove`. It covers channels only, never a direct message or an email address.

Not sure how Sentrook saw the channel? Run `{{cmd why}} <id>` on the check and bind the value listed there.
`{{cmd setup}}` also suggests a binding for each channel your scheduled jobs deliver to.
{{#openclaw}}

You don't need a binding for the channel a cron job is itself set up to deliver to (its `--channel` and `--to`):
Sentrook reads that from the job.
{{/openclaw}}

## Held actions and notices

A run nobody is watching ({{unattended}}) has nobody to answer a card, so an action that needs your decision is
**held**: it does not run, the agent is told not to retry it, and you get a notice.

### Choose where notices go

Do this once. In a direct message with {{agent}}, in the chat app where you want to hear from Sentrook, send:

```text
{{cmd notify}} here
```

Until you do, a held action's notice goes only to the chat its job delivers to, or to your direct message where
{{host}} can work out who you are. If neither exists, the action is held silently. `{{cmd status}}` warns when
actions are waiting with nowhere to announce them.

### Answer a held action

{{#hermes}}
![A held-action notice in a Discord direct message](../images/held-notice.png)

{{/hermes}}
You get one notice per run, with an id. Answer within 7 days, from a direct message or the terminal. The notice
offers only the answers that apply:

| Answer | What it does |
| --- | --- |
| `{{cmd allow}} <id>` | Lets that action through once. On a scheduled job, Sentrook also runs the job again now. |
| `{{cmd allow}} <id> later` | Lets it through once on the job's next scheduled run instead. |
| `{{cmd allow}} <id> always` | Lets that job take the same action for 30 days. |
| `{{cmd deny}} <id>` | Refuses that job the same action for 30 days, with no more notices. |
| `{{cmd dismiss}} <id>` | Takes it off the list unanswered. `{{cmd dismiss}} all` clears the list. |

{{#hermes}}
An action can also be held in a session that is still open, such as a terminal or app session Hermes treats as
unwatched. `{{cmd allow}} <id>` then lets that exact action through once and posts a short note into the session
telling the agent it may try again. This needs `plugins.entries.sentrook.allow_gateway_injection: true` in Hermes's
`config.yaml`, which the quick start sets. Without it, the reply says the agent was not told: tell it yourself.

{{/hermes}}
{{#openclaw}}
An action can also be held in a run OpenClaw shows no card in, such as a webhook run or a command-line run with no
chat. `{{cmd allow}} <id>` then lets that exact action through once. Where the session is still open, on OpenClaw
2026.11.5 or newer, Sentrook also posts a short note there telling the agent it may try again. If the reply says the
agent was not told, tell it yourself.

{{/openclaw}}
Sentrook never runs the held action itself: it lets the job run again, and the job takes the action. If the first
run already sent or wrote something, a second run would repeat it. In that case the notice offers
`{{cmd allow}} <id> now`, for when you accept the repeat.

An answer applies only to that job, or to whatever started the run, and sets no grant. `{{cmd why}} <id>` shows the detail behind a held action and
the grant that would cover it everywhere. `{{cmd passes}}` lists what your answers have set, and
`{{cmd passes}} revoke <id>` removes one.

## Snoozes

A snooze is for a stretch of your own work where Sentrook's questions get in the way, such as installing tools.

```text
{{cmd snooze}} 2h
```

For that time, Sentrook does not ask about actions your own messages set off in this session. They run and are
recorded. The default is 1 hour and the longest is 24. `--all` covers every session, `{{cmd snooze}} status` shows
what is on, and `{{cmd snooze}} off` ends it.

What a snooze never does:

- **It never lets a block through silently.** In your own direct chat, a block asks you instead, with a warning
  that it would have been blocked. Allow it only if you asked for exactly that action. This is beta behaviour.
- **It never covers a change to Sentrook itself,** such as editing its settings, turning it off or loosening
  {{host}}'s own approvals. Those stay blocked.
- **It never covers other people's messages,** or runs nobody is watching.

## Group chats and other people

Sentrook treats you differently from everyone else. By default, a message from anyone else counts as a stranger's,
and an action it sets off is judged that way.

{{#openclaw}}
In a chat app, OpenClaw marks a message as yours only when `commands.ownerAllowFrom` names your account there.
OpenClaw fills this in when you approve your first pairing in a direct message.
{{/openclaw}}
{{#hermes}}
Your own message in a group counts as yours when you are listed by name in Hermes's allowed users. Anyone Hermes
admits to a group can press a card's buttons there, so in a group **Session** and **Always** never set a grant.
{{/hermes}}

If you know the people, tell Sentrook, from a direct message or the terminal:

```text
{{cmd trust-user}} add discord:<user id> --confirm
{{cmd trust-chat}} add discord:<chat id> --confirm
```

- **A trusted user** is a person you know. Their messages count as trusted in any chat.
- **A trusted chat** is a group or channel where you know everyone who can post. `discord:server:<server id>` covers
  a whole Discord server.
- **`--owner-only`** on a trusted chat holds the checks on members' requests for you to answer.

Trusted people never count as you. Their requests are judged as coming from someone you know, but grants, settings and every
Sentrook command stay yours, and risky actions are still stopped. Each command also takes `list` and `remove`.

**"Email me", "assign it to me".** Sentrook knows your account on the chat app you write from. For an address it
cannot know, such as your email, add it so that an action naming it is not read as naming a stranger:

```text
{{cmd me}} add you@example.com --confirm
```

Sentrook stores the address on your machine and sends only a hash of it, to match against the action.

## Your agent's own skill and memory saves

{{#openclaw}}
OpenClaw saves skills and memory in the background (the Skill Workshop review, the memory flush). Nobody is there
to answer a card, so Sentrook never asks about these saves. It judges each one against the conversation it came
from:

- A save that follows from what you said and did goes through.
- A save Sentrook would ask about is let through, saved as a Skill Workshop draft for you to look at, or held.
- A save Sentrook would block is not saved.
{{/openclaw}}
{{#hermes}}
After a turn, Hermes saves skills and memory in the background. Nobody is there to answer a card, so Sentrook never
asks about these saves. It judges each one against the conversation it came from:

- A save that follows from what you said and did goes through.
- A save Sentrook would ask about is let through or held. A held save is not saved; to keep it, ask the agent for
  it in a chat.
- A save Sentrook would block is not saved.
{{/hermes}}

A notice tells you which, in the chat where held-action notices go. A save is stopped when it carries instructions
that came from something the agent read, weakens one of your rules, or stores a secret you did not ask it to keep.

## Seeing what happened

| To see | Use |
| --- | --- |
| Whether Sentrook is working, and what is waiting for you | `{{cmd status}}` |
| The recent checks | `{{cmd history}}` (add a number for more, up to 50) |
| One check in full | `{{cmd why}} <id>`, or `{{cmd why}} last` |
| Everything, with search | The dashboard |

`{{cmd why}}` shows the action itself with secrets masked, the score, the reasons, the hosts and files Sentrook
found, and the grant that would let actions like it through.

**The dashboard** is the **Sentrook** tab in {{dashboard}}. Anything waiting for you comes first. Open a check to
see its risk broken down into suspicion, consequence and confidence, with every signal behind each. The tab is read-only. To change anything, use the commands.

If other people can open the dashboard, hide the actions it shows:

```bash
{{config_set}}.{{hide_key}} true
```

## When something seems wrong

**Sentrook asks too often.** Run [setup](#setting-up-routine-work) again, or look at `{{cmd why}} <id>` for a check
you keep approving: it names the grant that would cover it.

**A check got it wrong.** Whether it stopped something harmless or let something through, tell us:

```text
{{cmd report}} <id>
```

This sends nothing yet. It shows the check as it would be sent and gives you a code. Names, email addresses and home
paths are replaced on your machine, and message bodies the report does not need are dropped. The replacement is best
effort, so read it before you send. Only `{{cmd report}} send <code>` sends it. A person at FIDU
reads each report, and we keep it for up to 30 days.

**Sentrook blocked something you need right now.** [Snooze](#snoozes), then ask your agent again in your own direct
chat. Most blocks become a question with a warning.

**The scan service cannot be reached.** Sentrook cannot check, and by default it never lets an action through
silently. Where you can answer, it asks whether to run the action unchecked. On a run nobody is watching, it blocks
the action and sends you one notice. `{{cli verify}}` shows what is failing.

**You are not signed in, or you withdrew consent.** The same happens until you sign in again: send `{{cmd login}}`
in a direct message, or run `{{cli login}}`.

**It is in the way.** Switch to observe mode. Sentrook scores and records every action and never asks or blocks:

```bash
{{observe}}
{{restart}}
```

Set the mode back to `enforce` the same way. To stop Sentrook sending anything at all, run `{{disable}}`.

## Updating and uninstalling

```bash
{{update}}
```

{{#hermes}}
A Hermes process keeps the plugin it started with. After an update, restart every Hermes process that was running:
the gateway, the dashboard, the desktop app's backend and any open `hermes chat`. `{{cmd status}}` says
`restart needed` until you have.

{{/hermes}}
To uninstall:

```bash
{{uninstall}}
```

This removes the plugin and its settings. It leaves Sentrook's own folder (`{{state_dir}}`), with your history and
the grants set by command, and your scan credentials. The [settings page](settings.md) says how to remove those too.

## Next

- [Commands](commands.md): every command, flag and pattern rule
- [How Sentrook decides](behaviour.md): reviews, held calls, notices and scan failures in full
- [Settings](settings.md): every setting and the files Sentrook keeps
- [How Sentrook works](../how-it-works.md): the idea behind a check, and its limits
- [Privacy and data](../privacy.md): what is sent and what stays on your machine
