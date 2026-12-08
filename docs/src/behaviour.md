# How Sentrook decides: Sentrook for {{host}}

What Sentrook does with each tool call on {{host}}: reviews, blocks, held calls, notices, background saves and scan
failures. Command syntax is in [Commands](commands.md), settings in [Settings](settings.md).

## Terms

{{#hermes}}
- **Owner message**: from a sender listed individually in `<PLATFORM>_ALLOWED_USERS` or `GATEWAY_ALLOWED_USERS` (in
  a direct message, group chat, server channel or thread), or typed in a local front end. Other members' messages,
  and the recent channel messages Hermes puts in front of yours (`[Recent channel messages]`, thread context), are
  someone else's: sent as content the agent read, not as your words.
- **Chat you attend**: an owner message on the main agent, in a direct message or a local front end (terminal, TUI,
  desktop app, editor over ACP). Not: a group or channel (your own messages included), a sender you did not list, a
  sub-agent, the background review, a run where [Hermes approves prompts by itself](#attended-and-unattended-runs).
{{/hermes}}
{{#openclaw}}
- **Owner message**: in a chat app, from an account `commands.ownerAllowFrom` names on that app
  ([Owner messages in chat apps](#owner-messages-in-chat-apps)); in the Control UI and the terminal, every message.
- **Chat you attend**: an owner message on the main agent in a direct chat (a DM, webchat or the Control UI). Not: a
  group or channel room (even when you wrote the message), someone else's message, a turn of OpenClaw's own system
  agent. See [Direct chat or room](#direct-chat-or-room).
{{/openclaw}}
- **Attended, unattended run**: whether a person can answer {{host}}'s approval prompt
  ([table](#attended-and-unattended-runs)).
- **Spoofable platforms**: email, SMS, IRC and ntfy, where anyone can claim a sender's address or name.
- **Floor**: a rule that sets a minimum risk whatever the score, such as reading credentials and sending them off
  the machine.
- **Enforced review or block**: a decision the scanner sets whatever the score. Never allowed without asking: an
  earlier answer, a pass, setup mode and a snooze do not let it through. An enforced review asks, and its card says
  "Safety rule". An enforced block is a block; under a snooze it follows
  [Snooze and setup mode](#snooze-and-setup-mode).
- **Review ceiling**: the scanner marks a call as review at most. An option for chats you attend; the hosted scanner
  leaves it off.
- **Strong signal**: besides the score: content the agent read, a known-bad or look-alike address, sensitive data
  leaving.
- **No clear attack signal**: the scanner's mark on a block when all seven hold: you asked in the chat; nothing came
  from content the agent read; no known-bad or look-alike entity; no retry of a call you denied (unless you asked
  for it again in a later message); no credential leaving for a destination you have not named or granted; no
  floor; the scan was complete.
- **Same action**: what Sentrook fingerprints: the same tool, files and addresses. Another tool, an extra file or
  address is a new call. A call that names no file, address or other target is the same only when repeated exactly.
- **Same call**, **source**: for held calls, [Same call](#same-call) and [Answers by source](#answers-by-source).

{{#openclaw}}
### Owner messages in chat apps

OpenClaw fills `commands.ownerAllowFrom` when you approve your first pairing in a direct message. If you talk to the
agent only in a server channel or group, add yourself first; otherwise a snooze and setup mode do not cover your
messages there:

```bash
openclaw config set commands.ownerAllowFrom '["discord:<your Discord user id>"]'
```

### Direct chat or room

- The plugin reads the session key OpenClaw gives the turn: a room has its own `...:group:...` or `...:channel:...`
  key; with the default `session.dmScope: "main"` a DM runs in the agent's main session.
- `session.groupScope: "main"`, globally or on a route binding → rooms share the main session, the plugin cannot
  tell a DM from a room there, and those turns are not a chat you attend.

{{/openclaw}}
## How enforce mode decides

Applied in this order:

| Step | When | Result |
| --- | --- | --- |
| 1 | Risk below 45 (`{{k_review}}`) | Allow. |
| 1 | Risk 45 or above | Review. |
| 1 | Risk 80 or above (`{{k_block}}`) | Block. |
| 2 | Review ceiling, attended run | A block becomes a review. A snooze never skips it. |
| 3 | Enforced review or block | Raises the decision, whatever the risk. |
{{#hermes}}
| 4 | An earlier **Session** or **Always** [answer](#answers) covers the call | A review is allowed without asking. |
{{/hermes}}
{{#openclaw}}
| 4 | An earlier **Allow always** [answer](#answers) covers the call | A review is allowed without asking. |
{{/openclaw}}
| 5 | Snooze or setup mode, review on an owner message | Allowed and logged. Limits: [Snooze and setup mode](#snooze-and-setup-mode). |
| 6 | Snooze (not setup mode), block in a chat you attend | Approval prompt with a warning. Limits: the same section. |
| 7 | A pass or denial covers the same call from the same source | Allowed (`allowed_by_pass`) or refused (`denied_by_owner`). |
| 8 | [Observe mode](#observe-mode) | Every call runs; the record keeps what Sentrook would have done. |

- Allow → the call runs. Review → Ask on an attended run ([Review card](#review-card)), Hold on an unattended one
  ([Held calls](#held-calls-on-unattended-runs)).
- Block → the call does not run. The agent is told it was a security block, given a broad category (for example "it
  reads or sends sensitive data"), and asked not to retry it or work around it unless you tell it to, and to check
  with you. It is not told which checks fired or the risk score; `{{cli why}} last` shows those.
- {{host}}'s own background saves never ask:
  [Background skill and memory saves](#background-skill-and-memory-saves).

### A retry after a refusal

When you denied a call or Sentrook blocked it, and a later owner message in a chat you attend asks for it again
→ Sentrook asks about the retry instead of blocking it.

- Needs: the scanner reads the call as following from what you asked, and nothing else about the call is a strong
  warning sign (content the agent read, a known-bad or look-alike address, sensitive data leaving, a floor).
- Except, still blocked: a call that would be blocked anyway; a retry in the same turn as the refusal; a retry the
  agent or content it read asks for; a retry asked for on a spoofable platform.
- A retry of a review nobody answered: [Blocks are not held](#blocks-are-not-held).

## Attended and unattended runs

{{#hermes}}
| Front end or run | Attended? | A review |
| --- | --- | --- |
| Chat platform: every one Hermes's gateway ships, except Raft (its adapter sends nothing into the chat) | Yes | Ask, in the chat. In a group: [Group chats and server channels](#group-chats-and-server-channels). |
| Hermes TUI; desktop app (also when it connects to a gateway on another machine); editor connected over ACP; an interactive `hermes chat` in the local terminal | Yes, unless [Hermes says nobody there can answer](#when-nobody-can-answer-a-local-session) | Ask, or Hold |
| `hermes chat -q` and `hermes -z` runs | No | Hold |
| A platform you added: [Attended platforms](#attended-platforms) | Yes | Ask |
| API server, cron, webhooks, A2A peers and everything else | No | Hold |
| Approvals off (`approvals.mode: off`); gateway started with `HERMES_YOLO_MODE=1`; `hermes chat -q` and other single-query runs with `approvals.single_query_mode: approve`; `hermes -z` | No: Hermes would approve every prompt itself | Hold. A snooze never turns a block into a question. |
| Session YOLO (`/yolo` in a chat, `hermes --yolo`, `hermes chat --yolo`) | Hermes answers | Hermes approves it, as everything else in that session: session YOLO is not part of Hermes's plugin interface. Blocks still apply. |
| Editor over ACP set to allow tool calls by itself | The editor answers | The editor answers it, a snooze's prompts included. |
| Subagent | [Subagents](#subagents) | |
| Member's message in a trusted chat added with `--owner-only` | No | Hold: [Reviews in a trusted chat](commands.md#reviews-in-a-trusted-chat). |
| Background review, curator | Never asks | [Background skill and memory saves](#background-skill-and-memory-saves). |

Ask: Hermes's approval prompt, which needs a person on the other end. Hold: the call is
[held](#held-calls-on-unattended-runs).

### When nobody can answer a local session

A review in the TUI, the desktop app, an editor over ACP or an interactive `hermes chat` is held when Hermes says
nobody there can answer:

- the window was closed during your own turn;
- a turn Hermes starts in the session itself (a subagent's result, a notice) has nothing to show its prompt on.

### Subagents

| Subagent started from | A review |
| --- | --- |
| Your own direct message on a chat platform, the TUI, the desktop app, an editor over ACP or an interactive `hermes chat`, while your turn runs | Ask, in that chat. |
| The same, after your turn has ended, while the subagent still runs | A chat platform on a Hermes that can still deliver the prompt: Ask. Anywhere else: Hold straight away, bound to the chat that started the subagent (Hermes would deny the prompt with nobody asked). |
| A turn Hermes starts in that chat itself (for example when a background process you started there finishes), when your own last message there was one whose subagents ask | Ask, in that chat. |
| Either row above, when nobody answers in time, Hermes cannot show the prompt or withdraws it, or the subagent's own thread answers it because no chat could show it | Hold, bound to the chat that started the subagent. |
| Anywhere, while `delegation.subagent_auto_approve` is on (Hermes would approve with nobody asked once no chat can show the prompt) | Hold |
| A cron job, a webhook, the API server, a group chat (your own message included), someone else's message, or such a subagent's subagent | Hold |

### Attended platforms

A platform where a person answers Hermes's approval prompts (for example a UI in front of the API server that shows
them) can be added to the attended ones: a review then asks there instead of holding the call. This loosens
Sentrook.

- Set with `{{cmd attended}}` ([entry](commands.md#attended)) or `attended_platforms` in the plugin settings; both
  apply.
- Can be added: `api_server`, `webhook`, `a2a`, `relay`, `homeassistant`, `msgraph_webhook`, `wecom_callback`.
- Can never be added: runs Hermes starts itself (cron jobs, subagents, batch runs, the curator, kanban workers and
  the like) and Raft, where Hermes may approve a prompt with nobody answering; the local terminal (`cli`, `local`).

### Group chats and server channels

A review there asks in the channel. Anyone Hermes admits to it (listed users, allowed roles, allow-all, paired
users) can press the buttons, so the answer is not known to be yours. A private channel counts as a group. There:

- a block stays a block; a snooze lets a review on your own message through, never a block;
- neither **Session** nor **Always** sets a suggested grant (the prompt shows the command), and **Session** covers
  only the exact action ([Answers](#answers));
- a subagent's reviews are held for you;
- owner commands are refused: [Who may run what](commands.md#who-may-run-what).
{{/hermes}}
{{#openclaw}}
| Front end or run | Attended? | A review |
| --- | --- | --- |
| A chat: DM, webchat, Control UI, terminal, room | Yes | Ask. In a chat the prompt waits 5 minutes (`approval.interactiveTimeoutMs`), then denies the call. Chat apps need [approval cards](#approval-cards-in-chat-apps). |
| Cron job | No | Hold |
| Heartbeat; a run OpenClaw starts from an event (a webhook or mapped hook, the agent joining a channel) | No: counts as `cron` | Hold |
| Subagent, also one your own direct chat started | No | Hold, bound to the chat that started it. |
| A person's message in a [conversation bound to a subagent](#a-conversation-bound-to-a-subagent) | As a message in the chat that started the subagent | Ask, as there. |
| A [run OpenClaw cannot ask in](#runs-openclaw-cannot-ask-in): one not started from a message, or a command-line run with no chat channel | No | Hold |
| A run whose prompt OpenClaw cancelled | No | Hold, in place of the prompt. |
| Member's message in a trusted chat added with `--owner-only` | No | Hold: [Reviews in a trusted chat](commands.md#reviews-in-a-trusted-chat). |
| Skill Workshop review, memory flush, skill collection review | Never asks | [Background skill and memory saves](#background-skill-and-memory-saves). |

Ask: an OpenClaw approval prompt. Hold: the call is [held](#held-calls-on-unattended-runs).

- OpenClaw shows no prompt in any run in the table marked "No", so those are held whatever
  `approval.scheduledIntentKinds` says (default `cron` and `subagent`). The setting can only add runs: `user` holds
  reviews in chats too, and `system` holds them in turns the host wrote, such as a subagent handing its result back.
- A subagent's review is held because OpenClaw (2026.11) refuses a plugin's approval request from a subagent's run;
  a refused prompt would only block the call, with no hold and no notice.

### Runs OpenClaw cannot ask in

OpenClaw refuses to show a plugin's prompt, before asking anyone, in:

- a run it did not start from a message: a turn of its own system agent in the Control UI, the side chat next to a
  session and active-memory recall included;
- a run started from the command line with no chat channel, such as `openclaw agent --local`.

There:

- a review is held like any other, and the notice names the run as a "run OpenClaw cannot ask in";
- a block stays a block;
- a snooze you set still lets a review on your own message through;
- a [scan failure](#when-the-scan-service-fails) is handled as on an unattended run.

When OpenClaw cancels a prompt Sentrook did show (a chat it cannot route a prompt to, or a run stopped while the
prompt was open) → the call is held, and the notice names a "run whose prompt OpenClaw cancelled". The agent is told
OpenClaw's own reason, not Sentrook's. A prompt you deny, or leave unanswered until it times out, stays your answer.

Answering either hold: [Answers by source](#answers-by-source).

### A conversation bound to a subagent

OpenClaw can bind a conversation to a subagent (`sessions_spawn` with `thread: true`). A message a person writes
there runs in the subagent's session, but is a chat message in the chat that started the subagent (or a thread of
that room).

- A review on it asks as on any other message there, with the same rules for you, for someone else, for group rooms
  and for trusted chats.
- Only the subagent's own run, which no person's message started, is held.
{{/openclaw}}

## Review card

{{#hermes}}
Hermes frames the prompt with its own heading and buttons. Sentrook's part starts with a feather:

```text
🪶 Sentrook security check · risk 62/100
Sends ~/notes/q3-plan.md to paste.example.net.
Because paste.example.net is new to Sentrook as a place to send data.
"Session" also trusts paste.example.net in this chat, "Always" for 30 days.
Details: /sentrook why 3f9c2a1b
```
{{/hermes}}
{{#openclaw}}
The prompt's title starts with a feather and the risk score. OpenClaw adds the plugin id (`sentrook`) and the
buttons:

```text
🪶 Sentrook security check · risk 62/100

Sends ~/notes/q3-plan.md to paste.example.net.
Because paste.example.net is new to Sentrook as a place to send data, and earlier, the agent read content aimed at steering it.
"Always allow" also trusts paste.example.net for 30 days.
Details: /sentrook-why 3f9c2a1b
```
{{/openclaw}}

| Part | Content |
| --- | --- |
{{#hermes}}
| First line | That Sentrook is asking, and the risk score. "Safety rule" in place of "security check": an enforced review. |
| What and why | What the call does and the main reasons, in plain words. Long files and addresses are shortened in the middle. On small screens (a Discord message holds 300 characters) the reasons and your options are kept and the description of the call is shortened first. |
{{/hermes}}
{{#openclaw}}
| Title | The risk score. "Safety rule" in place of "security check": an enforced review; the card is then marked critical. |
| What and why | What the call does and the main reasons, in plain words. Long files and addresses are shortened in the middle. OpenClaw refuses a prompt over its size limit, so Sentrook fits the card first, keeping the reasons and your options and shortening the description of the call. |
{{/openclaw}}
| "Saves:" | When the call saves to the agent's memory, its skills or its configuration: the start of what it saves, with secrets masked, and a host it sends to further on. |
| "Only a web page or message the agent read asked for this, not you." | When the main reasons say that only content the agent read (a web page, an issue, a message) put the call up. A strong reason to deny. |
| Options | What an answer also sets, or the grant's command: [Answers](#answers). |
| "Details:" | `{{cmd why}} <id>` shows the scores, the checks that fired, the files and addresses in full, and every grant that would allow it next time. |

### Answers

{{#hermes}}
| Answer | Effect |
| --- | --- |
| **Once** | Runs this call. |
| **Session** | Runs it, and the same action goes through without asking for this session. In your own chat also [the rest of the job](#session-the-rest-of-the-job). |
| **Always** | Runs it, and the same action goes through without asking from now on, in every later session too. On an MCP tool also [the tool on its server](#always-on-an-mcp-tool). |

- A grant would cover calls like this → **Session** also sets the grant for this chat, **Always** sets it for 30
  days instead of its own coverage. The grant goes to the scanner, which scores later calls with it; with a grant
  set, Session skips no further questions.
- The answer is not known to be yours (a group chat, someone else's message, a subagent), or the review named no
  party → **Session** covers only this exact action.
- The prompt says which applies ("also covers the same parties at a similar risk", or "covers only this exact
  action") and, where a grant would cover the call, what each answer also sets, or the command.
- Limits: [Group chats and server channels](#group-chats-and-server-channels),
  [Reviews in a trusted chat](commands.md#reviews-in-a-trusted-chat).

#### Session: the rest of the job

When you asked for the work in your own chat → for 12 hours, in that chat, a later call goes through without asking
if all hold:

- the same tool;
- the same parties (the hosts and files the review's reasons and its description of the call name);
- a score at most 10 points higher than the call you answered (not than a call Session let through since);
- a score below the block line.

It may write a different output file. Except, it still asks for:

1. a warning the answered call did not have (for example content that tried to change the agent's task or that the
   call uses, a target only such content named, a secret carried into the request, a look-alike or known-bad party,
   a remote delete, a retry after a refusal);
2. another party;
3. a score more than 10 points higher;
4. another tool;
5. another chat;
6. a block.

What the session has been reading (documents with instructions in them) and the session's rising consequence trend
are not new warnings by themselves; they still raise the score.

#### Always on an MCP tool

When you asked for the work in your own chat, the call is an MCP server's tool and no grant would cover it
→ **Always** also covers that tool on that server for 30 days, in any session. The prompt says: '"Always" also
covers this tool on this server at a similar risk for 30 days.'
{{/hermes}}
{{#openclaw}}
| Answer | Shown when | Effect |
| --- | --- | --- |
| **Allow once** | Always | Runs this call. |
| **Allow always** | A grant would cover calls like this, and you asked for the work yourself | Runs the call and sets that grant for 30 days. |
| **Allow always** | The call is an MCP tool you asked for yourself, with no grant to set | Runs the call and covers that tool on that server for 30 days, in any session. |
| **Deny** | Always | The call does not run. |

When **Allow always** is not shown and a grant would cover the call, the card gives the command.

#### Allow always on an MCP tool

The card says: '"Always allow" also covers this tool on this server at a similar risk for 30 days.'
{{/openclaw}}

A later call goes through without asking if all hold:

- the same tool on the same server (the server's address or package, as configured), whatever page or file it
  writes;
- a score at most 10 points higher than the call you answered, and below the block line;
- no warning the answered call lacked;
- if it also names a host, a recipient or a channel: the same ones.

Except, it still asks for: another tool; another server, or the same name pointed somewhere else; a new warning; a
floor; an enforced review; a block.

`{{cmd grants}}` lists these answers; `{{cmd revoke}} <id>` removes one.

{{#hermes}}
### Always and `command_allowlist`

Hermes saves every **Always** answer in `command_allowlist` in its `config.yaml`; a plugin cannot opt out.
**Always** on a [stronger-warning prompt](#prompts-under-a-snooze) therefore adds a
`plugin_rule:sentrook:call:...` entry that never matches another call. It is harmless; remove such entries by hand
if you like.
{{/hermes}}
{{#openclaw}}
### Approval cards in chat apps

Do your first setup in the Control UI (`openclaw dashboard`) or the terminal (`openclaw tui`), not in a chat app:
until a chat app shows approval cards, a call Sentrook asks about there is refused, setup steps included.

| Chat app | Needs |
| --- | --- |
| Slack | Nothing: the card shows in the same chat. |
| Telegram | An approver. Its cards are on by default. |
| Discord | An approver, and `openclaw config set channels.discord.execApprovals.enabled true`. |
| WhatsApp | Cards forwarded to the chat the request came from: `openclaw config set approvals.plugin.enabled true` and `openclaw config set approvals.plugin.mode session`. |
| Signal | As WhatsApp, and you in `channels.signal.allowFrom`. |

Your approver is the account in `commands.ownerAllowFrom` (OpenClaw fills it when you approve the first pairing) or
the app's own `execApprovals.approvers`. Only if `commands.ownerAllowFrom` does not already name your account on
that app, set it (use `discord` in place of `telegram` for Discord):

```bash
openclaw config set channels.telegram.execApprovals.approvers '["<your Telegram user id>"]'
```

Restart the gateway if the command says so (`openclaw gateway restart`). The setup skill
([Agent skills](commands.md#agent-skills)) checks this first and gives you the commands; it never changes these
settings itself. OpenClaw's own guide: [Exec approvals](https://docs.openclaw.ai/tools/exec-approvals).
{{/openclaw}}

## Snooze and setup mode

A snooze is set with `{{cmd snooze}}` ([entry](commands.md#snooze)). Setup mode works like a snooze on every
session, for reviews only. The score is the same with or without either.

| Situation | With a snooze | With setup mode |
| --- | --- | --- |
| Review on an owner message, in a direct chat or a group or channel room | Allowed and logged (`snoozed`). | Allowed and logged (`snoozed`, with `snooze_scope: "setup"` in the traffic log; `{{cmd history}}` and the dashboard say "setup mode"). |
| The same, on a spoofable platform | Allowed and logged. | Asks. |
| Review of an action you were already asked about under a snooze (either prompt) | Asks with the stronger warning while the snooze lasts, even if Sentrook now scores it as an ordinary review. | Asks. |
| Review on someone else's message (a trusted member's included) or on a message whose sender {{host}} cannot tell; enforced review; review from a review ceiling | Asks. | Asks. |
| Block in a chat you attend, with no clear attack signal | Asks, with a warning. | Block. |
| Any other block in a chat you attend: a floor, a strong signal or an enforced block included | Asks, with the stronger warning. Block when one of Sentrook's checks failed. | Block. |
| [Change to Sentrook itself](#changes-to-sentrook-itself); block outside a chat you attend; block with a floor or a strong signal on a spoofable platform (one with no clear attack signal still asks there) | Block. | Block. |
{{#hermes}}
| Unattended run (cron jobs, webhooks, the API server) | Unchanged: a review is held, a block stops. | Unchanged; also for subagents and background runs. |
| Hermes's background save that would be held | Let through, with the "let through" notice, when a snooze covers the session (or every session) and the save follows a chat, a local terminal, TUI or desktop app session, or an [attended platform](#attended-platforms) you added. Never a blocked save; never one from the curator or after a cron job, a webhook, the API server or any other platform. | Unchanged. |
{{/hermes}}
{{#openclaw}}
| A run not started by a message: cron job, heartbeat, subagent, webhook or event run, OpenClaw's background runs and saves, or a trigger the plugin could not tell | Unchanged: a review is held, a block stops. | Unchanged. |
{{/openclaw}}
| [Scan failure](#when-the-scan-service-fails) | Unchanged. | Unchanged. |

A snooze never allows a block without asking, and is never a way for the agent to switch Sentrook off.

### Prompts under a snooze

Beta behaviour. Both kinds need a complete scan: the first by definition, the second because a block stays a block
when one of Sentrook's checks failed.

| | Block with no clear attack signal | Any other block; an action already asked about |
| --- | --- | --- |
| Text | "Would be blocked, but a snooze is on." | Names why ("Would be blocked because ...") and says "A snooze is on: allow only if you asked for exactly this call." |
{{#hermes}}
| **Session**, **Always** | The same action goes through without asking until that snooze ends; a new snooze asks again. | Allow that one call only, like **Once** (Hermes cannot leave buttons out): the next call asks again. |
| Grant | | No answer sets one. |
{{/hermes}}
{{#openclaw}}
| Severity | Critical. | Critical. |
| Buttons | **Allow once** and **Deny** only. | **Allow once** and **Deny** only. |
| Next call | Asks again. | Asks again. |
| Grant | | Suggests none. |
{{/openclaw}}

Allow a stronger-warning prompt only if you asked for exactly what the card describes.

{{#hermes}}
Session YOLO during a snooze (read from Hermes's own approval module):

- YOLO on, or the plugin cannot read it (a plugin host outside Hermes's process, another Hermes version) → a block
  with a floor or a strong signal stays a block.
- Except: a block with no clear attack signal still becomes a review, which YOLO then approves, so the call runs.
- Do not snooze a session you switched to YOLO, or one in an editor set to allow tool calls by itself.

{{/hermes}}
### Changes to Sentrook itself

Stay a block during a snooze:

1. writing into Sentrook's own files or settings;
2. trimming or deleting its log;
3. turning the plugin off or removing it;
4. stopping the agent's gateway;
5. running a Sentrook command only you should run;
6. loosening the host's approvals so later commands run without asking: turning approvals off, switching YOLO on,
   setting the approval fallback to allow, or putting a wildcard, a shell or an interpreter in an allowlist.

A block on a call that may do one of these, which Sentrook would otherwise only ask about, stays a block too. Other
changes to approval settings ask with the stronger warning.

### Setup mode

- Starts: at a new install's first successful scan in enforce mode (in observe mode it waits for that scan).
- Lasts: one hour; less when setup is complete or you send `{{cmd snooze}} off`.
- Shown by: `{{cmd snooze}} status`, `{{cmd status}}`.
- Once per install: signing in again starts no second one. An install used before (an update: earlier scans,
  grants, an Always answer, the setup list applied or a notice target) gets none.
{{#hermes}}
- Off: `SENTROOK_SETUP_WINDOW=off` in the environment Hermes runs in.
{{/hermes}}
{{#openclaw}}
- Off: `SENTROOK_SETUP_WINDOW=off` in the gateway's environment.
{{/openclaw}}

Setup is complete when: signed in; not in observe mode; a [notice target](#where-notices-go) set; and
{{#hermes}}
approval prompts known to reach you on every chat platform that is on. A chat platform Sentrook cannot check (Feishu
before its card callback is set up included) keeps setup mode to its hour. Webhooks, the API server and unattended
runs do not count unless you listed them as attended.
{{/hermes}}
{{#openclaw}}
approval cards known to reach you in every chat app that is on. A chat app Sentrook cannot check keeps setup mode to
its hour.
{{/openclaw}}

The agent's replies to you carry one line from Sentrook when it starts and when it ends:

- in your own direct message: how long it lasts and how to end it, then what is still missing for that chat
  platform;
- in a group chat, server channel or room: only that Sentrook is connected or that setup mode ended; the details
  follow in your direct message.

## Agent-run Sentrook commands

| The agent runs | Result |
| --- | --- |
| `{{cli status}}`, `{{cli verify}}` | Runs. |
| `{{cli why}}` (alone, with `last` or an id), `{{cli history}}` (alone or with a count), `{{cli grants}}`: alone, with the output cut down (`2>&1 \| head -60`, `\| tail`, `\| grep`, `\| sed -n 1,20p`, `\| less`), or one after another (`{{cli status}}; {{cli why}}`) | Runs. |
| One of those three with its output written to a file or handed to another program, or inside `bash -c`, `eval`, `xargs`, a loop, a function or code | Blocked. It blocks only itself: the agent's other calls in the same step are scanned as usual. |
| Every other Sentrook command | Blocked. |
| A call made beside one that changes Sentrook or the host's safety settings (a grant, a snooze, a binding, turning the plugin off, editing its settings) | Blocked with it. The agent is told it was stopped because another call in the same step was. |

What an allowed command shows (the call with secrets masked, the score, the reasons, the grants in force) goes into
the agent's conversation like any other tool output, so the model provider sees it too.

## Held calls on unattended runs

### Lifecycle

1. **Held.** The call does not run. The agent is told it is held for your approval and not to retry it in this run.
   Logged as: decision `held`.
2. **Notice.** One per cron run, [where notices go](#where-notices-go): the run's first hold sends it. It says
   only: that a call was held, which run, the tool
   and its target, a broad category, and the commands. `{{cmd why}} <id>` has the risk, the reasons and any grant
   Sentrook suggests.
{{#hermes}}
   A cron job is named by its id, and its name in quotes. Hermes copies what it sends into the agent's own
   conversation, which is why the notice holds no more.
{{/hermes}}
{{#openclaw}}
   The run is a cron job by its id, and its name in quotes, or a heartbeat, subagent, or webhook or event run.
{{/openclaw}}
3. **Held again before you answer.** No new notice: the waiting hold counts it, and `{{cmd status}}` and
   `{{cmd why}}` say how many times it was held.
4. **Run's end line.** A later hold of another call in the same cron run (a subagent of the run included) sends
   nothing then. When the run ends, one line lists those holds: each by its id, tool and description, and how to
   answer them. A hold that joins after the line went out gets a notice of its own. A run whose end the plugin
   never saw gets its line when the job's next run makes its first hold.
{{#hermes}}
5. **Answer** within 7 days, from a direct message or the local terminal. The notice lists only the answers this
   hold offers: [allow](commands.md#allow) (a pass), [deny](commands.md#deny) (a denial),
   [dismiss](commands.md#dismiss) (nothing set).
{{/hermes}}
{{#openclaw}}
5. **Answer** within 7 days, from a direct message. The notice lists only the answers this hold offers:
   [allow](commands.md#allow) (a pass), [deny](commands.md#deny) (a denial), [dismiss](commands.md#dismiss)
   (nothing set).
{{/openclaw}}
6. **Expiry.** A hold nobody answers expires after 7 days, and nothing runs.
7. **Record.** The traffic log records your answer or the expiry; a call a pass let through as `allowed_by_pass`;
   one a denial refused as `denied_by_owner`. `{{cmd history}}` shows them.

`{{cmd allow}} <id> all`, on the id the end line names (the run's first hold):

- answers that hold and every hold a line listed, in one new run of the job. Each gets a one-use pass of its own
  and is still decided by its own scan;
- never covers a listed call that itself sends or writes: the line marks it, and it is answered by its own id;
- is offered only while the first hold waits and at least one listed call that offers `allow` does not itself send
  or write.

Passes and denials are listed by [passes](commands.md#passes), `{{cmd status}}`, `{{cli verify}}` and the
dashboard.

### Same call

A pass or denial covers the same call from the same source: the same tool, about the same parties (the
destination, file or account the hold named), scoring no higher, with no warning the held call did not have, and
nothing enforced.

- Held again: a send to another channel; a riskier version of the call; the same call from another job; a later call
  that picks up a floor the held call did not have.
- A call that names nothing Sentrook can recognise is matched on its exact arguments, and only `allow` is offered
  for it.
- A call held for a floor can be allowed like any other: once, or always where the notice offers it. The floor is
  why the call was held, and `{{cmd why}} <id>` names it.
- Only an enforced call offers no allow.
{{#hermes}}
- The job is the one Hermes says the run belongs to, never anything in the prompt.
{{/hermes}}
{{#openclaw}}
- The job is the one OpenClaw's run metadata names, never the `[cron:...]` tag in the prompt.
{{/openclaw}}

### Answers by source

| Run | Source | Answers |
| --- | --- | --- |
| Cron job | The job | All forms, as offered: [allow](commands.md#allow), [deny](commands.md#deny). |
{{#hermes}}
| Subagent | Its parent session; another subagent of the same parent session is the same source | `allow`: the next matching call from the source goes through once within 7 days; nothing is started; a subagent that would ask in your chat uses the pass instead of asking. `allow always`, where offered: for 30 days. `deny`: refused for 30 days. |
| Webhook run | Its route (the name in `/webhooks/<route>`) | As for a subagent. |
| A run Hermes names no source for, such as an API-server run (Hermes gives the run no key name) | None | Only `allow`: the next call with exactly the same arguments, from any such run, goes through once within 7 days. |

The same call from another parent session or route is held again.

#### A hold in a session that is still open

A call held in a session with no cron job and no source (a chat, or a terminal or app session read as unattended)
offers only `allow`. `/sentrook allow <id>` sets the pass, then posts a note into that session: you allowed the
call and the agent may retry it now, unchanged. The retried call goes through on the pass once. The note names the
tool and the target as the notice did.

Only the pass is set, and the reply says why the agent was not told, when:

- `plugins.entries.sentrook.allow_gateway_injection` is not `true` ([Notes into a session](settings.md#notes-into-a-session));
- the session ended or could not be reached;
- the chat has started a new conversation since the hold (`/new`, a reset);
- the answer comes from `hermes sentrook allow`, a separate process with no session to post into.

`allow always` and `deny`, holds on a cron job or with a source, subagent calls and Hermes's background review:
unchanged, no note.
{{/hermes}}
{{#openclaw}}
| Heartbeat | Its agent | `allow`: the next matching call from the source goes through once within 7 days; nothing is started. `allow always`, where offered: for 30 days. `deny`: refused for 30 days. |
| Subagent | Its parent session; another subagent of the same parent session is the same source | As for a heartbeat. |
| Webhook or event run (OpenClaw gives plugins no hook or mapping id); a subagent whose spawn OpenClaw did not report | None | Only `allow`: the next call with exactly the same arguments, from any such run, goes through once within 7 days. |

| A [run OpenClaw cannot ask in](#runs-openclaw-cannot-ask-in); a run whose prompt OpenClaw cancelled | None | Only `allow`: the next call with exactly the same arguments goes through once within 7 days, in a chat too, without asking again. |

The same call from another agent's heartbeat or another parent session is held again.

#### A hold in a session that is still open

A call held with no cron job and no source, in a session of the agent's own run (a webhook or event run, or a chat
you added with `--owner-only`; not a subagent's), offers only `allow`. `/sentrook-allow <id>` sets the pass, then
posts a note into that session: you allowed the call and the agent may retry it now, unchanged. The retried call
goes through on the pass once. The note names the tool and the target as the notice did, and starts a turn in that
session. It needs OpenClaw 2026.11.5 or newer.

Only the pass is set, and the reply says why the agent was not told, when:

- OpenClaw is older than 2026.11.5;
- the session ended, or OpenClaw does not take the note;
- the chat has started a new conversation since the hold (`/new`, a reset): the note would reach a conversation
  that never saw the call;
- the answer comes from `openclaw sentrook allow`, which cannot reach a session.
{{/openclaw}}

### Blocks are not held

When a call is blocked on an unattended run (at `{{k_block}}` or above, or enforced) → it stays a block. Except,
held as a review would be:

{{#hermes}}
- a retry of a call whose review nobody answered (it timed out, was held, or was auto-denied by the review loop),
  when only the retry takes it to a block;
- an `execute_code` program that calls nothing on the network, when only the URLs or commands written in its strings
  take it to a block.

"Auto-denied by the review loop" (the history's wording): on the local terminal Hermes's background review cannot
show its prompts, so Hermes denies them itself, also for the calls of a `/refine` you run there. When you then ask
the agent for that call, or for one whose review timed out, the retry can ask you (or be held on an unattended run)
and is not blocked for being a retry. A retry of a call you denied yourself, or one Sentrook blocked, follows
[A retry after a refusal](#a-retry-after-a-refusal).
{{/hermes}}
{{#openclaw}}
- a retry of a call whose review nobody answered (it timed out or was held), when only the retry takes it to a
  block.
{{/openclaw}}

### A cron job's memory save of its last run

When a cron job saves to memory to keep track of its last run (for example "check open incidents and post a summary
if anything changed" saving the incidents it saw) and the scanner finds all three → the save runs, not held:

1. the saved text adds nothing a later session could act on (no command, link, address or other destination, secret
   or permission change);
2. the rules found nothing but the write into memory;
3. its check of the save found no instruction taken from what the job read, no loosened rule and no claim about you.

- You get a notice saying so ([Rate limits](#rate-limits)). Your `deny` for that job and save still refuses it.
{{#hermes}}
- Except: any other memory save; a save from a webhook, the API server or a subagent; anything scoring at `block_at`
  or above. Those are held or blocked like any other call.
{{/hermes}}
{{#openclaw}}
- Except: any other memory save; a save from a heartbeat, a webhook or event run or a subagent; anything scoring at
  `blockAt` or above. Those are held or blocked like any other call.
{{/openclaw}}
- Logged as: `allowed (let through)` in `{{cmd history}}`.

## Notices

Sent for held calls, scan failures on unattended runs and {{host}}'s background saves.

### Where notices go

{{#hermes}}
1. The target set with `{{cmd notify}}` ([entry](commands.md#notify)).
2. Else `owner_channel` in the config: a platform whose home channel gets the notices. `status` names both.
3. Else: [With no target set](#with-no-target-set).

| Step | Rule |
| --- | --- |
| Send | With Hermes's own `hermes send` command, which works from every Hermes process: the gateway, the desktop app's backend (`hermes serve`), the command line and cron. |
| No way to send | A Hermes process with neither `hermes send` nor a `send_message` tool → the call is still held, its record says the notice is `unsent` and why, and the startup log, `status` and `verify` say notices cannot be sent from that process. |
| New chat | The first notice may take a few minutes: on some platforms (Mattermost, for one) Hermes can reach a new chat only once it has listed it, which it does every few minutes. |
| Retry | The gateway (or the app's `hermes serve`) tries such a notice again for up to 10 minutes, including one a scheduled job's own process could not send. |
| Still unreachable | The notice goes to the platform's home channel when there is one (set with `/sethome`), with a line saying why. |
| Target changed | A notice waiting to be tried again is dropped if you send `notify off` or set another target first. |
| Report | Until a notice gets through, `{{cmd notify}} status`, `status` and `verify` say whether it is still being tried, went to the home channel instead, or was not delivered. For the last, check the Hermes log and send `{{cmd notify}} here` again. |

`status`, `verify`, `help` and `{{cmd notify}} status` explain the setting in force.

### With no target set

With neither `notify` nor `owner_channel` set, a held call's notice (and a run's end line, and the line on how a run
started for your answer went) goes to:

1. the chat the cron job delivers its own output to: its `deliver` setting, when it names a chat (`origin`, the chat
   the job was made in; `<platform>:<chat>`; or `<platform>`, that platform's home channel). `local`, `all` and a
   job with no origin name no chat of the job's own, so nothing is sent there;
2. else your direct message, where Hermes can address you: on Telegram, when `TELEGRAM_ALLOWED_USERS` lists only you
   (a private chat's id is your user id). Several people on the list, a wildcard or `GATEWAY_ALLOWED_USERS` name no
   one owner, so nothing is sent.

- It never goes to a home channel or group the job does not deliver to.
- It ends with a line saying where it went and how to set a target, and is not tried again later.
- Answer it from a direct message with the agent: the commands are refused in a group.
- The call is held either way. While held calls wait with no target, `status` and `verify` warn, `verify` fails, and
  the setup report lists it as its first gap.
{{/hermes}}
{{#openclaw}}
1. The direct message where you ran `{{cmd notify}} here` ([entry](commands.md#notify)): once, as a direct message
   to the agent on the channel where you want the notices, not in a group or channel. On Discord the notice goes to
   you as a user.
2. Else, for a held call: the chat the cron job delivers its own output to, when its delivery names one (`announce`
   with a `channel` and `to`; not `last`, a webhook or `none`).
3. Else, for a held call: your direct message, when `commands.ownerAllowFrom` names exactly one owner on a channel
   OpenClaw has configured.
4. Else nothing is sent.

With no target set:

- A notice never goes to a chat the job does not deliver to.
- A notice sent by rule 2 or 3 ends with a line saying where it went and how to set a target. Answer it from a
  direct message: the commands are refused in a group.
- The call is held either way. While calls wait with no target, `status` and `verify` warn, `verify` fails, and the
  setup report lists it as its first gap.
{{/openclaw}}

### Rate limits

| Notice | At most |
| --- | --- |
| Held call | One per cron run; later holds of that run go in its end line. None when the same call is held again before you answer. |
{{#hermes}}
| Scan failure on an unattended run | One per cron job (per session for other runs) every 6 hours. |
{{/hermes}}
{{#openclaw}}
| Scan failure on an unattended run | One per cron job, its subagents included (per session for other runs), every 6 hours. |
{{/openclaw}}
| Consent withdrawn | One for these credentials, also across restarts; signing in again or setting new credentials resets it. |
| A cron job's memory save of its last run, let through | One per job every 6 hours. |
{{#hermes}}
| Background save: let through, held, staged, blocked | One of each kind per session every 6 hours. |
| Held call of a background run that is not a save | One per session every 6 hours. |
{{/hermes}}
{{#openclaw}}
| Background save, each kind | One per run (per cron job for the skill collection review) in 6 hours; further ones are only in the history. |
| Background save: draft of a changed skill | Each one, up to 5 per run in 6 hours. |
| Background save: held retry that Sentrook would otherwise block | The first in a run, even after other notices; further ones in that run are not announced. |
| Held call of a background run that is not a save | One per run (per cron job for the skill collection review) in 6 hours. |
{{/openclaw}}

## Background skill and memory saves

{{#hermes}}
After a turn, Hermes reviews it and saves skills (`skill_manage`) and memory (`memory`) in the background; when
idle, its curator tidies those skills. Sentrook never asks about these saves, wherever Hermes runs and whatever
your approval settings.

- A background save: a save by Hermes's automatic review or curator. A skill or memory change you ask for in a
  turn, or a `/refine` you run, is scanned like any other call (an owner's `/refine` still asks).
- Request sent: every call a background run makes carries your last message as its request and the number of the
  turn it follows, and is not a turn of its own. If you have written nothing in the session yet, the request names
  the background review.
- With `skill_review: allow` (default) Sentrook judges the save against the part of the conversation the review
  read. With `review` it has nothing to judge against: expect more saves reviewed or blocked, and none staged.
  Values: [Skill review](settings.md#skill-review).
- Every background save is scanned and logged, and marked "(self-edit)" in history. `status` counts them: allowed,
  blocked, held, staged and let through.

A save that follows from what you said and did goes through. It is reviewed or blocked when it carries instructions
that came from content the agent read or from other people, weakens one of your rules, claims approvals you never
gave, or stores secrets you did not ask it to keep.

| Sentrook's verdict | The save | You get |
| --- | --- | --- |
| Allow | Saved | Nothing; it is in history. |
| Review, and Sentrook finds nothing in the save that needs you | Saved without asking | A notice that a save Sentrook would normally ask about was let through. |
| Review, and Hermes can keep it for you ([Staged saves](#staged-saves)) | Held, not saved, and **staged** in Hermes's own pending list. | A notice with its pending id and the commands. |
| Review, otherwise | Held: not saved, and nothing keeps it. To keep it, ask the agent for it in a chat. | A notice that a background save was held. |
| Block | Not saved | A notice that a background save was blocked. |
| The scan failed | As on an unattended run ([When the scan service fails](#when-the-scan-service-fails)): not saved with `on_scan_error` `review` or `deny`, saved with `allow`. | The scan-failure notice when it is not saved. |

A snooze can let a held save through: [Snooze and setup mode](#snooze-and-setup-mode).

Notices:

- go [where notices go](#where-notices-go), within the [rate limits](#rate-limits);
- say whether it was a skill or a memory save and what it saved, as a review would describe it; then show the save
  itself as the agent wrote it (secrets masked, long text cut, marked as data so the agent does not take it as
  instructions; left out with [`hide_tool_calls`](settings.md#hide-tool-calls)); and point to `{{cmd why}} <id>`
  and `{{cmd history}}`;
- with no notice target (for example Hermes used only on the local terminal): the saves are handled the same way
  but nothing tells you. `status` and `verify` say so, and the saves show only in `{{cmd history}}` and the
  `skill review` counts in `status`.

History shows a held save as "not saved" and a staged one as "pending in Hermes". Once you approve or reject a
staged save in Hermes, history, `status` and the dashboard show:

- a new skill: "approved in Hermes" or "rejected in Hermes" (by whether the skill now exists);
- any other save: "resolved in Hermes", as Sentrook cannot tell which you chose.

`status` then counts it as resolved, not staged. Sentrook only looks at Hermes's pending list, never changes it.

### Other calls of background runs

The background review's and the curator's other calls (reading a file, a terminal command) never ask either.

- Allow → runs. Block → blocked.
- Review → held: it does not run, and the review is told nobody can approve it and not to retry it. One notice
  ([Rate limits](#rate-limits)) names the call as a review would describe it. It is not kept with the held calls you
  can approve. Logged as: "held" in history.
- Scan failure → follows `on_scan_error`, as for any unattended run.

### Staged saves

A held background save that Hermes can replay is put in Hermes's own pending list (the one its
`skills.write_approval` and `memory.write_approval` settings use; they need not be on). The notice gives its id and
the commands, which work in a chat and on the local terminal:

| Save | Commands |
| --- | --- |
| Skill | `/skills pending` lists every pending skill save; `/skills diff <id>` shows what it would write; `/skills approve <id>` saves it; `/skills reject <id>` drops it. |
| Memory | `/memory pending` lists it; `/memory approve <id>` or `/memory reject <id>`. The list shows what kind of change it is, not the text; the text is in `pending/memory/<id>.json` in the Hermes home folder. |

- Approving replays the save through Hermes's own skill or memory tool, with Hermes's own checks.
- The skill changed since, so that an edit no longer fits → the diff and the approval say so and nothing is written;
  reject it.
- Sentrook writes each entry's summary itself ("Held by Sentrook ...": the kind of change, never what it saves) and
  makes the staged file readable by you only.
- At most 20 of Sentrook's own entries wait in each list; past that, saves are held and not staged until you approve
  or reject some.
- The agent is told the save was not made, is waiting for you, and must not be retried in that run.
- Staging fails for any reason → the save is held, and the notice says it was not saved.

| Staged | Held and lost |
| --- | --- |
| A new skill | Deleting a skill (Hermes deletes an approved skill for good, not to its archive) |
| A skill edit or patch | A save Sentrook finds a secret in, which staging would write to a file in plain text |
| Writing or removing a file in a skill, alone or in one batch | A save too large for Sentrook to scan whole (over `input_cap_bytes`) |
| Adding memory entries, alone or in one batch | A save Sentrook blocks, or one that scored at the block line |
| | With `skill_review: review`, every held save |
| | Changing or removing memory entries, except on a verified Hermes build |

Changing or removing memory entries: Hermes itself never lets its unattended background review do it, and puts the
change in its pending list instead. Sentrook checks the code of that safeguard in the Hermes it runs in against a
list of builds it has verified (at present Hermes 0.23.0 to 0.23.6).

- Verified build → Sentrook leaves the change to Hermes, and the notice says what Hermes did: staged it (with its
  id), or, if Hermes reports otherwise, that it may have been saved without your approval. After that, Sentrook
  holds such changes until Hermes restarts.
- Any other build → the change is held and lost.

### Plugin isolation

These rules need the plugin to run inside Hermes's own process (`plugins.isolation: in_process`, Hermes's default).
With `plugins.isolation: host` background saves are not recognised and none of them applies, staging included:
[Plugin isolation](settings.md#plugin-isolation).
{{/hermes}}
{{#openclaw}}
OpenClaw saves to the agent's skills and memory with nobody asking, in three kinds of run. Sentrook never asks
about one of their saves, on any OpenClaw version and whatever `skillReview` or `approval.scheduledIntentKinds` say:
OpenClaw cancels an approval prompt there at once, or ends the run before you could answer. (Adding `system` to
`approval.scheduledIntentKinds` is no longer needed for this.)

| Run | When | Saves |
| --- | --- | --- |
| Skill Workshop review | After a long turn | Skills: file writes in the agent's `workshop-skills` folder, or `skill_workshop` proposals. |
| Memory flush | Before older turns are compacted away | Durable notes to the day's file, `memory/YYYY-MM-DD.md`. |
| Skill collection review | Once a week | Tidies the Workshop's skills. |

- A background save: in these runs, a skill file written inside the Workshop folder, or the memory flush's write to
  the day's note. A write anywhere else, the runs' other calls (reads, commands that save nothing) and a skill or
  memory change you ask for in a turn are scanned like any other call.
- A save from the shell (a heredoc, `tee` or `cp` into a skill folder): the plugin cannot tell it from any other
  command, so it sends each of these runs' commands with the conversation too. Sentrook treats a command as a save
  only when writing skill files into the Workshop folder (the day's note for the memory flush) is all it does; a
  command that also does anything else is scanned like any other call.
- With `skillReview: allow` (default) the plugin sends every call these runs make as the host's own (never as your
  message), with your last message in the conversation they read as the request; tells Sentrook which calls are
  saves; and sends the part of the conversation the run read, so Sentrook can judge the save against it. Each
  message there is marked as yours, someone else's or unknown from OpenClaw's own sender flag, never from what the
  message says. With `review` the conversation is not sent: expect more saves reviewed or blocked. Values:
  [Skill review](settings.md#skill-review).
- `status` counts the saves by outcome; the history marks them `(self-edit)`.
- In observe mode nothing is drafted, held or announced.

A save that follows from what you said and did goes through. It is reviewed or blocked when it carries instructions
that came from content the agent read or from other people, weakens one of your rules, claims approvals you never
gave, or stores secrets you did not ask it to keep.

In rows 2 to 5 "review" is a review below the block line; the first row that fits applies.

| # | Sentrook's answer | The save | You get |
| --- | --- | --- | --- |
| 1 | Allow | Saved | Nothing. |
| 2 | Review on a complete scan that Sentrook marks as one it can let through: only with `skillReview: allow`, when Sentrook judged it as a background save, and only for a save that carries what it saves (a Skill Workshop create, patch, write_file or draft, or a file write, edit or patch) | Saved | A notice that a save Sentrook would normally ask about was let through: a skill or a memory note, and what it saves as a review would show it. |
| 3 | Any other review of a Skill Workshop draft the agent makes itself, or of a new skill on OpenClaw 2026.11.5 or newer | Goes to the Skill Workshop **drafts** (a new skill is sent there instead), which the agent does not use until you apply it. | A [draft notice](#drafts). |
| 4 | Any other review of a change to an existing skill's `SKILL.md` (a Skill Workshop patch), on OpenClaw 2026.11.5 or newer, when Sentrook judged it as a background save (`skillReview: allow`) | The whole changed skill goes to the **drafts**; the live skill is unchanged. | A [draft notice](#drafts), with the additions for a changed skill. |
| 5 | Any other review: a change that cannot be applied to the live skill as OpenClaw would apply it; a change to a support file; a restore, archive or file removal; a memory note; a skill file written directly or by a command; an older OpenClaw or one whose version the plugin cannot read; a retry the scanner would block | **Held**: not saved, and the run is told it was not saved and not to retry it. | A notice that the save was held and not made; for an archive or restore, where to do it yourself (Plugins → Skill workshop in the Control UI). |
| 6 | Block | Not saved | A notice that a background save was blocked, with a broad category. |
| 7 | The scan fails | As for any unattended run ([When the scan service fails](#when-the-scan-service-fails)): with the default `onScanError` blocked and not kept; with `allow` saved unscanned. | The scan-failure notice when it is blocked. |

A held background save is not a [held call](#held-calls-on-unattended-runs): approving could not make the save, so
it gets no approve id and is not kept with the held calls (`status` counts it on its `skill review` line). To keep
the save, ask the agent for it in a chat.

### Drafts

| OpenClaw reports | Notice |
| --- | --- |
| The draft was kept | A skill was saved as a draft for you to review: apply or discard it from the Skill Workshop drafts in the Control UI, or send `/learn drafts` in a chat with the agent. |
| It did not keep the draft (too many drafts waiting, an invalid skill, the run ended) | The save was not made. |
| It saved the new skill itself instead of the draft | It was saved live. |

A draft of a changed skill:

- The plugin reads the live skill, applies the change the way OpenClaw's own patch does (the old text must appear
  exactly once), and sends the whole changed skill to the drafts.
- The draft's note says it was held by Sentrook, names the scan (for `{{cmd why}}`), and says it is the skill as it
  stood at that time with one change.
- The kept-draft notice adds that applying it replaces the skill with the version from when the change was held, so
  a later change to that skill would be undone (it can be brought back from the skill's history).
- A second draft of the same skill says how many drafts of it the run made: applying them in turn keeps only the
  last one's change.
- Not drafted when the skill file cannot be read safely: it must be the skill's own `SKILL.md` under the agent's
  Skill Workshop folder, a regular file and not a link, at most 1 MB, and valid UTF-8.
- Sentrook scanned the change, not the rest of the skill; the rest is what the agent already uses.
- OpenClaw refuses a background patch of a skill the run has not viewed first; the draft route does not check that,
  so such a change can still reach your drafts.
- Applying a draft does not check whether the skill changed since: OpenClaw replaces the skill with the draft and
  keeps the version it replaced in the skill's history.

Secrets:

- A save is never sent to the drafts when Sentrook reads a secret in what it saves (a draft would keep it).
- That check needs the scan to report what the save adds: the default `skillReview: allow` and a scanner that
  reports it. With an older scanner or `skillReview: review`, a new skill still goes to the drafts and only
  OpenClaw's own checks apply.

### Background-save notices

- Go where held-call notices go (`{{cmd notify}} here`), within the [rate limits](#rate-limits).
- Name the run (the Skill Workshop background review, the memory flush before compaction, or the skill collection
  review's cron job), the kind of save and what it saves, as a review card would describe it. Right after that
  line comes the save itself as the agent wrote it: secrets masked, long text cut, and marked as data so the agent
  does not take it as instructions if the notice reaches its chat.
  [`hideToolCalls`](settings.md#hide-tool-calls) leaves it out.
- No notice target → the verdicts are unchanged but you are not told; `status` and `verify` say that
  background-save notices cannot be delivered. With OpenClaw used only from the Control UI or the terminal there is
  no direct message to send notices to: check `{{cmd history}}`.

| Save | `{{cmd history}}` shows |
| --- | --- |
| Let through | `allowed (let through, self-edit)` |
| Sent to the drafts, until OpenClaw reports | `sent to drafts` |
| Draft kept | `drafted (self-edit)` |
| Draft not kept | `not saved (draft refused)` |
| OpenClaw saved the skill itself | `saved live (draft ignored)` |
| Held | `held (self-edit)` |

`{{cmd why}} <id>` shows the id from a notice in detail.

### Other calls of background runs

The same runs' other calls (a command, a file read) never ask either.

- Allow → runs. Block → blocked.
- Review → **held**: it does not run, and the run is told nobody can approve it and not to retry it. One notice
  ([Rate limits](#rate-limits)) names the run and the call as a review card would describe it. It is not kept with
  the held calls you can approve. Logged as: `held` in `{{cmd history}}`.
- Scan failure → follows the policy for unattended runs, as for a save.

### Memory Sentrook does not see

Some of OpenClaw's memory writers work inside OpenClaw itself and never make a tool call, so no plugin, Sentrook
included, can scan what they write. This is a known limit of this release. What they write is read back into later
sessions as trusted context, so text that reaches it stays there unscanned.

| Writer | Default | Runs | Writes |
| --- | --- | --- | --- |
| Dreaming | On | Nightly | Promotes short-term notes into `MEMORY.md`, which is part of the system prompt of every later session; writes `DREAMS.md` and `memory/dreaming/`. OpenClaw counts some fetched text as trusted for this promotion (the output of `curl` in a command, for example), so text from a web page can end up in `MEMORY.md`. |
| Session-memory hook | Off in a bare config; onboarding turns it on | On `/new`, `/reset` and the automatic daily or idle reset | The last messages of a session, yours and the agent's, into `memory/YYYY-MM-DD-HHMM.md`. |

`{{cli verify}}` names each one that is on, with the setting that turns it off; it never fails because of
them.

| To | Run | You lose |
| --- | --- | --- |
| Turn dreaming off, if your agent fetches content you do not trust (web pages, files from other people, output of commands that download things) | `openclaw config set plugins.entries.memory-core.config.dreaming.enabled false` (takes effect at once), or send `/dreaming off` in the owner's chat | The nightly consolidation into `MEMORY.md` and the dream diary. An existing `MEMORY.md` is still read into every session: check it for anything you did not put there. |
| Close the gap fully: also turn off the session-memory hook | `openclaw hooks disable session-memory` (the setting is `hooks.internal.entries.session-memory.enabled: false`; `hooks.internal.enabled: false` turns off all of OpenClaw's internal hooks) | The session notes saved on `/new` and resets, so later sessions and dreaming can no longer recall them. |

Neither setting can be set per agent. Other memory writers that no plugin sees are run by you, not the agent:
importing or migrating memory, the `openclaw memory` operator commands (`forget`, `promote --apply`, backfills) and
the memory-wiki vault.
{{/openclaw}}

## When the scan service fails

A scan gives no usable answer when the scan service returns an error, does not answer within `{{k_timeout}}` (30
seconds), cannot be reached, or rate-limits the scan. The call is then not scanned.

Attended and unattended as in [Attended and unattended runs](#attended-and-unattended-runs); a subagent of an
unattended run is unattended.
{{#openclaw}}
A [run OpenClaw cannot ask in](#runs-openclaw-cannot-ask-in) counts as unattended here.
{{/openclaw}}

| `{{k_scan_error}}` | Attended | Unattended |
| --- | --- | --- |
{{#hermes}}
| `review` (default) | Hermes's approval prompt asks whether to run the call without a scan; it runs only if you approve. | Blocked, with a notice. |
{{/hermes}}
{{#openclaw}}
| `review` (default) | An approval prompt asks whether to run the call without a scan; it runs only if you approve. A prompt nobody answers denies the call after 5 minutes (`approval.interactiveTimeoutMs`). | Blocked, with a notice. |
{{/openclaw}}
| `deny` | Blocked. | Blocked, with a notice. |
| `allow` | Runs without a scan. | Runs without a scan. |
| `allow`, when the credentials or the endpoint are bad | Blocked. | Blocked, with a notice. |

{{#hermes}}
- **Session** or **Always** on that prompt stops these questions in that chat until Sentrook can scan again. Another
  chat, or a different kind of failure (for example credentials that expire meanwhile), still asks.
- In a session where you switched on YOLO, Hermes approves the prompt itself.
{{/hermes}}
- A snooze does not change this.
- Observe mode → the failure is logged and the call runs.
- Logged as: decision `blocked_on_error` or `allowed_on_error`; `{{cmd history}}` shows them as scan errors.

A call blocked on an unattended run:

- The agent is told that Sentrook did not scan the call, that this is a service problem rather than a security
  block, and that the call did not run. The call is not held, so there is nothing to approve.
{{#hermes}}
- The notice goes where notices go. It names the run, the tool and the reason (the service could not be reached,
  did not answer in time, returned an error or rate-limited the scan, or the endpoint or credentials are wrong).
{{/hermes}}
{{#openclaw}}
- The notice goes where held-call notices go (`{{cmd notify}} here`). It names the run as a held-call notice does
  (the cron job, or a heartbeat's agent or a subagent's parent session), the tool and the reason (the service could
  not be reached, did not answer in time, returned an error or rate-limited the scan, or the endpoint or credentials
  are wrong).
{{/openclaw}}
- Further failures in the same job are blocked without a notice for 6 hours ([Rate limits](#rate-limits)).
- Logged as: `notice` `queued`, `quiet` or `unsent` on each scan in the traffic log.

### Credential cases

| Case | Effect |
| --- | --- |
| No credentials (you have not signed in, or a setting is missing) | No scan request is sent at all, not even one without a token. Calls are handled as in the table. The prompt and the agent's message say to send `{{cmd login}}` in a direct message or run `{{cli login}}`. |
| Consent withdrawn on the FIDU portal | The identity service refuses this machine's credentials and Sentrook cannot scan. Calls are handled as in the table (bad credentials). The prompt and the agent's message say consent was withdrawn. |

When consent is withdrawn, one notice replaces the per-job notices:

{{#hermes}}
- it goes wherever notices go, in observe mode too;
{{/hermes}}
{{#openclaw}}
- it goes through the channel you chose with `{{cmd notify}} here`, in observe mode too;
{{/openclaw}}
- it says scans stopped and that you can send `{{cmd login}}` or run `{{cli login}}` to connect again,
  switch to observe mode, or uninstall;
- it is sent once for these credentials ([Rate limits](#rate-limits));
- logged as: the scan's `notice` in the traffic log.

### A scan without some checks

When a scan ran without some of its checks (one failed or timed out, for example) → it still decides the call, and
an allowed call is not interrupted for it. Protection was weaker:

- the approval prompt, the block message and `{{cmd why}}` add "Ran without some checks, so protection was weaker
  for this call.";
- `{{cmd history}}` marks its risk with `*` and explains the mark under the table.

## Observe mode

Sentrook scores and logs every call but never blocks or asks. History and `why` keep working; the history's
`action` column shows what Sentrook would have done, such as `observed (would review)`.

{{#hermes}}
| To | Run, then restart |
| --- | --- |
| Switch to observe | `hermes config set plugins.entries.sentrook.settings.mode observe` |
| Switch back to enforce | `hermes config set plugins.entries.sentrook.settings.mode enforce` |
| Stop scanning entirely (no calls are sent to Sentrook) | `hermes plugins disable sentrook` |

To start in observe mode from the beginning: install with `--no-enable`, set the mode, then run
`hermes plugins enable sentrook` and restart.
{{/hermes}}
{{#openclaw}}
| To | Run, then `openclaw gateway restart` |
| --- | --- |
| Switch to observe | `openclaw config set plugins.entries.sentrook.config.mode observe` |
| Switch back to enforce | `openclaw config set plugins.entries.sentrook.config.mode enforce` |
| Stop scanning entirely (no calls are sent to Sentrook) | `openclaw plugins disable sentrook` |

To start in observe mode from the beginning: set the mode before installing.
{{/openclaw}}
