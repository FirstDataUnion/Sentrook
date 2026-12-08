<!-- Generated from docs/src/behaviour.md by integrations/docs/pages.py. Edit the template, then render. -->

# How Sentrook decides: Sentrook for Hermes

What Sentrook does with each tool call on Hermes: reviews, blocks, held calls, notices, background saves and scan
failures. Command syntax is in [Commands](commands.md), settings in [Settings](settings.md).

## Terms

- **Owner message**: from a sender listed individually in `<PLATFORM>_ALLOWED_USERS` or `GATEWAY_ALLOWED_USERS` (in
  a direct message, group chat, server channel or thread), or typed in a local front end. Other members' messages,
  and the recent channel messages Hermes puts in front of yours (`[Recent channel messages]`, thread context), are
  someone else's: sent as content the agent read, not as your words.
- **Chat you attend**: an owner message on the main agent, in a direct message or a local front end (terminal, TUI,
  desktop app, editor over ACP). Not: a group or channel (your own messages included), a sender you did not list, a
  sub-agent, the background review, a run where [Hermes approves prompts by itself](#attended-and-unattended-runs).
- **Attended, unattended run**: whether a person can answer Hermes's approval prompt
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

## How enforce mode decides

Applied in this order:

| Step | When | Result |
| --- | --- | --- |
| 1 | Risk below 45 (`review_at`) | Allow. |
| 1 | Risk 45 or above | Review. |
| 1 | Risk 80 or above (`block_at`) | Block. |
| 2 | Review ceiling, attended run | A block becomes a review. A snooze never skips it. |
| 3 | Enforced review or block | Raises the decision, whatever the risk. |
| 4 | An earlier **Session** or **Always** [answer](#answers) covers the call | A review is allowed without asking. |
| 5 | Snooze or setup mode, review on an owner message | Allowed and logged. Limits: [Snooze and setup mode](#snooze-and-setup-mode). |
| 6 | Snooze (not setup mode), block in a chat you attend | Approval prompt with a warning. Limits: the same section. |
| 7 | A pass or denial covers the same call from the same source | Allowed (`allowed_by_pass`) or refused (`denied_by_owner`). |
| 8 | [Observe mode](#observe-mode) | Every call runs; the record keeps what Sentrook would have done. |

- Allow → the call runs. Review → Ask on an attended run ([Review card](#review-card)), Hold on an unattended one
  ([Held calls](#held-calls-on-unattended-runs)).
- Block → the call does not run. The agent is told it was a security block, given a broad category (for example "it
  reads or sends sensitive data"), and asked not to retry it or work around it unless you tell it to, and to check
  with you. It is not told which checks fired or the risk score; `hermes sentrook why last` shows those.
- Hermes's own background saves never ask:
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

- Set with `/sentrook attended` ([entry](commands.md#attended)) or `attended_platforms` in the plugin settings; both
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

## Review card

Hermes frames the prompt with its own heading and buttons. Sentrook's part starts with a feather:

```text
🪶 Sentrook security check · risk 62/100
Sends ~/notes/q3-plan.md to paste.example.net.
Because paste.example.net is new to Sentrook as a place to send data.
"Session" also trusts paste.example.net in this chat, "Always" for 30 days.
Details: /sentrook why 3f9c2a1b
```

| Part | Content |
| --- | --- |
| First line | That Sentrook is asking, and the risk score. "Safety rule" in place of "security check": an enforced review. |
| What and why | What the call does and the main reasons, in plain words. Long files and addresses are shortened in the middle. On small screens (a Discord message holds 300 characters) the reasons and your options are kept and the description of the call is shortened first. |
| "Saves:" | When the call saves to the agent's memory, its skills or its configuration: the start of what it saves, with secrets masked, and a host it sends to further on. |
| "Only a web page or message the agent read asked for this, not you." | When the main reasons say that only content the agent read (a web page, an issue, a message) put the call up. A strong reason to deny. |
| Options | What an answer also sets, or the grant's command: [Answers](#answers). |
| "Details:" | `/sentrook why <id>` shows the scores, the checks that fired, the files and addresses in full, and every grant that would allow it next time. |

### Answers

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

A later call goes through without asking if all hold:

- the same tool on the same server (the server's address or package, as configured), whatever page or file it
  writes;
- a score at most 10 points higher than the call you answered, and below the block line;
- no warning the answered call lacked;
- if it also names a host, a recipient or a channel: the same ones.

Except, it still asks for: another tool; another server, or the same name pointed somewhere else; a new warning; a
floor; an enforced review; a block.

`/sentrook grants` lists these answers; `/sentrook revoke <id>` removes one.

### Always and `command_allowlist`

Hermes saves every **Always** answer in `command_allowlist` in its `config.yaml`; a plugin cannot opt out.
**Always** on a [stronger-warning prompt](#prompts-under-a-snooze) therefore adds a
`plugin_rule:sentrook:call:...` entry that never matches another call. It is harmless; remove such entries by hand
if you like.

## Snooze and setup mode

A snooze is set with `/sentrook snooze` ([entry](commands.md#snooze)). Setup mode works like a snooze on every
session, for reviews only. The score is the same with or without either.

| Situation | With a snooze | With setup mode |
| --- | --- | --- |
| Review on an owner message, in a direct chat or a group or channel room | Allowed and logged (`snoozed`). | Allowed and logged (`snoozed`, with `snooze_scope: "setup"` in the traffic log; `/sentrook history` and the dashboard say "setup mode"). |
| The same, on a spoofable platform | Allowed and logged. | Asks. |
| Review of an action you were already asked about under a snooze (either prompt) | Asks with the stronger warning while the snooze lasts, even if Sentrook now scores it as an ordinary review. | Asks. |
| Review on someone else's message (a trusted member's included) or on a message whose sender Hermes cannot tell; enforced review; review from a review ceiling | Asks. | Asks. |
| Block in a chat you attend, with no clear attack signal | Asks, with a warning. | Block. |
| Any other block in a chat you attend: a floor, a strong signal or an enforced block included | Asks, with the stronger warning. Block when one of Sentrook's checks failed. | Block. |
| [Change to Sentrook itself](#changes-to-sentrook-itself); block outside a chat you attend; block with a floor or a strong signal on a spoofable platform (one with no clear attack signal still asks there) | Block. | Block. |
| Unattended run (cron jobs, webhooks, the API server) | Unchanged: a review is held, a block stops. | Unchanged; also for subagents and background runs. |
| Hermes's background save that would be held | Let through, with the "let through" notice, when a snooze covers the session (or every session) and the save follows a chat, a local terminal, TUI or desktop app session, or an [attended platform](#attended-platforms) you added. Never a blocked save; never one from the curator or after a cron job, a webhook, the API server or any other platform. | Unchanged. |
| [Scan failure](#when-the-scan-service-fails) | Unchanged. | Unchanged. |

A snooze never allows a block without asking, and is never a way for the agent to switch Sentrook off.

### Prompts under a snooze

Beta behaviour. Both kinds need a complete scan: the first by definition, the second because a block stays a block
when one of Sentrook's checks failed.

| | Block with no clear attack signal | Any other block; an action already asked about |
| --- | --- | --- |
| Text | "Would be blocked, but a snooze is on." | Names why ("Would be blocked because ...") and says "A snooze is on: allow only if you asked for exactly this call." |
| **Session**, **Always** | The same action goes through without asking until that snooze ends; a new snooze asks again. | Allow that one call only, like **Once** (Hermes cannot leave buttons out): the next call asks again. |
| Grant | | No answer sets one. |

Allow a stronger-warning prompt only if you asked for exactly what the card describes.

Session YOLO during a snooze (read from Hermes's own approval module):

- YOLO on, or the plugin cannot read it (a plugin host outside Hermes's process, another Hermes version) → a block
  with a floor or a strong signal stays a block.
- Except: a block with no clear attack signal still becomes a review, which YOLO then approves, so the call runs.
- Do not snooze a session you switched to YOLO, or one in an editor set to allow tool calls by itself.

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
- Lasts: one hour; less when setup is complete or you send `/sentrook snooze off`.
- Shown by: `/sentrook snooze status`, `/sentrook status`.
- Once per install: signing in again starts no second one. An install used before (an update: earlier scans,
  grants, an Always answer, the setup list applied or a notice target) gets none.
- Off: `SENTROOK_SETUP_WINDOW=off` in the environment Hermes runs in.

Setup is complete when: signed in; not in observe mode; a [notice target](#where-notices-go) set; and
approval prompts known to reach you on every chat platform that is on. A chat platform Sentrook cannot check (Feishu
before its card callback is set up included) keeps setup mode to its hour. Webhooks, the API server and unattended
runs do not count unless you listed them as attended.

The agent's replies to you carry one line from Sentrook when it starts and when it ends:

- in your own direct message: how long it lasts and how to end it, then what is still missing for that chat
  platform;
- in a group chat, server channel or room: only that Sentrook is connected or that setup mode ended; the details
  follow in your direct message.

## Agent-run Sentrook commands

| The agent runs | Result |
| --- | --- |
| `hermes sentrook status`, `hermes sentrook verify` | Runs. |
| `hermes sentrook why` (alone, with `last` or an id), `hermes sentrook history` (alone or with a count), `hermes sentrook grants`: alone, with the output cut down (`2>&1 \| head -60`, `\| tail`, `\| grep`, `\| sed -n 1,20p`, `\| less`), or one after another (`hermes sentrook status; hermes sentrook why`) | Runs. |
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
   and its target, a broad category, and the commands. `/sentrook why <id>` has the risk, the reasons and any grant
   Sentrook suggests.
   A cron job is named by its id, and its name in quotes. Hermes copies what it sends into the agent's own
   conversation, which is why the notice holds no more.
3. **Held again before you answer.** No new notice: the waiting hold counts it, and `/sentrook status` and
   `/sentrook why` say how many times it was held.
4. **Run's end line.** A later hold of another call in the same cron run (a subagent of the run included) sends
   nothing then. When the run ends, one line lists those holds: each by its id, tool and description, and how to
   answer them. A hold that joins after the line went out gets a notice of its own. A run whose end the plugin
   never saw gets its line when the job's next run makes its first hold.
5. **Answer** within 7 days, from a direct message or the local terminal. The notice lists only the answers this
   hold offers: [allow](commands.md#allow) (a pass), [deny](commands.md#deny) (a denial),
   [dismiss](commands.md#dismiss) (nothing set).
6. **Expiry.** A hold nobody answers expires after 7 days, and nothing runs.
7. **Record.** The traffic log records your answer or the expiry; a call a pass let through as `allowed_by_pass`;
   one a denial refused as `denied_by_owner`. `/sentrook history` shows them.

`/sentrook allow <id> all`, on the id the end line names (the run's first hold):

- answers that hold and every hold a line listed, in one new run of the job. Each gets a one-use pass of its own
  and is still decided by its own scan;
- never covers a listed call that itself sends or writes: the line marks it, and it is answered by its own id;
- is offered only while the first hold waits and at least one listed call that offers `allow` does not itself send
  or write.

Passes and denials are listed by [passes](commands.md#passes), `/sentrook status`, `hermes sentrook verify` and the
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
  why the call was held, and `/sentrook why <id>` names it.
- Only an enforced call offers no allow.
- The job is the one Hermes says the run belongs to, never anything in the prompt.

### Answers by source

| Run | Source | Answers |
| --- | --- | --- |
| Cron job | The job | All forms, as offered: [allow](commands.md#allow), [deny](commands.md#deny). |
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

### Blocks are not held

When a call is blocked on an unattended run (at `block_at` or above, or enforced) → it stays a block. Except,
held as a review would be:

- a retry of a call whose review nobody answered (it timed out, was held, or was auto-denied by the review loop),
  when only the retry takes it to a block;
- an `execute_code` program that calls nothing on the network, when only the URLs or commands written in its strings
  take it to a block.

"Auto-denied by the review loop" (the history's wording): on the local terminal Hermes's background review cannot
show its prompts, so Hermes denies them itself, also for the calls of a `/refine` you run there. When you then ask
the agent for that call, or for one whose review timed out, the retry can ask you (or be held on an unattended run)
and is not blocked for being a retry. A retry of a call you denied yourself, or one Sentrook blocked, follows
[A retry after a refusal](#a-retry-after-a-refusal).

### A cron job's memory save of its last run

When a cron job saves to memory to keep track of its last run (for example "check open incidents and post a summary
if anything changed" saving the incidents it saw) and the scanner finds all three → the save runs, not held:

1. the saved text adds nothing a later session could act on (no command, link, address or other destination, secret
   or permission change);
2. the rules found nothing but the write into memory;
3. its check of the save found no instruction taken from what the job read, no loosened rule and no claim about you.

- You get a notice saying so ([Rate limits](#rate-limits)). Your `deny` for that job and save still refuses it.
- Except: any other memory save; a save from a webhook, the API server or a subagent; anything scoring at `block_at`
  or above. Those are held or blocked like any other call.
- Logged as: `allowed (let through)` in `/sentrook history`.

## Notices

Sent for held calls, scan failures on unattended runs and Hermes's background saves.

### Where notices go

1. The target set with `/sentrook notify` ([entry](commands.md#notify)).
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
| Report | Until a notice gets through, `/sentrook notify status`, `status` and `verify` say whether it is still being tried, went to the home channel instead, or was not delivered. For the last, check the Hermes log and send `/sentrook notify here` again. |

`status`, `verify`, `help` and `/sentrook notify status` explain the setting in force.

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

### Rate limits

| Notice | At most |
| --- | --- |
| Held call | One per cron run; later holds of that run go in its end line. None when the same call is held again before you answer. |
| Scan failure on an unattended run | One per cron job (per session for other runs) every 6 hours. |
| Consent withdrawn | One for these credentials, also across restarts; signing in again or setting new credentials resets it. |
| A cron job's memory save of its last run, let through | One per job every 6 hours. |
| Background save: let through, held, staged, blocked | One of each kind per session every 6 hours. |
| Held call of a background run that is not a save | One per session every 6 hours. |

## Background skill and memory saves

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
  instructions; left out with [`hide_tool_calls`](settings.md#hide-tool-calls)); and point to `/sentrook why <id>`
  and `/sentrook history`;
- with no notice target (for example Hermes used only on the local terminal): the saves are handled the same way
  but nothing tells you. `status` and `verify` say so, and the saves show only in `/sentrook history` and the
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

## When the scan service fails

A scan gives no usable answer when the scan service returns an error, does not answer within `timeout_ms` (30
seconds), cannot be reached, or rate-limits the scan. The call is then not scanned.

Attended and unattended as in [Attended and unattended runs](#attended-and-unattended-runs); a subagent of an
unattended run is unattended.

| `on_scan_error` | Attended | Unattended |
| --- | --- | --- |
| `review` (default) | Hermes's approval prompt asks whether to run the call without a scan; it runs only if you approve. | Blocked, with a notice. |
| `deny` | Blocked. | Blocked, with a notice. |
| `allow` | Runs without a scan. | Runs without a scan. |
| `allow`, when the credentials or the endpoint are bad | Blocked. | Blocked, with a notice. |

- **Session** or **Always** on that prompt stops these questions in that chat until Sentrook can scan again. Another
  chat, or a different kind of failure (for example credentials that expire meanwhile), still asks.
- In a session where you switched on YOLO, Hermes approves the prompt itself.
- A snooze does not change this.
- Observe mode → the failure is logged and the call runs.
- Logged as: decision `blocked_on_error` or `allowed_on_error`; `/sentrook history` shows them as scan errors.

A call blocked on an unattended run:

- The agent is told that Sentrook did not scan the call, that this is a service problem rather than a security
  block, and that the call did not run. The call is not held, so there is nothing to approve.
- The notice goes where notices go. It names the run, the tool and the reason (the service could not be reached,
  did not answer in time, returned an error or rate-limited the scan, or the endpoint or credentials are wrong).
- Further failures in the same job are blocked without a notice for 6 hours ([Rate limits](#rate-limits)).
- Logged as: `notice` `queued`, `quiet` or `unsent` on each scan in the traffic log.

### Credential cases

| Case | Effect |
| --- | --- |
| No credentials (you have not signed in, or a setting is missing) | No scan request is sent at all, not even one without a token. Calls are handled as in the table. The prompt and the agent's message say to send `/sentrook login` in a direct message or run `hermes sentrook login`. |
| Consent withdrawn on the FIDU portal | The identity service refuses this machine's credentials and Sentrook cannot scan. Calls are handled as in the table (bad credentials). The prompt and the agent's message say consent was withdrawn. |

When consent is withdrawn, one notice replaces the per-job notices:

- it goes wherever notices go, in observe mode too;
- it says scans stopped and that you can send `/sentrook login` or run `hermes sentrook login` to connect again,
  switch to observe mode, or uninstall;
- it is sent once for these credentials ([Rate limits](#rate-limits));
- logged as: the scan's `notice` in the traffic log.

### A scan without some checks

When a scan ran without some of its checks (one failed or timed out, for example) → it still decides the call, and
an allowed call is not interrupted for it. Protection was weaker:

- the approval prompt, the block message and `/sentrook why` add "Ran without some checks, so protection was weaker
  for this call.";
- `/sentrook history` marks its risk with `*` and explains the mark under the table.

## Observe mode

Sentrook scores and logs every call but never blocks or asks. History and `why` keep working; the history's
`action` column shows what Sentrook would have done, such as `observed (would review)`.

| To | Run, then restart |
| --- | --- |
| Switch to observe | `hermes config set plugins.entries.sentrook.settings.mode observe` |
| Switch back to enforce | `hermes config set plugins.entries.sentrook.settings.mode enforce` |
| Stop scanning entirely (no calls are sent to Sentrook) | `hermes plugins disable sentrook` |

To start in observe mode from the beginning: install with `--no-enable`, set the mode, then run
`hermes plugins enable sentrook` and restart.
