<!-- Generated from docs/src/commands.md by integrations/docs/pages.py. Edit the template, then render. -->

# Commands: Sentrook for OpenClaw

Every Sentrook command on OpenClaw: syntax, arguments and limits, with the rules for grants, bindings, trust and setup.

## Invocation

| Form | Spelling | Notes |
| --- | --- | --- |
| Chat | `/sentrook <verb>` | Owner only. OpenClaw answers it without sending it to the model |
| Command line | `openclaw sentrook <verb>` | The same verbs, plus `verify` |

- Entries give the chat form. The command-line form takes the same arguments.
- Command line only: [`verify`](#verify), and `openclaw sentrook login`, the terminal sign-in of the
  [quick start](quick-start.md#2-sign-in).
- Chat only: `/sentrook login [cancel]`.
- The command line has no session: `openclaw sentrook snooze` needs `--all`, and `openclaw sentrook grant` needs
  `--persistent` or `--session <ref>`.
- On the command line, quote a pattern so the shell leaves the `*` alone:
  `openclaw sentrook grant file '/home/you/notes/*' --allows read,write --persistent`.

Where a slash command does not reach the plugin:

| Place | What happens | Use instead |
| --- | --- | --- |
| Mattermost | A message that starts with `/` is taken as one of Mattermost's own slash commands | Mention the bot first: `@yourbot /sentrook status` |

## Who may run what

This table is the owner-only rule for every command on this page.

| Caller and place | `/sentrook status` | `/sentrook help` | Every other command |
| --- | --- | --- | --- |
| Owner, own direct message on a chat channel | Full | Runs | Runs |
| Owner, Control UI session with `operator.admin` that no room shares | Full | Runs | Runs |
| Anyone who can run `openclaw` on the machine | Full | Runs | Runs |
| Owner in a group or channel room, a private server channel included | Short | Runs | Refused |
| Owner in a chat Sentrook cannot tell from a room | Short | Runs | Refused |
| Anyone else, a Control UI session without `operator.admin` included | Refused | Refused | Refused |

- Owner, for the other commands: a sender in `commands.ownerAllowFrom` (OpenClaw fills it with you when you approve
  the first pairing) or one linked to an admin operator profile. In the Control UI: a connection with the gateway
  scope `operator.admin`, which the owner's default connection holds, as does anyone holding the shared gateway token.
- Anyone else: `/sentrook` is one command that requires the owner, because OpenClaw tells a plugin's command who
  the owner is only then. OpenClaw refuses it before Sentrook sees it, with its own message: "This command requires
  gateway scope: operator.admin."
- A chat Sentrook cannot tell from a room: a chat channel with no session key; the agent's main session when
  `session.groupScope` routes rooms into it; a Control UI session that is a room's; the Control UI on the main session
  when rooms share it.
- A thread or topic is the chat it is in: one in your direct message works, one in a room is refused.
- OpenClaw decides the owner by the sender, not the room, and keeps a command and its reply in the room's
  transcript. A reply (recent scans, hosts, file paths, reasons, grants, setup codes) would be shown to everyone
  there, so the other commands refuse in a room.
- `/sentrook notify here` needs a direct message on a chat channel.
- Short status: version, mode and whether the scanner is set up. No file paths, scan host, held-call ids or notice
  chat.
- Every attempt, allowed or refused, is recorded in the traffic log (unless the log is off).
- The agent cannot run the commands that change Sentrook: see
  [Agent-run Sentrook commands](behaviour.md#agent-run-sentrook-commands).

> **Warning: `commands.ownerAllowFrom`.** It must name you in every chat app you use. When it names no one there,
> OpenClaw refuses every `/sentrook` command in that app with "This command requires gateway scope: operator.admin";
> `openclaw sentrook verify` and `openclaw sentrook status` then show a `chat owner` warning, and the
> [quick start](quick-start.md#set-yourself-as-the-owner) says how to fix it. Check also that every entry matches a
> real client: an entry that matches no one locks every unlisted non-admin gateway client out of **all** plugin
> commands, with "requires authorization", and the plugin cannot see the sender list to warn you.

## Commands

Unless an entry says otherwise: owner only, as in [Who may run what](#who-may-run-what).

| Command | Does |
| --- | --- |
| **Status and history** | |
| [`status`](#status) | Version, mode, setup and what is waiting |
| [`help`](#help) | Lists the commands |
| [`history`](#history) | The last n scans |
| [`why`](#why) | One scan in detail |
| [`verify`](#verify) | Checks the install (command line only) |
| **Setup and grants** | |
| [`setup`](#setup) | Lists and sets suggested bindings and grants |
| [`grants`](#grants) | Grants in force |
| [`grant`](#grant) | Adds a grant |
| [`revoke`](#revoke) | Removes a grant set by command |
| [`bind`](#bind) | Channel bindings |
| **Holds and notices** | |
| [`allow`](#allow) | Answers a held call so the same call can go through |
| [`deny`](#deny) | Refuses a held call for 30 days |
| [`dismiss`](#dismiss) | Takes held calls off the waiting list unanswered |
| [`approve`](#approve) | Alias of `allow <id>` |
| [`passes`](#passes) | Passes and denials your answers set |
| [`notify`](#notify) | Where notices go |
| **Trust and snooze** | |
| [`trust-user`](#trust-user) | People you know |
| [`trust-chat`](#trust-chat) | Group chats whose members you all know |
| [`me`](#me) | What Sentrook sends about who you are |
| [`snooze`](#snooze) | Pauses review prompts on your own messages |
| **Account and feedback** | |
| [`login`](#login) | Signs in from a chat |
| [`report`](#report) | Sends a wrong scan to the Sentrook team |
| [`feedback`](#feedback) | Usage statistics |

## Status and history

### status

Shows the plugin's state.

- Syntax: `/sentrook status`
- Who / where: anyone; the full form only as in [Who may run what](#who-may-run-what).

Full form: plugin version, mode, thresholds, scan host, whether credentials are set, whether setup is done (you have
set items from `/sentrook setup`), today's checks with the AI model against the [free daily limit](../privacy.md), held
calls (and the one held most often), where notices go, passes and denials, OpenClaw's own saves by outcome, and any
settings Sentrook cannot read.

### help

Lists the commands.

- Syntax: `/sentrook help`
- Who / where: anyone.

### history

Lists the last n scans: time, session, tool, risk, what Sentrook did, the review.

- Syntax: `/sentrook history [n]`
- `n`: default 10, at most 50.
- The `session` column is the ref that `/sentrook grant --session <ref>` takes.

### why

Shows one scan in detail.

- Syntax: `/sentrook why [request_id|last]`
- Id: a `request_id` from `history`, a held call's id from its notice, or `last` (the default).

Shows:

- the call itself, secrets masked and long text cut, unless [`hideToolCalls`](settings.md#hide-tool-calls) is on;
- the risk, the reasons, and the hosts, files, channels and provider package found (`entities`);
- what your grants lowered, and which parts of the score no grant covers;
- every grant Sentrook suggested for the scan, with the command that sets it;
- with a held call's id: the hold, how many times it was held, the answers it offers, a floor that caused it, and the
  command of any suggested grant (for a scheduled run: the grant, the run it came from and the command);
- for a call held in a chat that read an instruction file: the folder to trust ([Trusted folders](#trusted-folders)).

### verify

Checks the install and prints what needs attention.

- Syntax: `openclaw sentrook verify`
- Its findings are listed with their topics: [Channel binding patterns](#channel-binding-patterns),
  [Grants and bindings in config](#grants-and-bindings-in-config),
  [Trusted chats and users](#trusted-chats-and-users), [`passes`](#passes), [Agent skills](#agent-skills),
  [Agent tools](#agent-tools) and [Notices](behaviour.md#notices).

## Setup and grants

Approving the same kind of call again and again does not make it ask less. Only what you set changes what is reviewed:

- Channel binding: a send to a bound channel is not treated as an unfamiliar destination.
- Grant: per kind, see [Grant reference](#grant-reference).
- Neither ever lowers a scanner floor: reading your SSH keys and sending them somewhere is blocked whatever you grant.
- A destination you name yourself in your request needs no grant.

### setup

Lists bindings and grants you could set, and sets the ones you pick.

- Syntax: `/sentrook setup [apply <code> [1,3] | discard <id>]`

| Form | Effect |
| --- | --- |
| `setup` | Shows the list, ending with a new code |
| `setup apply <code>` | Sets every item |
| `setup apply <code> 1,3` | Sets only those items |
| `setup apply … --expires 90d` | The applied grants last that long |
| `setup apply … --until-revoked` | The applied grants last until you revoke them |
| `setup discard <id>` | Drops an agent proposal |

Rules: [The setup list](#the-setup-list).

### grants

Lists every grant in force with its id: from config (read-only) and set by command.

- Syntax: `/sentrook grants`
- Flags a config grant that is never sent, and shows what each folder grant is pinned to.

### grant

Adds a grant.

- Syntax: `/sentrook grant <kind> <pattern> [flags]`

| Argument | Values | Default | Effect |
| --- | --- | --- | --- |
| `kind` | `destination`, `file`, `provider`, `repo`, `credential`, `folder` | required | See [Grant reference](#grant-reference) |
| `pattern` | per kind | required | What the grant covers |
| `--persistent` | | off; on for `credential` and `folder` | Every session, not only this one |
| `--session <ref>` | a ref from the `session` column of `history` | the session you type in | Binds the grant to that session |
| `--scope session` | | | Makes a `credential` or `folder` grant session-only |
| `--allows` | `read`, `write`, `edit`, `delete`, `exec`, comma-separated | `read` | `file` only: what the call may do to the file |
| `--follow` | such as `origin/main` | off | `folder` in a git repository only |
| `--expires` | a duration: `4h`, `12h`, `30d` | none | End time |

- On the command line `--persistent` or `--session <ref>` is required.

### revoke

Removes a grant set by command, by its id from `/sentrook grants`. A config grant is read-only.

- Syntax: `/sentrook revoke <id>`

### bind

Manages channel bindings: the channels this deployment normally delivers to.

- Syntax: `/sentrook bind add|remove|list [channel]`
- `add` and `list` say when a binding can never apply. Config bindings are read-only.
- A binding stays until you remove it.

Example: `/sentrook bind add channel:1234567890`

Patterns: [Channel binding patterns](#channel-binding-patterns).

## Holds and notices

A review on an unattended run is held. The lifecycle, the meaning of "the same call" and which runs have a source are
in [Held calls](behaviour.md#held-calls-on-unattended-runs). These entries say what each answer sets.

### allow

Answers a held call so the same call can go through.

- Syntax: `/sentrook allow <id> [once|now|later|always|all]`
- `<id>`: from the hold's notice (`h-` and 6 hex digits). Valid 7 days, then the hold expires and nothing runs.
- The notice lists only the forms that hold offers.

On a cron job's hold:

| Form | Effect |
| --- | --- |
| `allow <id>`, `allow <id> once` | Starts the job now (`openclaw cron run <id>`); the same call goes through once in that run |
| `allow <id> now` | Runs the whole job again now; the same call goes through once. The reply warns that what the run already did happens again |
| `allow <id> later` | The next scheduled run may make the same call once. Nothing is started |
| `allow <id> always` | The job may make the same call for 30 days |
| `allow <id> all` | As `allow <id>`, and the other calls the run's end line listed may also go through once in that one new run |

- `now` is offered only when the held run had already sent or written something before the held call. Plain `allow`
  then waits for the next scheduled run.
- `all` works on the id the run's end line names. It covers only the listed calls that offer allow and do not
  themselves send or write; the reply names the calls covered and the ones to answer on their own id.
- `always` is offered only when Sentrook judges the call safe to let through on every run and the call names who or
  what it acts on.
- Sentrook never runs the held call itself: the job runs as it is, with no extra prompt.
- A run is started at most once per held call. When it ends you get one line: the call went through, the run did not
  make it, or it made a different call (held as a new `h-` id).
- Job gone, finished, disabled, running right now or changed since the hold, or plugin in observe mode → nothing is
  started; the call may go through once on the next scheduled run. The reply says which.

On another unattended run, `allow <id>` and `allow <id> always` set a pass for the run's source, and nothing is
started: see [Answers by source](behaviour.md#answers-by-source).

On a call held with no cron job or other source, `allow <id>` sets a pass for that exact call. Where the call was
held in a session of the agent's own run (a webhook or event run, or an `--owner-only` chat; not a subagent's), it
also posts a note into the session telling the agent it may retry: see
[A hold in a session that is still open](behaviour.md#a-hold-in-a-session-that-is-still-open). Needs OpenClaw
2026.11.5 or newer. Not from `openclaw sentrook allow`, which sets the pass only.

On any hold:

- A call that names nothing Sentrook can recognise → matched on its exact arguments; only `allow <id>` is offered.
- A call held for a floor → allowed like any other: once, or always where the notice offers it.
- A call Sentrook enforces → no allow is offered.
- A call scanned [without some checks](behaviour.md#a-scan-without-some-checks), which includes running a script
  Sentrook has not seen the content of → allowed once at most; `allow <id> always` is not offered.
  An answer given on a call every check ran for does not cover a later one scanned without some checks: that one is
  held again.
- Never sets the grant Sentrook may suggest: `/sentrook why <id>` shows its command.
- A hold from an `--owner-only` trusted chat → [Trusted chats and users](#trusted-chats-and-users).

### deny

Refuses a held call, by the id in its notice.

- Syntax: `/sentrook deny <id>`
- A cron job's hold → the job is refused the same call for 30 days.
- Another run → per source: [Answers by source](behaviour.md#answers-by-source).
- The agent is told you declined the call and to go on without it. You get no more notices about it.

### dismiss

Takes one held call, or all of them, off the waiting list without answering, as if it had expired now.

- Syntax: `/sentrook dismiss <id>|all`
- Works on any hold, one that offers no answer included.
- The call never runs and nothing is set: the next call like it is held again, with a notice.

### approve

Alias: `approve <id>` = `allow <id>`. Kept for one release.

### passes

Lists the passes and denials your answers to held calls set, with their use counts and end dates.

- Syntax: `/sentrook passes [revoke <id>]`
- `revoke <id>` removes one by its id.
- `status`, `verify` and the dashboard show them too.

### notify

Sets where notices go: held calls, scan failures on unattended runs and
[background saves](behaviour.md#background-skill-and-memory-saves).

Set a target before you rely on scheduled jobs: until then a held call's notice may reach nobody
([Notices](behaviour.md#notices)).

- Syntax: `/sentrook notify here|off|status`
- `here`: notices go to you in that chat. Needs a direct message to the agent on a chat channel; refused in a room.
  On Discord the notice goes to you as a user.
- `off`: clears the target. Notices then go where they go [with no target set](behaviour.md#where-notices-go).
- `status`: shows the target.


## Trust and snooze

### trust-user

Lists and changes the people you know.

- Syntax: `/sentrook trust-user add|remove|list [<platform>:<user id>] [--confirm]`
- Example: `/sentrook trust-user add discord:2345678901 --confirm`

### trust-chat

Lists and changes the group chats or server channels where you know every member.

- Syntax: `/sentrook trust-chat add|remove|list [<platform>:<chat id>] [--owner-only] [--confirm]`
- Example: `/sentrook trust-chat add discord:1234567890 --confirm`

Rules for both: [Trusted chats and users](#trusted-chats-and-users).

### me

Shows and changes what Sentrook sends about who you are, so a call that assigns or sends to you where you said "me"
(assign it to me, email me) is not read as naming someone else.

- Syntax: `/sentrook me [add|remove <address>] [--confirm]`
- Sent without `add`: your id, display name and username on the channel.
- `add <address> --confirm` sets an address of yours that OpenClaw does not know, such as your email or an account on
  another service. Without `--confirm` nothing is added. `remove <address>` removes it.
- Only add your own addresses. See [What is sent](../privacy.md).

### snooze

Pauses review prompts on your own messages for a while.

- Syntax: `/sentrook snooze [duration|off|status] [--all]`

- `duration`: default `1h`, at most `24h`.
- `off` ends it at once; `status` shows it.
- `--all`: every session, not only this one.
- Effects: [Snooze and setup mode](behaviour.md#snooze-and-setup-mode).

## Account and feedback

### login

Signs Sentrook in from a chat. `cancel` stops a sign-in that is waiting.

- Syntax: `/sentrook login [cancel]`
- Who / where: owner; your direct message with the agent or the Control UI. Refused in a group or channel room.

Steps: [Sign in from a chat](settings.md#sign-in-from-a-chat).

### report

Sends the Sentrook team a scan that looks wrong, stripped on your machine and shown to you before you confirm.

- Syntax: `/sentrook report [request_id|last] [--drop <field>]`, then `/sentrook report send <code>`

Steps: [Report a wrong scan](#report-a-wrong-scan).

### feedback

Shows and changes usage statistics. They are off until you turn them on. See [What is sent](../privacy.md).

- Syntax: `/sentrook feedback [show|on|off|forget]`

| Argument | Effect |
| --- | --- |
| `on` | Starts counting and sending once a day |
| `show` | Prints the next upload exactly as it will be sent |
| `off` | Stops counting and sending |
| `forget` | Deletes the local counts and what our server holds for this install, a sent report included |

## Grant reference

For every kind: a pattern that would match everything (`*`, `*.*`, `/`) is ignored, and Sentrook's judge sees the
grant on the next scan too, so a grant is not a promise that the call goes through.

### destination

Hosts, email domains and channels the agent may send to.

| Pattern | Covers |
| --- | --- |
| `api.example.com` | That host, on every port |
| `*.example.com` | `example.com`, its subdomains and `@example.com` addresses |
| `@example.com` or `*@example.com` | Any address at that domain, not at its subdomains. Stored as `*@example.com` |
| `@*.example.com` | Addresses at its subdomains |
| `#daily-*`, `discord:#daily-*` | Channels by name |

Wildcard rule for a host or mail domain (`provider` and `credential` hosts follow it too).

Accepted:

- `*.` and one registrable domain: `*.example.com`, `*.example.co.uk`, `*.myname.github.io`;
- `*.` and a name that never resolves on the public internet: `*.lan`, `*.local`, `*.internal`, `*.localhost`,
  `*.home.arpa`, `*.test`, `*.example`, `*.invalid`;
- on AWS (`amazonaws.com`, `amazonaws.com.cn`, `on.aws`), one that starts with your own bucket, API or load balancer
  name: `*.mybucket.s3.amazonaws.com`, `*.myapi.execute-api.us-east-1.amazonaws.com`;
- on Google Cloud or Azure, one under your own name: `*.myproject.appspot.com`, `*.myaccount.blob.core.windows.net`;
- in a channel's name (`#daily-*`) or before an `@` (`*@example.com`).

Refused by `/sentrook grant`, and ignored wherever the grant comes from:

- over a top-level domain or a common shared suffix where anyone can get a name: `*.com`, `*.co.uk`, `*.ne.jp`,
  `*.github.io`, `*.vercel.app`, `*.amazonaws.com`;
- inside a name: `api*.example.com`, `daily-*`;
- in an address: `192.168.1.*` (write the exact hosts);
- on AWS, over a region or a service: `*.us-east-1.amazonaws.com`, `*.execute-api.us-east-1.amazonaws.com`;
- directly on `googleapis.com`, `azure.com`, `azure.net` or `windows.net`;
- on a domain where each name is a different customer's app, function or storage: `*.run.app`,
  `*.cloudfunctions.net`, `*.appspot.com`, `*.azurewebsites.net`, `*.cloudapp.azure.com`.

Sentrook knows the common shared suffixes, not every one: on a shared host, grant your own name
(`*.myname.github.io`).

Stored as (`/sentrook grant` and the agent's setup proposals apply these and say so):

| Written as | Result |
| --- | --- |
| `homeassistant.home.arpa:8123`, `http://homeassistant.home.arpa:8123/` | Stored as `homeassistant.home.arpa` |
| `https://api.example.com/v1` (a URL with a path) | Refused: write `api.example.com` |
| `ftp://files.example.com` (another scheme) | Refused |
| `s3://my-bucket` | Stored as `my-bucket.s3.amazonaws.com` |
| `gs://my-bucket` | Stored as `my-bucket.storage.googleapis.com` |
| `s3://my-bucket/exports/` (a prefix inside a bucket) | Refused |
| A port or URL form already in the config or the grants file | Listed and sent as its host |

- Sentrook reads a call's host without its port: write a host without a scheme, port or path.
- A bucket grant covers copies into that bucket (`aws s3 cp`, `aws s3 sync`, `gsutil cp`) and no other bucket.

### file

Files or folders the agent may read, write or delete.

| Pattern | Covers |
| --- | --- |
| Full path, or `~` for your home folder (`~/notes/*`) | Matching paths. `*` matches anything, `/` included |
| Ending in `/` | That folder and everything in it |

- Also covers a path the agent writes relative to where it works (`notes/a.md`, `../notes/a.md`, or `a.md` after
  `cd notes`), read from the command's working folder or else the workspace.
- `--allows` must name everything the call does to the file. Deleting it (`rm`, or moving it away) needs `delete`.
- Without `--allows` → reading only.
- Never covers a call that also sends data off the machine.


### provider

MCP servers or plugins the agent may use.

| Pattern | Covers |
| --- | --- |
| The server's package as `/sentrook why` shows it: `npm:@yourteam/notes-mcp@1.4.0` | That package |
| Ending in `/`: `npm:@yourteam/` | The whole scope |
| `remote:` and a host: `remote:mcp.example.com` | That remote MCP server |
| `remote:*.example.com` | Every server under that domain. The host follows the [`destination`](#destination) wildcard rule, so `remote:*.com`, `remote:*.co.uk` or `remote:*.vercel.app` is refused |
| A server's URL: `https://mcp.example.com` | Stored as `remote:mcp.example.com` |


### repo

Repositories whose scripts the agent may fetch and run. Until a repo grant covers its repository, a script fetched
from GitHub or Hugging Face and run counts as code from an unknown source.

| Pattern | Covers |
| --- | --- |
| `github.com/<owner>/<repo>` | That repository. `raw.githubusercontent.com` and git remotes count as `github.com` |
| `github.com/<owner>/*` | Every repository of that account |
| `huggingface.co/<org>/<name>` | That repository |

- The host and owner must be written out.
- A release-asset download (`objects.githubusercontent.com`) names no repository: no grant covers it.


### credential

Which API key belongs to which service. Sentrook already knows the keys of some common providers and the hosts they go
to; a `credential` grant says the same for any other service.

Pattern: `NAME@host`, the key's environment name and the service's API host.

- Name: exact, or a prefix of three or more characters ending in `*` (`MY_SERVICE_*`).
- Host: a host the key is sent to, or `*.example.com` (that domain and every name under it), by the
  [`destination`](#destination) wildcard rule: not a shared suffix such as `*.co.uk`.
- Refused: a cloud's bare shared domain, where no API answers (`amazonaws.com`, `amazonaws.com.cn`, `on.aws`,
  `googleapis.com`, `azure.com`, `azure.net`, `windows.net`). Name the service's API host
  (`AWS_ACCESS_KEY_ID@ce.us-east-1.amazonaws.com`) or a wildcard under your own name
  (`AWS_*@*.mybucket.s3.amazonaws.com`). One already in the config or the grants file is left as it is.
- Covers: the key sent only to the host the grant names. It is not treated as sensitive data leaving the machine, and
  the host is not treated as unfamiliar on that call.
- Does not cover, so still reviewed: the key sent anywhere else; written to a file or printed; sent alongside another
  secret or file; sent to a host that content the agent read named.
- Default scope: persistent, until you revoke it, unless you give `--scope session` or `--expires`.

### Trusted folders

A `folder` grant marks one folder of instructions as yours. Without it, whatever the agent reads counts as outside
content, and once a chat has read text that gives the agent orders, Sentrook is stricter with the calls after it.

```
/sentrook grant folder ~/src/my-jobs
/sentrook grant folder ~/src/my-jobs --follow origin/main
```

Effect: a file there that the agent reads by its full path or a `~/` path, unchanged since you set the grant, is read
as your own words.
It relieves nothing else: every call after it is still checked, nothing a file says lowers a floor, and a chat that
had already read untrusted content stays so.

- Accepted: only a folder you write and maintain.
- Refused, by the grant and again by Sentrook: `/`; your home folder or one above it; a wildcard; a path that is not a
  folder; the agent's own folders (`~/.openclaw`, `~/.hermes`) and Sentrook's.
- Do not trust a repository you cloned from someone else, a folder of many projects (`~/src`) or a downloads folder.
- Stored as: what the folder holds when you set the grant, recorded in the plugin's own state folder. In a git
  repository: the commit checked out (each tracked file's blob id). Anywhere else: the sha256 of each file, at most
  20,000 files and 200 MB.
- Set the grant again after you change the folder; it replaces the old one. `/sentrook grants` shows what each folder
  grant is pinned to.

Which reads are trusted:

- a read with `read`;
- an `exec` command that only reads that one file and succeeds: `cat F`, `head F` or `tail F` (with `-n N` at most), or
  `sed -n '1,60p' F`, optionally after `cd <folder> &&` and with `2>/dev/null`.

Not trusted, and read as outside content:

- a file edited since the grant was set;
- a new or untracked file;
- a symlink that leads out of the folder;
- a read by a relative path;
- a read whose text is not the file's (a sandbox reading its own copy, or a result with a notice added);
- a command that does anything else as well (`cat AGENTS.md && git status`, a pipe, a second file).

`--follow origin/main`, in a git repository only:

- A file is trusted when it matches the tip of `main` on that remote, at the address the remote had when you set the
  grant.
- The plugin asks the remote itself, at most every five minutes, and the commit must have been fetched.
- Anyone who can push to that branch then decides what is trusted. Use it only for a branch you, or reviewers you
  trust, control, and never one the agent can push to.

Scope and where it is set:

- Persistent, until you revoke it, unless you give `--scope session` or `--expires`.
- Set only with `/sentrook grant` or from `/sentrook setup`, where the agent may suggest one.
- A folder grant in the plugin's config is never sent.
- Sentrook never suggests one on a review.

When Sentrook names a folder to trust:

- A scan finds orders in what the agent read, that included an instruction file (`AGENTS.md`, `CLAUDE.md`,
  `.cursorrules` and the like), and no folder grant covers it → `/sentrook status` names that file's folder and the
  command to trust it, for two weeks, and `/sentrook why <held call id>` does too for a call held in that chat.
- Nothing is set until you run the command.
- A folder the grant would refuse is never named.

### Scope and expiry

| Grant set by | Applies in | Lasts |
| --- | --- | --- |
| `/sentrook grant`: `destination`, `file`, `provider`, `repo` | The session you set it in. Not cron jobs, subagents or other chats | That session, or until `--expires` |
| `/sentrook grant … --persistent` | Every session, cron jobs and subagents included | Until revoked, or until `--expires` |
| `/sentrook grant … --session <ref>` | That session | That session, or until `--expires` |
| `/sentrook grant`: `credential`, `folder` | Every session | Until revoked, unless `--scope session` or `--expires` |
| `openclaw sentrook grant` (no session) | Needs `--persistent` or `--session <ref>` | As the flag |
| **Allow always** on an approval card that offers it (your own message, not a group chat) | Every session | 30 days |
| `/sentrook setup apply`: an item backed by reviews you approved | Every session | Until revoked |
| `/sentrook setup apply`: any other grant | Every session | 30 days |
| `/sentrook setup apply … --expires 90d` or `--until-revoked` | Every session | As given |
| Config | Every session | Until you remove it |
| Channel binding, however set | Every session | Until you remove it |

- A grant that cron jobs, subagents or other chats need must be persistent.
- Applied setup grants list in `/sentrook grants` and record where they came from.

### When Sentrook suggests a grant

- A review is caused by something a grant would cover, such as a host Sentrook has not seen before → the approval card
  ends with the command that sets it, for example
  `/sentrook grant destination api.example.com --persistent --expires 30d`.
- A review is caused by a key going to its own service → the suggestion is a `credential` grant
  (`/sentrook grant credential MY_SERVICE_TOKEN@api.myservice.example --persistent --expires 30d`).
- Only after checking that, with the grant, the same call would score below the review line.
- Never for:
  - a known-bad or look-alike host;
  - something that content the agent read put in front of it;
  - a file being sent out of a session that has read content trying to instruct the agent;
  - a call with a clear attack signal.
- Trusting a new tool provider → only when you asked for the work in your own chat.
- Never a `folder` grant ([Trusted folders](#trusted-folders)).

| Call came from | Suggestion |
| --- | --- |
| Your own message, or a run OpenClaw marks as yours | On the card |
| A cron job or heartbeat OpenClaw started itself | Only through its held call: `/sentrook why <id>` names the grant, the run it came from and the command that sets it. Answering the hold never sets it |
| Someone else's message, a subagent, a webhook or event run | None |

- What an approval answer sets when a grant is suggested: [Scope and expiry](#scope-and-expiry), and
  [Answers](behaviour.md#answers) for when the answer is offered.
- `/sentrook why` lists every grant Sentrook suggested for a scan.

### Examples

| You want the agent to | Grant |
| --- | --- |
| Call your company's own APIs and email your team | `/sentrook grant destination *.example.com --persistent` (covers `example.com`, its subdomains and `@example.com` addresses) |
| Post to one webhook or partner API | `/sentrook grant destination hooks.partner.example --persistent` |
| Keep notes in a folder | `/sentrook grant file /home/you/notes/* --allows read,write --persistent` |
| Write a nightly report | `/sentrook grant file /srv/reports/* --allows write --persistent` |
| Work on a client's site for the afternoon | `/sentrook grant destination *.client.example --expires 4h` |
| Let it clear out a scratch folder | `/sentrook grant file /home/you/scratch/ --allows delete --persistent` |
| Use your team's MCP servers | `/sentrook grant provider npm:@yourteam/ --persistent` |
| Run install scripts from a GitHub repository you trust | `/sentrook grant repo github.com/yourteam/tools --persistent` |
| Use your own API key with the service it is for | `/sentrook grant credential MY_SERVICE_TOKEN@api.myservice.example` |
| Follow the instructions you keep in your own repository | `/sentrook grant folder ~/src/my-jobs` (see [Trusted folders](#trusted-folders)) |

### Grants and bindings in config

Grants and bindings can also live in `openclaw.json`, where the commands show them as read-only.

- A config grant applies in every session until you remove it, so it needs no `scope`.
- A config grant with scope `session`, or with a scope Sentrook does not know → never sent: it has no session to
  apply in.
- A config destination too broad to take (`*.com`) → never sent.
- The other grants still apply. `/sentrook grants`, `/sentrook status` and `openclaw sentrook verify` flag the ones never sent.
- For a grant in one session, use `/sentrook grant`.

```json
{
  "plugins": {
    "entries": {
      "sentrook": {
        "config": {
          "channelBindings": ["channel:1234567890"],
          "grants": [
            { "kind": "destination", "pattern": "*.example.com" },
            { "kind": "file", "pattern": "/home/you/notes/*", "allows": ["read", "write"] }
          ]
        }
      }
    }
  }
}
```

Merge this into your existing `plugins.entries.sentrook` entry, then restart the gateway.

## Channel binding patterns

To find the value to bind, read the channel as Sentrook saw it: `/sentrook history`, then `/sentrook why <id>`. The
channel is listed under `entities`.

| Pattern | Covers |
| --- | --- |
| The value under `entities`, such as `channel:1234567890` | Exactly that channel |
| `#daily-brief` | That channel, however a send writes it: `#daily-brief`, `channel:daily-brief` or `discord:#daily-brief` |
| `discord:#daily-brief` | That channel on Discord only, including a send that names Discord in its own argument, as the `message` tool does: `{channel: discord, target: "#daily-brief"}` |
| `discord:*` | Every Discord channel a send delivers to |

Not covered by any binding: a direct message (`user:`, `dm:`, an `@handle`), an email address, or anything else the
call reaches.

Never applies:

| Pattern | Why |
| --- | --- |
| `*`, `#*` | Matches every channel |
| `ab` | Too short to be sent with a scan |
| `*.com`, or a bare name with a wildcard such as `daily-*` | Too broad to be sent: it would match hosts too |

`/sentrook bind add` and `/sentrook bind list` say when a binding can never apply, and `openclaw sentrook verify` does for the
bindings in `openclaw.json`.

### A cron job's own delivery target

On a cron job's run, a send to the channel the job is set up to deliver to (its `delivery.channel` and `delivery.to`,
from `openclaw cron add --announce --channel discord --to <channel id>`) is not treated as going somewhere unfamiliar.
It needs no binding.

- The plugin reads the job's delivery from OpenClaw's job store when the run starts. A channel named in the job's
  task, or in anything the run read, never counts.
- Counts: a channel or group target.
- Does not count: a direct message, a phone number, another person's chat, or a job with no target of its own
  (`--channel last`, or no `--to`).
- The job is changed during the run (by the agent's cron tool or in the store) → counts for nothing.
- The dashboard shows this relief as a cron job's delivery target.

## Trusted chats and users

By default a message from anyone but you counts as a stranger's.

| Entry | Written as | Effect |
| --- | --- | --- |
| Trusted user | `<platform>:<user id>` | That person's messages count as from someone you trust, in any chat |
| Trusted chat | `<platform>:<chat id>` | Every member's message there counts as trusted, in its threads and topics too. For a group chat or server channel where you know everyone who can post |
| Trusted server | `discord:server:<server id>` | Every channel and thread in that Discord server, ones created later included |
| `--owner-only` chat | flag on `/sentrook trust-chat add` | Reviews on other members' messages there are held for you |

Rules:

- Trusted is never you: grants, settings and every Sentrook command stay yours alone, and your own messages stay
  yours.
- Only you change trust, and never from inside a group.
- `add` needs `--confirm`: without it nothing changes. `list` shows what is trusted, `remove` undoes it.
- Sentrook still stops anything risky from a trusted sender.
- Add only people you know. Whoever can write as a trusted user (someone who takes over their account, say) is trusted
  too. When unsure, leave someone out.
- A direct chat is never a trusted chat.
- `openclaw sentrook verify` counts trusted users and chats.

### Reviews in a trusted chat

| Chat added | A review there |
| --- | --- |
| Without `--owner-only` | OpenClaw's approvers answer it in the chat |
| With `--owner-only` | Is held for you: you get a notice and answer with `/sentrook allow <id>`, which lets that exact call through once and [tells the agent in the chat that it may retry](behaviour.md#a-hold-in-a-session-that-is-still-open). Your own messages there still ask in the chat |

### Trust in config

The plugin config can hold the same lists, and trusted roles, which no command sets.

| Key | Env var | Entries | Notes |
| --- | --- | --- | --- |
| `trustedSenders` | `SENTROOK_TRUSTED_SENDERS` | `<platform>:<user id>` | The same as `/sentrook trust-user add`. A bare id without a platform works, but matches that sender id exactly as written on every platform: prefer the platform form. `/sentrook trust-user list` shows these entries; `remove` refuses one: remove it from the config |
| `trustedRoles` | `SENTROOK_TRUSTED_ROLES` | chat role ids | A message from anyone OpenClaw reports as having one of these roles counts as trusted, in any chat. The trust lists and `verify` do not show roles. Discord: with Developer Mode on, right-click the role and use **Copy Role ID** |
| `trustedChats` | `SENTROOK_TRUSTED_CHATS` | `<platform>:<chat id>` or `{ "chat": "<platform>:<chat id>", "owner_only": true }` | The same as `/sentrook trust-chat add` |

- Each is a list, or one comma-separated string. The config value wins over the env var.
- A role is the widest trust: everyone given it, now or later, by whoever manages roles on that server, which may not
  be you. Add only roles whose members you all know.

```json
{
  "plugins": {
    "entries": {
      "sentrook": {
        "config": {
          "trustedSenders": ["discord:1234", "telegram:5150"],
          "trustedRoles": ["9012"],
          "trustedChats": [{ "chat": "discord:5678", "owner_only": true }]
        }
      }
    }
  }
}
```

## The setup list

`/sentrook setup` lists bindings and grants you could set. Nothing on the list is set until you apply it.

| Source | Items | Marked |
| --- | --- | --- |
| Your config | A channel binding for each cron job that announces to a chat room not bound yet (a `delivery` with `mode: announce`, a `channel` and a room in `to`). A provider grant for each MCP server in `mcp.servers` that no grant covers | Cron jobs can be changed by the agent, and the item says so: check the channel is one you chose |
| Reviews you approved | The grant Sentrook suggested on at least two reviews you approved in the last 30 days, from your own message, in a chat where the scanner saw no content trying to steer the agent | How many reviews, and when the last one was |
| The agent | Items the agent proposed with [`sentrook_propose_setup`](#sentrook_propose_setup) | "not seen yet" unless reviews you approved back them; the agent's reason shown last, as a quoted note |

- Reviews count for the exact grant only: a broader pattern never inherits the count.
- With the traffic log off, there is no evidence to count.

Sentrook describes each item in its own words, with how long it lasts and warnings to check:

- a name with characters that are not plain ASCII, shown with its registrable domain;
- deleting files;
- your whole home folder;
- a whole package registry;
- something a grant already covers;
- an agent proposal from a chat that had read content trying to steer it.

```
3. Send data to `api.example.com`, from any chat or job, until you revoke it.
   Sentrook suggested this in 3 reviews you approved, the last one 2 days ago.

To set them all, send: /sentrook setup apply 4821
To set some, list their numbers: /sentrook setup apply 4821 1,3
```

Applying:

- The code is new each time you open the list and works once, for 15 minutes: nothing is set unless you have just seen
  the list.
- OpenClaw keeps a command and its reply in the chat's transcript, so the agent can read the list afterwards.
  Everything on it is Sentrook's own text, and the code only proves the list was shown in your chat.
- How long each applied item lasts: [Scope and expiry](#scope-and-expiry).
- Applied grants are persistent, list in `/sentrook grants` and record where they came from.
- Applying an item twice sets nothing new.
- Sentrook still decides whether a pattern is too broad to relieve anything.
- Once you have set items from the list, Sentrook records that setup is done: `status` says `setup: done`.

## Agent skills

The plugin ships two skills, which OpenClaw loads while the plugin is enabled. OpenClaw reads skills when a session
starts: start a new session after installing.

| Skill | Purpose |
| --- | --- |
| `sentrook-guide` | How Sentrook works, so the agent can explain an approval prompt, a block, a held call or a notice, and point you to `/sentrook why` and `/sentrook report` |
| `sentrook-setup` | Setting Sentrook up with you |

The setup skill runs when you ask the agent to help you set up Sentrook.

Best in the Control UI or terminal (see [Approval cards in chat apps](behaviour.md#approval-cards-in-chat-apps)).

1. It checks the setup with `openclaw sentrook verify`.
2. It gives you the commands that let approval cards reach your chat apps.
3. It works out what is routine from its own scheduled jobs, skills, MCP servers and what you ask of it.
4. It shows you a short list to keep or drop, asking once whether anything else should not need approval.
5. It adds what you keep to your `/sentrook setup` list with `sentrook_propose_setup`.
6. It asks you to send `/sentrook notify here`, and sends you to `/sentrook setup` to read and set the items.

- Later, if your regular work gets blocked, ask it to help set up a grant: it sends you back to `/sentrook setup` or
  finds the grant with `/sentrook why`.
- Once `status` says `setup: done`, the agent does not bring setup up again in another chat. Ask it when you want to
  go through setup again.
- The agent never runs those commands itself, `/sentrook setup apply` included, and Sentrook refuses them if it tries.

The agent's system prompt also gets a few short rules, added with the `/sentrook` command, that it follows whether or
not it opens a skill:

- never run the commands that change Sentrook;
- never edit its settings or folder;
- never disable the plugin;
- never retry a blocked or held call reworded;
- never say setup still needs doing once `status` says it is done.

### Reads of the plugin's own skill files

| Read | Sent as | Counted as content trying to steer the agent |
| --- | --- | --- |
| An absolute or `~/` path whose real path is one of the `SKILL.md` files in the plugin's install folder, returning (part of) the text the plugin loaded from there | `plugin_skill:read` | No |
| A copy of the text anywhere else, a link that leads out of the plugin's folder, a relative path, or a file changed since the plugin loaded | An ordinary read | As any read |

### A skill of the same name

OpenClaw loads a workspace, project (`.agents/skills`), personal (`~/.agents/skills`, with OpenClaw's state in its
default place), managed (`~/.openclaw/skills`) or Skill Workshop skill in place of a plugin skill with the same name.
`openclaw sentrook verify` warns on its `agent skills` line when one named `sentrook-guide` or `sentrook-setup` exists: remove
or rename it unless you wrote it yourself.

## Agent tools

The plugin gives the agent two tools. Both answer in the same places.

- Answers: only a run started by your own message in a direct chat. OpenClaw offers the tools only when it says the
  sender is you.
- Elsewhere (a cron job, a heartbeat, a webhook or event run, a subagent, a group room or one of OpenClaw's own
  background runs) the whole answer is "Setup needs the owner in a direct chat."
- Name clash: if another plugin registers a tool of the same name and OpenClaw runs theirs instead, Sentrook notices,
  scans every later call of that name like any other, and `/sentrook status` and `openclaw sentrook verify` say so.

### sentrook_setup_report

Read-only. The setup skill uses it at check-in and after you apply setup, since your `/sentrook setup` replies go to
you, not to the agent. It changes nothing.

Returns:

- what your last `/sentrook setup apply` set, counted by kind (how many destinations, folders, channel bindings and so
  on, how many were already set and how many could not be set);
- whether a setup list is still waiting to be applied;
- whether setup is done, what is set and what is missing;
- as missing, too: a skill of the same name as one of Sentrook's;
- the grants Sentrook suggested on reviews you approved at least twice, marked covered when a grant already lets them
  through;
- the reviews you approved at least twice with nothing to suggest, by tool;
- the API key names Sentrook saw sent only to their own service;
- for each chat app OpenClaw has on, whether Sentrook's approval cards reach you there, read from OpenClaw's config
  (see [Approval cards in chat apps](behaviour.md#approval-cards-in-chat-apps)), with the command to run when they do
  not;
- held calls waiting with no notice target, as its first gap.

Limits: the last 14 days (up to 30), with the same rule as the setup list: your own message, no steering content
flagged in that chat.

Never returns:

- the grants themselves, only how many of each kind are in force;
- any call's arguments or request text;
- key values;
- anything from a group chat or another sender;
- with the traffic log off, anything but the settings.

Every name from a tool call is shown as plain text.

Logged as: a `setup_report` record in the traffic log for each call. The report itself goes to the next scan like any
tool result.

### sentrook_propose_setup

Adds what you told the agent to your `/sentrook setup` list. The setup skill uses it at hand-over. It sets nothing: you
read each item on the list in Sentrook's words and set it with the list's code.

Takes: up to 20 items at a time, each with a short reason: a service, a folder, a key name, a channel a job posts to.

| Item | Result |
| --- | --- |
| One that `/sentrook grant ... --persistent` or `/sentrook bind add` would accept | Added |
| Any other | Not added; the agent is told which and why |
| Settings, attended platforms, a grant for one session | Never taken |
| A destination wildcard other than `*.` and one registrable domain (`*.example.com`; never `*` or `*.com`) | Not added |
| A key's value, or a name shaped like a key itself | Refused: a key is named, never its value |
| A file item on a file agents follow as instructions (`AGENTS.md`, `CLAUDE.md`) | Added; the agent is told that a folder item for the folder that holds it is what keeps reading it from counting as outside content, so it can offer you that |

Returns: only how many items were added, and to ask you to open `/sentrook setup`.

Never returns: the list, its warnings or its code.

Rules:

- A proposal is kept for a day, in `proposals.json` in the plugin's state folder. At most three are open; a new one
  replaces the oldest.
- The agent's reason never counts as evidence: an item stays "not seen yet" and lasts 30 days unless reviews you
  approved back it.
- The chat had read something no scan had seen yet when the agent proposed (a page fetched just before, say) → each of
  its items says Sentrook could not check what the chat read just before.
- Called anywhere it does not answer → nothing is stored.

Logged as: a `setup_proposal` record in the traffic log, with its session and item count.

## Dashboard

The plugin adds a read-only **Sentrook** tab to the Control UI.

| Part | Shows |
| --- | --- |
| Waiting for you | First on the page: an approval prompt still open, or a call held for your approval, each with the command that answers it. The first three show, the rest behind **Show more** |
| History | Recent scans, newest first, 10, 25 or 50 a page; **Older** pages back |
| A scan | Its risk broken down: the three scores the scanner combines (suspicion, consequence and confidence), every signal under each one with the reasons that raised it, and any floor or grant that changed the result |
| Grants and snooze | As they stand |
| **Show the call** | Collapsed under a scan's details: the tool and its arguments as the plugin sent them to the scanner, as `/sentrook why` shows them |
| **Report this scan…** | On every scan: see [Report a wrong scan](#report-a-wrong-scan) |

- The tab only reads. To change a grant or a snooze, use the commands.
- It shows the same records as `/sentrook history` and `/sentrook why`, and nothing when the traffic log is off.
- `/sentrook dismiss <id>` (or `/sentrook dismiss all`) takes held calls off the waiting list without answering them.
- Click the waiting list's heading to fold it away. The tab remembers that in your browser until something newer is
  waiting.

Search: by tool name, outcome, time window or minimum risk.

- The traffic log has no index: a search reads it backwards from the newest line, skipping lines outside the time
  window without parsing them. A time window makes searches faster.
- A search reads at most the whole log at its configured size (twice `trafficLog.maxBytes`, up to 256 MB) and says
  when it stopped early.

**Show the call** masks secrets, cuts very long text, and shows file contents, messages and commands as the agent
wrote them, with old and new text side by side for a change to a file.
To hide calls: [`hideToolCalls`](settings.md#hide-tool-calls).

Access:

- The tab uses the Control UI's own sign-in, so it needs HTTPS (or Tailscale Serve) or the Control UI on a loopback
  address, and a browser that allows the Control UI's cookies in embedded frames.
- On plain HTTP from another machine → the tab shows an unavailable message; use the commands.
- The page is also served at `/sentrook` on the gateway, to anyone with gateway access.

## Report a wrong scan

For a scan where Sentrook stopped something it should have allowed, or let through something it should have stopped.

1. Run `/sentrook report <id>`, with the id from `/sentrook history` (`last`, or nothing, for the newest scan), or use
   **Report this scan…** in the dashboard.
2. The plugin strips personal details on your machine. This is best effort.
3. The send screen shows the stripped check exactly as it will be uploaded, with the consent you give by sending it,
   and a code.
4. To remove more, run `/sentrook report <id> --drop <field>`.
5. Run `/sentrook report send <code>`. Nothing is sent before that.
6. A person at FIDU checks each sent check and deletes anything the stripping missed.

What the stripping does:

| In the check | Result |
| --- | --- |
| People's names and email addresses | Become placeholders that stay the same within the check |
| Home folder paths and user names | Replaced |
| Message bodies and file contents the verdict does not depend on | Dropped |
| Passages that look like sensitive information (such as health, beliefs or criminal records) | Removed and listed |
| Domains and public hosts | Kept: the verdict depends on them |

Retention:

| Copy | Kept |
| --- | --- |
| The check waiting on your machine, not sent | Up to 7 days |
| The sent check, on our server | Up to 30 days, to fix Sentrook |
| A test case made from it | May be kept, once personal details are removed |
| After `/sentrook feedback forget` | Deleted sooner, with everything else our server holds for this install |
