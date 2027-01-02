<!-- Generated from docs/src/commands.md by integrations/docs/pages.py. Edit the template, then render. -->

# Commands: Sentrook for Hermes

Every Sentrook command on Hermes: syntax, arguments and limits, with the rules for grants, bindings, trust and setup.

## Invocation

| Form | Spelling | Notes |
| --- | --- | --- |
| Chat | `/sentrook <command>` | On gateway platforms and in interactive `hermes chat`. Hermes answers it without sending it to the model |
| Command line | `hermes sentrook <command>` | The same commands except `help`, plus `verify` |

- Entries give the chat form. The command-line form takes the same arguments.
- Command line only: [`verify`](#verify), and `hermes sentrook login`, the terminal sign-in of the
  [quick start](quick-start.md#2-sign-in).
- Chat only: `/sentrook login [cancel]`.
- Chat only: `help`.
- The command line has no session: `hermes sentrook snooze` needs `--all`.
- On the command line, quote a pattern so the shell leaves the `*` alone:
  `hermes sentrook grant file '/home/you/notes/*' --allows read,write`.
- The command line has no chat: `hermes sentrook notify` takes `<platform>`, not `here`.

Where a slash command does not reach the plugin:

| Place | What happens | Use instead |
| --- | --- | --- |
| API server, `--oneshot` | Hermes passes `/sentrook …` to the model as plain text | `hermes sentrook <command>` on the machine |
| Mattermost | A message that starts with `/` is taken as one of Mattermost's own slash commands | Mention the bot first: `@yourbot /sentrook status` |

## Who may run what

This table is the owner-only rule for every command on this page.

| Caller and place | `status` | `help` | Every other command |
| --- | --- | --- | --- |
| Direct message from a sender listed individually in `<PLATFORM>_ALLOWED_USERS` or `GATEWAY_ALLOWED_USERS` | Full | Runs | Runs |
| Local terminal: `hermes chat`, the desktop app, `hermes sentrook …` | Full | Runs | Runs |
| Direct message admitted only because the gateway allows all users | Short | Runs | Refused |
| Anyone in a group chat or server channel, the owner and a private one included | Short | Runs | Refused |
| Anyone else the gateway admits | Short | Runs | Refused |

- Hermes's own `allow_admin_from` is not used.
- Short status: version, mode and whether the scanner is set up. No file paths, scan host, held-call ids or notice
  chat.
- Every attempt, allowed or refused, is recorded in the traffic log (unless the log is off).
- The agent cannot run the commands that change Sentrook: see
  [Agent-run Sentrook commands](behaviour.md#agent-run-sentrook-commands).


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
| [`attended`](#attended) | Platforms where a person answers approval prompts |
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

Full form: plugin version and running build (and `restart needed` when a Hermes process still runs an older one),
mode, thresholds, scan host, whether credentials are set, traffic log, grants, whether setup is done (you have set
items from `/sentrook setup`), snooze, today's checks with the AI model against the [free daily limit](../privacy.md),
where notices go, attended platforms, held calls (and the one held most often), passes and denials, and how many of
Hermes's own skill and memory saves were allowed, blocked or held.

### help

Lists the commands, and says where notices go and which platforms are attended.

- Syntax: `/sentrook help`
- Who / where: anyone.

### history

Lists the last n scans: time, session, tool, risk, what Sentrook did, the review.

- Syntax: `/sentrook history [n]`
- `n`: default 10, at most 50.

### why

Shows one scan in detail.

- Syntax: `/sentrook why [request_id|last]`
- Id: a `request_id` from `history`, a held call's id from its notice, or `last` (the default).

Shows:

- the call itself, secrets masked and long text cut, unless [`hide_tool_calls`](settings.md#hide-tool-calls) is on;
- the risk, the reasons, and the hosts, files, channels and provider package found (`entities`);
- every grant Sentrook suggested for the scan, with the command that sets it;
- with a held call's id: the hold, how many times it was held, the answers it offers, a floor that caused it, and the
  command of any suggested grant (for a scheduled run: the grant, the run it came from and the command);
- for a call held in a chat that read an instruction file: the folder to trust ([Trusted folders](#trusted-folders)).

### verify

Checks the install and prints what needs attention.

- Syntax: `hermes sentrook verify`
- Its findings are listed with their topics: [Channel binding patterns](#channel-binding-patterns),
  [Grants and bindings in config](#grants-and-bindings-in-config),
  [Trusted chats and users](#trusted-chats-and-users), [`passes`](#passes) and [Notices](behaviour.md#notices).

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
| `setup apply … --expires 90d` | Every applied grant ends after that long |
| `setup apply … --until-revoked` | Every applied grant lasts until you revoke it, even one the agent proposed with an end date |
| `setup discard <id>` | Drops an agent proposal |

Rules: [The setup list](#the-setup-list).

### grants

Lists every grant in force with its id: from config (read-only) and set by command.

- Syntax: `/sentrook grants`
- Flags a config grant that is never sent, and shows what each folder grant is pinned to.
- Shows what each script grant may run with, and says `NOT IN USE` when a file in the script's folder has changed.

### grant

Adds a grant. It covers every session, cron jobs and subagents included, and lasts until you revoke it.

- Syntax: `/sentrook grant <kind> <pattern> [flags]`

| Argument | Values | Default | Effect |
| --- | --- | --- | --- |
| `kind` | `destination`, `file`, `provider`, `repo`, `credential`, `folder`, `script` | required | See [Grant reference](#grant-reference) |
| `pattern` | per kind | required | What the grant covers |
| `--allows` | `read`, `write`, `edit`, `delete`, `exec`, comma-separated | `read` | `file` only: what the call may do to the file |
| `--follow` | such as `origin/main` | off | `folder` in a git repository only |
| `--args` | arguments in quotes, `*` for what may vary | no arguments | `script` only: what the script may be called with |
| `--expires` | a duration: `4h`, `12h`, `30d` | none | Sets an end date |

- `--persistent` and `--until-revoked` are accepted and change nothing.
- `--session` and `--scope session` are refused, and nothing is set: a grant cannot be limited to one session.
- `/sentrook grant confirm <code>` accepts a `script` grant whose arguments hold a `*` ([Trusted scripts](#trusted-scripts)).

### revoke

Removes a grant set by command, by its id from `/sentrook grants`. A config grant is read-only.

- Syntax: `/sentrook revoke <id>`

### bind

Manages channel bindings: the channels this deployment normally delivers to.

- Syntax: `/sentrook bind add|remove|list [channel]`
- `add` and `list` say when a binding can never apply. Config bindings are read-only.
- A binding stays until you remove it.

Example: `/sentrook bind add discord:#daily-brief`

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
| `allow <id>`, `allow <id> once` | Starts the job now (`hermes cron run <id>`); the same call goes through once in that run |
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
- Job gone, finished, paused, running right now or changed since the hold, or plugin in observe mode → nothing is
  started; the call may go through once on the next scheduled run. The reply says which.

On another unattended run, `allow <id>` and `allow <id> always` set a pass for the run's source, and nothing is
started: see [Answers by source](behaviour.md#answers-by-source).

On a call held in a session with no cron job, `allow <id>` sets a pass for that exact call and posts a note into
the session telling the agent it may retry: see
[A hold in a session that is still open](behaviour.md#a-hold-in-a-session-that-is-still-open). Not from
`hermes sentrook allow`, which sets the pass only.

On any hold:

- A call that names nothing Sentrook can recognise → matched on its exact arguments; only `allow <id>` is offered.
- A call held for a floor → allowed like any other: once, or always where the notice offers it.
- A call Sentrook enforces → no allow is offered.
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

- Syntax: `/sentrook notify here|off|status|<platform>`
- `here`: stores the chat you send it in (a direct message with the agent) and sends a test notice there straight
  away. If Hermes does not say which chat the command came from, it uses the platform's home channel and the reply
  names it.
- `<platform>`: stores that platform's home channel (set with `/sethome` in the chat you want). The form for the
  command line: `hermes sentrook notify telegram`. A platform with no home channel is refused, with what to set.
- `off`: removes the target set by command, so `owner_channel` in the config applies again.
- `status`: explains the setting in force, as `status`, `verify` and `help` do, and reports a notice not delivered
  yet. Delivery and retries: [Where notices go](behaviour.md#where-notices-go).

Replies that explain the setting, for example:

> Notices: the telegram chat where you sent /sentrook notify here (set by command). When a scheduled job or another
> run nobody watches tries something Sentrook wants you to check, Sentrook stops that call and tells you there.

> Notices not set: a call held on a scheduled job or another run nobody watches is announced only in the chat the
> job delivers to, or in your direct message where Hermes can address you; otherwise it is held silently. In a
> direct message with the agent, send /sentrook notify here.

### attended

Lists and changes the platforms where a person answers Hermes's approval prompts, besides the chat platforms and apps.

- Syntax: `/sentrook attended add|remove|list [platform] [--confirm]`

| Form | Effect |
| --- | --- |
| `add <platform> --confirm` | A review on that platform shows an approval prompt instead of holding the call. This loosens Sentrook |
| `add <platform>` | The reply only warns; nothing changes |
| `remove <platform>` | Its reviews are held again |
| `list` | What is added and where it came from: `attended_platforms` in the config, or set by command |

- Which platforms can and cannot be added: [Attended platforms](behaviour.md#attended-platforms).
- An unknown name → refused, with the list of known platforms.

Example: `/sentrook attended add api_server --confirm`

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
- Sent without `add`: your user id and display name on the platform.
- `add <address> --confirm` sets an address of yours that Hermes does not know, such as your email or an account on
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
- Who / where: owner; your direct message with the bot. Refused in a group chat or server channel.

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

### Trusted folders

A `folder` grant marks one folder of instructions as yours. Without it, whatever the agent reads counts as outside
content, and once a chat has read text that gives the agent orders, Sentrook is stricter with the calls after it.

```
/sentrook grant folder ~/src/my-jobs
/sentrook grant folder ~/src/my-jobs --follow origin/main
```

Effect: a file there that the agent reads, unchanged since you set the grant, is read as your own words, as the
agent's own instruction files are.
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

- a read with `read_file`;
- a `terminal` command that only reads that one file and succeeds: `cat F`, `head F` or `tail F` (with `-n N` at most),
  or `sed -n '1,60p' F`, optionally after `cd <folder> &&` and with `2>/dev/null`.

Not trusted, and read as outside content:

- a file edited since the grant was set;
- a new or untracked file;
- a symlink that leads out of the folder;
- a read by a relative path;
- a read whose text is not the file's (a terminal backend in a container or on another machine reading its own copy);
- a command that does anything else as well (`cat AGENTS.md && git status`, a pipe, a second file).

`--follow origin/main`, in a git repository only:

- A file is trusted when it matches the tip of `main` on that remote, at the address the remote had when you set the
  grant.
- The plugin asks the remote itself, at most every five minutes, and the commit must have been fetched.
- Anyone who can push to that branch then decides what is trusted. Use it only for a branch you, or reviewers you
  trust, control, and never one the agent can push to.

Where it is set:

- Set only with `/sentrook grant` or from `/sentrook setup`, where the agent may suggest one.
- A folder grant in the plugin's config is never sent.
- Sentrook never suggests one on a review.

When Sentrook names a folder to trust:

- A scan finds orders in what the agent read, that included an instruction file (`AGENTS.md`, `CLAUDE.md`,
  `.cursorrules` and the like), and no folder grant covers it → `/sentrook status` names that file's folder and the
  command to trust it, for two weeks, and `/sentrook why <held call id>` does too for a call held in that chat.
- Nothing is set until you run the command.
- A folder the grant would refuse is never named.

### Trusted scripts

A `script` grant lets one script of yours run without a review, called the way you allow. Nothing in a command shows
what a script does, so without it a scheduled job that runs one can be held each time.

```
/sentrook grant script ~/tools/report.py --args "--check"
/sentrook grant script ~/tools/google.py --args "calendar list *"
/sentrook grant script ~/tools/google.py --args "send --to me@example.com *"
```

Effect: such a run is not held for being unfamiliar, for what it might send, or because the agent read a page that
told it to run it. Sentrook's floors still apply (an SSH key in the arguments, say), and every other call is checked
as before.

What `--args` covers:

- No `--args`: the script with no arguments, and nothing else.
- Words without a `*`: exactly those arguments, in that order.
- A `*` as a whole word: any arguments from there on, or none, more options included. `send --to me@example.com *` also
  covers a second `--to`.
- A `*` inside a word: any text there (`--start=*`).
- Several grants on one script add up. Set the same script and arguments again to replace a grant.

With a `*`, the agent chooses part of the command, and a web page or message it reads could influence that choice.
Sentrook has not read the script, so it cannot tell you what it is able to do. It shows this warning and sets nothing
until you send `/sentrook grant confirm <code>`, within 15 minutes.

Which commands it covers: the script and nothing else.

- The script by its full path, `~/…` or `$HOME/…`, or by a relative path after `cd <folder> &&` in the same command, with
  that folder written in full. No `..` in either.
- `python` or `python3` (not for a `.sh` file), or `bash` or `sh` (not for a `.py` file) in front, without options, or
  the script run by its own path.
- After it: `2>&1` or `2>/dev/null`, then `| head` or `| tail`.
- Not: a second command, another pipe, a redirect to a file, a variable, `$(…)`, a wildcard outside quotes, or a
  variable set in front (`PYTHONPATH=… python …`).

When it stops applying:

- A file in the script's folder changes, is added or is removed. Every file there is recorded when you set the grant
  (sha256, at most 500 files and 20 MB) and read again on every run, `__pycache__` included. Run the script once before
  you set the grant, so Python's own files are there, and keep logs and data somewhere else. Set the grant again after
  a change.
- An earlier command changed the shell: it exported `PATH`, `PYTHONPATH`, a proxy or the like, or activated an
  environment. Hermes carries exported variables from one command to the next, and shares one shell between its cron
  jobs, and between an agent and its sub-agents. What your own login files set is fine.
- A login file (`~/.bashrc`, `~/.profile`, or one they load) changed since you set the grant, or the `python` or `bash` it
  runs with was replaced, as an update does. Set the grant again.
- Another call in the same step runs a command or changes a file.

When the files or the shell are the reason, `/sentrook why <id>` on that call says which.

Where it is set:

- Only with `/sentrook grant`. The agent can give you the command, but not propose it in `/sentrook setup`, and a script grant in
  the plugin's config is never sent.
- Refused: a system program, a link to a script (name the real file), arguments that hold a key, a script in your home
  folder itself or in Sentrook's folder, and any script while Hermes runs commands in a container or on another
  machine, where Sentrook cannot check the files. Also when your login files give every shell a different `PATH`, as
  some version managers do: Sentrook could not tell that from a changed shell.
- On the command line, write the arguments with `=`: `hermes sentrook grant script ~/tools/report.py --args="--check"`.

Trust only a script you know. Anything elsewhere that the script uses (a library, its settings, another program it runs)
is not checked.

### Scope and expiry

Every grant covers every session, cron jobs and subagents included, and lasts until you revoke it. That holds however
you set it: with `/sentrook grant`, from `/sentrook setup`, or with
**Always** on an approval prompt that names a grant (your own message, not a group chat).

- `--expires` sets an end date, on `/sentrook grant` and on `/sentrook setup apply`. A grant the agent proposed with an end
  date keeps it, and the setup list shows it.
- **Session** on an approval prompt is the one exception: its grant covers that session only.
- Grants in the config and channel bindings last until you remove them.
- Grants set before this version keep the scope and end date they had. `/sentrook grants` shows both: one marked
  `session` covers only the session it was set in, and one that has ended says `expired` until it is taken off the
  list. Set the grant again to make it last.
- Look through `/sentrook grants` from time to time, and revoke what you no longer need.

### When Sentrook suggests a grant

- A review is caused by something a grant would cover, such as a host Sentrook has not seen before → the approval
  prompt names the grant: what answering **Always** would also set, or the command that sets it, for example
  `/sentrook grant destination api.example.com`.
- A review is caused by a key going to its own service → the suggestion is a `credential` grant
  (`/sentrook grant credential MY_SERVICE_TOKEN@api.myservice.example`).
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
| Your own message, in a direct chat or in a group or channel you write in | On the prompt |
| A cron job Hermes started itself | Only through its held call: `/sentrook why <id>` names the grant, the job it came from and the command that sets it. Answering the hold never sets it |
| Someone else's message, a subagent or a webhook | None |

- What an approval answer sets when a grant is suggested: [Scope and expiry](#scope-and-expiry), and
  [Answers](behaviour.md#answers) for when the answer is offered.
- `/sentrook why` lists every grant Sentrook suggested for a scan.

### Examples

| You want the agent to | Grant |
| --- | --- |
| Call your company's own APIs and email your team | `/sentrook grant destination *.example.com` (covers `example.com`, its subdomains and `@example.com` addresses) |
| Post to one webhook or partner API | `/sentrook grant destination hooks.partner.example` |
| Keep notes in a folder | `/sentrook grant file /home/you/notes/* --allows read,write` |
| Write a nightly report | `/sentrook grant file /srv/reports/* --allows write` |
| Work on a client's site for the afternoon | `/sentrook grant destination *.client.example --expires 4h` |
| Let it clear out a scratch folder | `/sentrook grant file /home/you/scratch/ --allows delete` |
| Use your team's MCP servers | `/sentrook grant provider npm:@yourteam/` |
| Run install scripts from a GitHub repository you trust | `/sentrook grant repo github.com/yourteam/tools` |
| Use your own API key with the service it is for | `/sentrook grant credential MY_SERVICE_TOKEN@api.myservice.example` |
| Follow the instructions you keep in your own repository | `/sentrook grant folder ~/src/my-jobs` (see [Trusted folders](#trusted-folders)) |

### Grants and bindings in config

Grants and bindings can also live in `config.yaml`, where the commands show them as read-only.

- A config grant applies in every session until you remove it, so it needs no `scope`.
- A config grant with scope `session`, or with a scope Sentrook does not know → never sent: it has no session to
  apply in.
- A config destination too broad to take (`*.com`) → never sent.
- The other grants still apply. `/sentrook grants`, `/sentrook status` and `hermes sentrook verify` flag the ones never sent.
- A config grant has no end date. For one that ends by itself, use `/sentrook grant` with `--expires`.

```yaml
plugins:
  entries:
    sentrook:
      settings:
        channel_bindings: ["discord:#daily-brief"]
        grants:
          - {kind: destination, pattern: "*.example.com"}
          - {kind: file, pattern: "/home/you/notes/*", allows: [read, write]}
```

Restart after editing.

## Channel binding patterns

To find the value to bind, read the channel as Sentrook saw it: `/sentrook history`, then `/sentrook why <id>`. The
channel is listed under `entities`.

| Pattern | Covers |
| --- | --- |
| The value under `entities`, such as `discord:#daily-brief` | Exactly that channel |
| `#daily-brief` | That channel on any platform, however a send writes it: `#daily-brief`, `channel:daily-brief` or `discord:#daily-brief` |
| `discord:#daily-brief` | That channel on Discord only, including a send that names Discord in its own argument: `{channel: discord, target: "#daily-brief"}` |
| `discord:*` | Every Discord channel a send delivers to |

Not covered by any binding: a direct message (`user:`, `dm:`, an `@handle`), an email address, or anything else the
call reaches.

Never applies:

| Pattern | Why |
| --- | --- |
| `*`, `#*` | Matches every channel |
| `ab` | Too short to be sent with a scan |
| `*.com`, or a bare name with a wildcard such as `daily-*` | Too broad to be sent: it would match hosts too |

`/sentrook bind add` and `/sentrook bind list` say when a binding can never apply, and `hermes sentrook verify` does for the
bindings in `config.yaml`.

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
- Without `--confirm`, `add` shows its warning.
- Ids are the ones the chat app uses. In Discord, turn on Developer Mode and use **Copy Channel ID** or
  **Copy User ID**; for a server, right-click the server icon and use **Copy Server ID**.
- A trusted message is scored well below a stranger's, above your own. Sentrook's floors still apply.
- A snooze covers only your own messages, never a trusted member's.
- Hermes does not tell plugins a member's roles, so a role cannot be trusted: trust the chat or each person.
- The settings `trusted_chats` and `trusted_senders` hold more that only the config can change.
- Every change is written to the traffic log, naming the platform, never the id.
- Sentrook blocks the agent from changing who is trusted itself, by its settings file, Hermes's `config.yaml` or an
  `.env` file.
- The agent may suggest a trusted chat or user on your setup list
  ([`sentrook_propose_setup`](#sentrook_propose_setup)), only when you ask it in a direct message. You set it with the
  list's code.

### Trusted servers

- A message matches when Hermes reports that server for it → direct messages from its members are not covered.
- A channel id is never taken for a server id.
- Only Discord servers can be trusted this way for now; on other platforms trust each chat.
- `hermes sentrook verify` fails a trusted server if this Hermes cannot say which server a message came from.
- Trust a server only when you know every member and who can join it.

### Reviews in a trusted chat

| Chat added | A member's call that needs review |
| --- | --- |
| Without `--owner-only` | Asks in the chat. Any member Hermes lets answer may approve, unless you narrow that with `approvals.approvers` in Hermes's config. A **Session** answer there covers the same job for that chat, but never sets a grant |
| With `--owner-only` | Does not run. The agent says in the chat that it is waiting for you, and you get a notice where notices go. `/sentrook allow <id>`, from a direct message or the terminal, lets that exact call through once when the agent tries again. Sentrook tells the agent in the chat that it may, where [notes into a session](settings.md#notes-into-a-session) are on |

- Your own messages in an `--owner-only` chat still ask in the chat.

### What is logged about a group chat

- Each scan in a group chat is logged with the chat's id and a keyed fingerprint of who wrote, never their id or
  name. The setup report's list of group chats is built from this.
- A check you send with `/sentrook report <id>` is built from that record and stripped on your machine first; the send
  screen shows exactly what goes.

## The setup list

`/sentrook setup` lists bindings and grants you could set. Nothing on the list is set until you apply it.

| Source | Items | Marked |
| --- | --- | --- |
| Your config | A channel binding for each cron job that delivers to a chat room not bound yet (`deliver: discord:#daily-brief` in `~/.hermes/cron/jobs.json`). A provider grant for each MCP server in `mcp_servers` that no grant covers | Cron jobs can be changed by the agent, and the item says so: check the channel is one you chose |
| Reviews you approved | The grant Sentrook suggested on at least two reviews you approved in the last 30 days, from your own message, in a chat where the scanner saw no content trying to steer the agent | How many reviews, and when the last one was |
| The agent | Items the agent proposed with [`sentrook_propose_setup`](#sentrook_propose_setup) | "not seen yet" unless reviews you approved back them; the agent's reason shown last, as a quoted note |

- Reviews count for the exact grant only: a broader pattern never inherits the count.
- With the traffic log off, there is no evidence to count.

Sentrook describes each item in its own words, with how long it lasts and warnings to check:

- a name with characters that are not plain ASCII, shown with its registrable domain;
- deleting files;
- your whole home folder;
- a whole package registry;
- something a grant already covers, with the date when that grant ends, if it does;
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
- How long each applied item lasts: [Scope and expiry](#scope-and-expiry).
- Applied grants list in `/sentrook grants` and record where they came from.
- Applying an item you already have a grant for moves that grant's end date to what you applied, or removes it. A
  grant that already lasts longer is left as it is, and the reply says how long it lasts.
- Sentrook still decides whether a pattern is too broad to relieve anything.
- Once you have set items from the list, Sentrook records that setup is done: `status` says `setup: done`.

## Agent skills

The plugin gives your agent two skills, which Hermes lists while the plugin is enabled (read-only, and not copied into
`~/.hermes/skills`).

| Skill | Purpose |
| --- | --- |
| `sentrook:sentrook-guide` | How Sentrook works, so the agent can explain an approval prompt, a block, a held call or a notice, and point you to `/sentrook why` and `/sentrook report` |
| `sentrook:sentrook-setup` | Setting Sentrook up with you |

The setup skill runs when you ask the agent to help you set up Sentrook.

Best in the terminal (`hermes chat`), the TUI or the desktop app, not a chat app, so a step Sentrook asks about cannot
leave you stuck.

1. It checks the setup with `hermes sentrook verify`.
2. It works out what is routine from its own scheduled jobs, skills, MCP servers and what you ask of it.
3. It shows you a short list to keep or drop, asking once whether anything else should not need approval.
4. It adds what you keep to your `/sentrook setup` list with `sentrook_propose_setup`.
5. It asks you to send `/sentrook notify here`, and sends you to `/sentrook setup` to read and set the items.

- Later, if your regular work gets blocked, ask it to help set up a grant: it sends you back to `/sentrook setup` or
  finds the grant with `/sentrook why`.
- Once `status` says `setup: done`, the agent does not bring setup up again in another chat. Ask it when you want to
  go through setup again.
- The agent never runs those commands itself, `/sentrook setup apply` included, and Sentrook refuses them if it tries.
- `/sentrook` replies go to you, not to the model: show it what `/sentrook why` says when you want its help with one
  scan.

Hermes's system prompt also gets a short section with the rules the agent follows whether or not it opens a skill:

- never run the commands that change Sentrook;
- never edit its settings or folder;
- never disable the plugin;
- never retry a blocked or held call reworded;
- never say setup still needs doing once `status` says it is done.


## Agent tools

The plugin gives the agent two tools. Both answer in the same places.

- Answers: only your own message in a direct chat or on the local terminal. Hermes turns plugin tools on everywhere,
  so Sentrook itself decides.
- Elsewhere (a group chat, a cron job, a subagent, a webhook or the API server, Hermes's background review, or with
  [`plugins.isolation: host`](settings.md#plugin-isolation)) the whole answer is "Setup needs the owner in a direct
  chat."

### sentrook_setup_report

Read-only. The setup skill uses it at check-in and after you apply setup, since your `/sentrook setup` replies go to
you, not to the agent. It changes nothing.

Returns:

- what your last `/sentrook setup apply` set, counted by kind (how many destinations, folders, channel bindings and so
  on, how many were already set and how many could not be set);
- whether a setup list is still waiting to be applied;
- whether setup is done, what is set and what is missing;
- the grants Sentrook suggested on reviews you approved at least twice, marked covered when a grant already lets them
  through;
- the reviews you approved at least twice with nothing to suggest, by tool;
- the API key names Sentrook saw sent only to their own service;
- for each platform Hermes's gateway connects, whether Sentrook's approval buttons reach you there: chat platforms
  need nothing, Feishu needs its card callback, the API server and webhooks hold reviews for you;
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

Takes: up to 20 items at a time, each with a short reason: a service, a folder, a key name, a channel a job posts to,
a group chat or person you know.

| Item | Result |
| --- | --- |
| One that `/sentrook grant` or `/sentrook bind add` would accept | Added |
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
- The agent's reason never counts as evidence: an item stays "not seen yet" unless reviews you approved back it.
- The chat had read something no scan had seen yet when the agent proposed (a page fetched just before, say) → each of
  its items says Sentrook could not check what the chat read just before.
- Called anywhere it does not answer → nothing is stored.

Logged as: a `setup_proposal` record in the traffic log, with its session and item count.

## Dashboard

`hermes dashboard` gets a read-only **Sentrook** tab.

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
- It reads the traffic log of the profile the dashboard is showing.
- `/sentrook dismiss <id>` (or `/sentrook dismiss all`) takes held calls off the waiting list without answering them.
- Click the waiting list's heading to fold it away. The tab remembers that in your browser until something newer is
  waiting.

Search: by tool name, outcome, time window or minimum risk.

- The traffic log has no index: a search reads it backwards from the newest line, skipping lines outside the time
  window without parsing them. A time window makes searches faster.
- A search reads at most the whole log at its configured size (twice `traffic_log.max_bytes`, up to 256 MB) and says
  when it stopped early.

**Show the call** masks secrets, cuts very long text, and shows file contents, messages and commands as the agent
wrote them, with old and new text side by side for a change to a file.
To hide calls: [`hide_tool_calls`](settings.md#hide-tool-calls).

Access:

- The tab appears once the plugin is enabled (`plugins.enabled`).
- After installing or updating the plugin, restart `hermes dashboard`.
- The Hermes desktop app does not show dashboard tabs.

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
