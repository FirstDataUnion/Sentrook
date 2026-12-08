# Sentrook for OpenClaw

The Sentrook plugin scans each tool call your OpenClaw agent is about to make (shell commands, file reads and
writes, web fetches, messages and so on), in the context of what you asked for and what the agent did on the way.
Depending on the risk score it allows the call, asks you to approve it, or blocks it.

This guide installs Sentrook in **enforce mode**, where it protects the agent from the first call. To try it without
it ever blocking or asking, use [observe mode](#observe-mode) instead.

The plugin is a beta (2.0.0-beta). Report problems at <https://github.com/FirstDataUnion/Sentrook/issues>.

## Requirements

- OpenClaw **2026.9.5 or newer** (`openclaw --version`). Tested on 2026.9.5 and 2026.12.3. Older releases refuse
  to install the plugin.
- A shell on the machine that runs the OpenClaw gateway, as the user that runs it.
- A FIDU account. It is free, and you can create one while signing in (step 3).

OpenClaw keeps its files in `~/.openclaw` unless `OPENCLAW_STATE_DIR` or `OPENCLAW_HOME` says otherwise. The
paths below assume the default; substitute yours if it differs.

## 1. Let Sentrook see your requests

```bash
openclaw config set plugins.entries.sentrook.hooks.allowConversationAccess true
```

This lets the plugin read what you asked the agent for. Without it Sentrook cannot tell whether a call matches your
request: scores are less accurate and more routine work asks for approval.

Until the plugin is installed, OpenClaw warns `plugin not found: sentrook (stale config entry ignored …)`. That is
expected; the setting is kept and applies once the plugin is installed.

## 2. Install

```bash
openclaw plugins install npm:@firstdataunion/sentrook-openclaw --force --accept-capabilities
```

- `--force` confirms a source outside ClawHub; OpenClaw warns that the package is "outside ClawHub review".
- `--accept-capabilities` accepts the hooks the plugin declares: it reads tool calls before they run and their
  results after.

The output ends with `Installed plugin: sentrook`. Then make sure it is enabled (a plugin that was installed before
comes back disabled) and restart the gateway:

```bash
openclaw plugins enable sentrook && openclaw gateway restart
```

From now until you sign in (next step), Sentrook cannot check any call. With the default `onScanError: review`, it asks you
about each tool call where you can answer and blocks it where nobody can (cron jobs, for example); it never lets a
call through unasked. Each prompt and block tells the agent, and you, to send `/sentrook-login` to the agent in a
direct message or run `openclaw sentrook login`.

## 3. Sign in

```bash
openclaw sentrook login
```

It prints a link and a code. Open the link on any device (your phone is fine), sign in to your FIDU account or
create a free one, check that the code on the page matches the one in your terminal, accept the terms and what is
sent (see [What is sent](#what-is-sent)), and click **Approve**. No credentials are issued until you accept. The
command then saves this machine's scan credentials to `~/.openclaw/.env` (readable only by you), prints what is sent,
the privacy policy, the terms and how to stop (with the terms version you accepted, when the identity service gives it), and
runs the checks from step 4. There is nothing to copy.

- If OpenClaw runs in Docker, run it inside the container: `docker compose exec <service> openclaw sentrook login`.
- The machine is listed in your account as `OpenClaw on <hostname>`; `--name <label>` picks another name.
- If the credentials are already set somewhere that wins over `.env` (plain values in the plugin config, or the
  gateway's own environment, such as `docker run -e`), the command says where and stops: remove them there first.
- Signing in again from the same machine replaces its credentials rather than adding new ones. Restart the gateway
  afterwards (`openclaw gateway restart`) so it uses them; the command says so when it is needed.
- Your account can have 5 Sentrook connections. To remove one, use the **Sentrook** tab at
  <https://identity.firstdataunion.org/dashboard>.
- If you withdraw consent on the FIDU portal, the identity service stops accepting this machine's credentials. A token
  already issued keeps working until it expires; after that no call is scanned, and you get one
  notice saying so (see [When the scan service fails](#when-the-scan-service-fails)). Run `openclaw sentrook login`
  (or send `/sentrook-login`, below) again to reconnect.

### Sign in from a chat

If you talk to OpenClaw only from a chat app and have no terminal on the gateway machine, send `/sentrook-login` to
the agent in a direct message (or in the Control UI). The reply gives the same link and code; approve as above.
Sentrook saves the credentials to `~/.openclaw/.env` and uses them at once, with no gateway restart, then says in the
same chat that it is connected, naming the FIDU account that approved it when the identity service gives one
(masked, such as `m…@example.com`). `/sentrook status` shows that account too, after either way of signing in, as
long as those are the credentials the gateway uses (not after you set others by hand, or while a sign-in on the
machine waits for a gateway restart).

- Only you can use it (OpenClaw's owner check, as for the other owner commands), and only in your direct message or
  the Control UI: in a group or channel room it is refused, so the link never reaches a room. Cron jobs, heartbeats,
  subagents and the agent cannot run it, and if you stop being the owner before you approve, nothing is saved.
- One sign-in waits at a time: sending it again shows the same link. `/sentrook-login cancel` stops it; a code that
  expires stops it too, and nothing is saved. A cancel that arrives while the identity service is already answering
  cannot stop it: if you had approved, the identity service has replaced this machine's earlier credentials, so
  Sentrook keeps the new ones and says so.
- In the Control UI Sentrook cannot send a message afterwards: `/sentrook status` shows a sign-in that is waiting
  and, for a day, how the last one ended if it did not connect.
- If the credentials are set somewhere that wins over `.env`, it says where and starts no sign-in, as the command does.
  If the gateway still uses credentials from `.env` that `openclaw sentrook login` has since replaced, it says to
  restart the gateway instead.

### Set the credentials by hand instead

If you prefer not to sign in from the command line:

1. Sign in at <https://identity.firstdataunion.org>, open the **Sentrook** tab and click **Create Credentials**.
   Copy the **Client ID** and **Client Secret** somewhere private; the secret will not be shown again, and it is a
   password: never paste it into a chat with your agent.
2. Add them as two lines at the end of `~/.openclaw/.env` (create it if it doesn't exist), then
   `chmod 600 ~/.openclaw/.env`:

   ```
   SENTROOK_SCAN_CLIENT_ID=your-client-id
   SENTROOK_SCAN_CLIENT_SECRET=your-client-secret
   ```

3. Optionally point the plugin at them with references in `openclaw.json` (the values stay in `.env`, which the
   agent cannot read through config; the plugin also finds the two lines without them):

   ```bash
   openclaw config set plugins.entries.sentrook.config.clientId --ref-provider default --ref-source env --ref-id SENTROOK_SCAN_CLIENT_ID
   openclaw config set plugins.entries.sentrook.config.clientSecret --ref-provider default --ref-source env --ref-id SENTROOK_SCAN_CLIENT_SECRET
   ```

4. Restart the gateway.

## 4. Check the setup

```bash
openclaw sentrook verify
```

Every line should start with `ok`, and `policy` should show `mode=enforce`:

| Failing line | Fix |
| --- | --- |
| `credentials` | Not signed in: run `openclaw sentrook login` (step 3), then restart the gateway, or send `/sentrook-login` to the agent in a direct message. |
| `token mint` | The credentials were revoked or are wrong: run `openclaw sentrook login` again, then restart the gateway, or send `/sentrook-login` to the agent in a direct message. |
| `scan URL`, `OIDC issuer`, `Rookery URL` | A custom endpoint is set that the plugin refuses (see [Settings](#settings)). Remove it. |
| `scanner health` | The scan service is unreachable from this machine. Check outbound HTTPS to `sentrook.firstdataunion.org`. |
| `settings` | A setting in `plugins.entries.sentrook.config` that Sentrook cannot read as written: a misspelt key, a value of the wrong type or out of range. The line names each one and what is used instead; fix them (see [Settings](#settings)). |

`openclaw plugins list` should show `sentrook` as enabled, with a 2.0 version.

## 5. First scan

Ask the agent for something small that uses a tool, such as "list the files in your workspace". Then look at what
Sentrook recorded:

```bash
openclaw sentrook history 5
```

Each row is one scan: time, tool, risk score, the action Sentrook took, and the review outcome.
`openclaw sentrook why last` shows the most recent scan in detail: risk, tier scores, reason codes and the entities
it found (hosts, files, recipients, channels).

If the history is empty, the agent has not made a tool call since the restart.

### Approval cards in chat apps

Do your first setup with the agent in the Control UI (`openclaw dashboard`) or the terminal (`openclaw tui`), not in
a chat app. When Sentrook asks about a call, OpenClaw shows an approval card, and in Discord, Telegram, WhatsApp and
Signal it does so only once the app is set up for it. Until then, a call Sentrook asks about there is refused, setup
steps included. Slack shows the card in the same chat with nothing to set.

Your approver is the account in `commands.ownerAllowFrom` (OpenClaw fills it when you approve the first pairing) or
the app's own `execApprovals.approvers`. Discord also needs its cards switched on:

```bash
openclaw config set channels.discord.execApprovals.enabled true
```

Only if `commands.ownerAllowFrom` does not already name your account on that app, set it as the approver (Telegram's
cards are on by default and need only this; use `discord` in place of `telegram` for Discord):

```bash
openclaw config set channels.telegram.execApprovals.approvers '["<your Telegram user id>"]'
```

WhatsApp and Signal need the cards forwarded to the chat the request came from (Signal also needs you in
`channels.signal.allowFrom`):

```bash
openclaw config set approvals.plugin.enabled true
openclaw config set approvals.plugin.mode session
```

Restart the gateway if the command says so (`openclaw gateway restart`). The setup skill (see
[Agent skills](#agent-skills)) checks this first and gives you the commands; it never changes these settings itself.
OpenClaw's own guide has the details: [Exec approvals](https://docs.openclaw.ai/tools/exec-approvals).

### Setup mode

A new install starts in setup mode at its first successful scan in enforce mode, for one hour, so the setup
conversation is not stopped by approval cards that cannot reach you yet. While it is on, a call on your own message
that Sentrook would ask about is allowed and logged instead (`snoozed`, with `snooze_scope: "setup"` in the traffic
log; `/sentrook-history` and the dashboard say "setup mode"). Blocks still stop, and so do reviews the scanner
enforces, changes to Sentrook itself and actions you were already asked about with a snooze's warning; calls on anyone
else's message or on email, SMS, IRC and ntfy (whose senders anyone can claim to be), cron jobs, subagents,
heartbeats, webhooks and background saves are as without it. It works like a snooze on every session, so
`/sentrook-snooze status` and `/sentrook status` show it and `/sentrook-snooze off` ends it at once.

It ends early once setup is complete: signed in, not in observe mode, a [notice target](#commands) set, and approval
cards known to reach you in every chat app that is on. A chat app Sentrook cannot check keeps it to its hour. The
agent's replies to you carry one line from Sentrook when it starts and when it ends: in your own direct message, how
long it lasts and how to end it, then what is still missing for that chat app; in a room, only that Sentrook is
connected or that setup mode ended, and the details follow in your direct message.

It comes once per install: signing in again starts no second one, and an install that was used before (an update:
earlier scans, grants, an Always answer, the setup screen applied or a notice target) gets none. In observe mode it
waits for your first scan in enforce mode. Set `SENTROOK_SETUP_WINDOW=off` in the gateway's environment to start
without it.

In a chat app, OpenClaw marks a message as yours only when `commands.ownerAllowFrom` names your account on that app.
OpenClaw fills it when you approve your first pairing in a direct message; if you talk to the agent only in a server
channel or group, add yourself before you start, or setup mode (like a snooze) does not cover your messages there:

```bash
openclaw config set commands.ownerAllowFrom '["discord:<your Discord user id>"]'
```

The Control UI and the terminal count as you without it.

## 6. Tell Sentrook what is normal for you

Sentrook doesn't know which destinations and files are routine for your deployment, and it does not work this out
by itself over time: approving the same kind of call again and again does not make it ask less. What makes routine work stop
asking for approval is two things you set, with `/sentrook-setup apply`, `/sentrook-bind` and `/sentrook-grant`, or by
**Allow always** on an approval card that offers it (a grant for 30 days):

- **Channel bindings**: the channels this deployment normally delivers to, such as the chat your daily report goes
  to. A send to a bound channel is not treated as an unfamiliar destination.
- **Grants**: hosts, email domains or channels the agent may send to (`destination`), files or folders it may
  read, write or delete (`file`), the MCP servers or plugins it may use (`provider`), and which API key belongs to
  which service (`credential`).

Neither ever lowers a scanner floor (reading your SSH keys and sending them somewhere is blocked whatever you grant),
and a file grant never covers a call that also sends data off the machine. You don't need a grant to send to a
destination you name yourself in your request: Sentrook already takes that into account.

You don't have to work these out in advance. When a review is caused by something a grant would cover, such as a
host Sentrook has not seen before, the approval card ends with the command that would let calls like it through next
time, for example `/sentrook-grant destination api.example.com --persistent --expires 30d`. Sentrook only suggests a
grant after checking that, with it, the same call would score below the review line; it never suggests one for a
known-bad or look-alike host, for something that content the agent read put in front of it, for a file being sent
out of a session that has read content trying to instruct the agent, or for a call with a clear attack signal, and it
suggests trusting a new tool provider only when you asked for the work in your own chat. It suggests a grant only for
a call that came from your own message (or a run OpenClaw marks as yours), or from a cron job or heartbeat OpenClaw
started itself; someone else's message, a subagent or a webhook or event run gets none. A cron job's or heartbeat's
suggestion reaches you only through its held call: `/sentrook-why <id>` names the grant, the run it came from and the
command that sets it; answering the hold never sets it, so you decide whether to trust it for every job. A suggestion is a good guess, not a promise: Sentrook's judge sees
the grant on the next scan too. When you asked for the work yourself (your own message, not a group chat), the card also offers
**Allow always**, which allows the call and sets that grant, persistent for 30 days. `/sentrook-why` lists every
grant Sentrook suggested for a scan.

Run these commands from your own direct message to the agent, the Control UI or the machine (see [who may run
them](#commands)). In chat
the commands are `/sentrook-bind`, `/sentrook-grant` and so on. On the command line they are `openclaw sentrook bind`,
`openclaw sentrook grant` and so on, with patterns in quotes so the shell leaves the `*` alone:
`openclaw sentrook grant file '/home/you/notes/*' --allows read,write --persistent`.

### Set up with /sentrook-setup

`/sentrook-setup` lists bindings and grants you could set to stop routine work asking, found in your config, in
grants it suggested on reviews you approved and in what the agent proposed. Nothing on the list is set until you apply it,
with one command:

- **From your config**: a channel binding for each cron job that announces to a chat room not bound yet (a
  `delivery` with `mode: announce`, a `channel` and a room in `to`), and a provider grant for each MCP server in
  `mcp.servers` that no grant covers. Cron jobs can be changed by the agent, so these items say so: check the channel
  is one you chose.
- **From reviews you approved**: the grant Sentrook suggested on at least two reviews you approved in the last 30
  days, from your own message, in a chat where the scanner saw no content trying to steer the agent. Only that exact
  grant counts: a broader pattern never inherits the count. With the traffic log off, there is no evidence to count.
- **From the agent**: items the agent proposed with its `sentrook_propose_setup` tool (see "The agent's setup
  proposals" below), marked "not seen yet" unless reviews you approved back them, with its reason shown last as a
  quoted note. A proposal lasts a day.

Sentrook describes each item in its own words, with how long it lasts and warnings to check (a name with characters
that are not plain ASCII, shown with its registrable domain; deleting files; your whole home folder; a whole package
registry; something a grant already covers; an agent proposal from a chat that had read content trying to steer it):

```
3. Send data to `api.example.com`, from any chat or job, until you revoke it.
   Sentrook suggested this in 3 reviews you approved, the last one 2 days ago.

To set them all, send: /sentrook-setup apply 4821
To set some, list their numbers: /sentrook-setup apply 4821 1,3
```

The code is new each time you open the list and works once, for 15 minutes, so nothing is set unless you have just
seen the list. OpenClaw keeps a command and its reply in the chat's transcript, so the agent can read the list
afterwards: everything on it is Sentrook's own text, and the code only proves the list was shown in your chat. Grants
backed by reviews you approved last until you revoke them, the others 30 days, and channel bindings until you remove
them; add `--expires 90d` or `--until-revoked` to `apply` to change how long the grants last. Applied grants are
persistent, list in `/sentrook-grants` and record where they came from; applying an item twice sets nothing new.
`/sentrook-setup discard <id>` drops an agent proposal. Sentrook still decides whether a pattern is too broad to
relieve anything.

### Bind the channel a scheduled job reports to

Say a daily-brief cron job posts to a Discord channel and Sentrook asks for approval each time. Find the scan and
read the channel as Sentrook saw it:

```
/sentrook-history
/sentrook-why <id>
```

The channel is listed under `entities`. Bind exactly that value (here, as an example, `channel:1234567890`), then
check it:

```
/sentrook-bind add channel:1234567890
/sentrook-bind list
```

Bindings stay until you remove them (`/sentrook-bind remove channel:1234567890`).

You don't need a binding for the channel a cron job is set up to deliver to (its `delivery.channel` and
`delivery.to`, from `openclaw cron add --announce --channel discord --to <channel id>`): on that job's run, a send
to that channel is not treated as going somewhere unfamiliar on that run. The plugin reads the job's delivery from
OpenClaw's job store when the run starts, so only what the job itself is set to counts, never a channel named in its
task or in anything the run read. Only a channel or group target counts: not a direct message, a phone number or
another person's chat, and not a job with no target of its own (`--channel last`, or no `--to`). It also counts for
nothing once the job is changed during the run (by the agent's cron tool or in the store). The dashboard shows that
relief as a cron job's delivery target.

A binding can also name a channel the way you know it. `#daily-brief` covers that channel however a send writes it
(`#daily-brief`, `channel:daily-brief` or `discord:#daily-brief`). `discord:#daily-brief` covers it on Discord only,
including a send that names Discord in its own argument, as the `message` tool does (`{channel: discord, target:
"#daily-brief"}`). `discord:*` covers every Discord channel a send delivers to. Neither form covers a direct message
(`user:`, `dm:`, an `@handle`), an email address or anything else the call reaches. `/sentrook-bind add` and
`/sentrook-bind list` say when a binding can never apply, and `openclaw sentrook verify` does for the bindings in
`openclaw.json`: one that matches every channel (`*`, `#*`), or one too short to be sent with a scan (such as `ab`), or one too broad to be sent (`*.com`, or a
bare name with a wildcard such as `daily-*`, which would match hosts too).

### Typical grants

A grant set by command covers only the session you set it in unless you add `--persistent`. It does not reach
cron jobs, subagents or other chats, so a grant they need must be `--persistent`.
`--expires` sets an end time. On the command line there is no session: add `--persistent`, or bind the grant to one
session with `--session <ref>`, taking the ref from the `session` column of `/sentrook-history`.

| You want the agent to | Grant |
| --- | --- |
| Call your company's own APIs and email your team | `/sentrook-grant destination *.example.com --persistent` (covers `example.com`, its subdomains and `@example.com` addresses) |
| Post to one webhook or partner API | `/sentrook-grant destination hooks.partner.example --persistent` |
| Keep notes in a folder | `/sentrook-grant file /home/you/notes/* --allows read,write --persistent` |
| Write a nightly report | `/sentrook-grant file /srv/reports/* --allows write --persistent` |
| Work on a client's site for the afternoon | `/sentrook-grant destination *.client.example --expires 4h` |
| Let it clear out a scratch folder | `/sentrook-grant file /home/you/scratch/ --allows delete --persistent` |
| Use your team's MCP servers | `/sentrook-grant provider npm:@yourteam/ --persistent` |
| Run install scripts from a GitHub repository you trust | `/sentrook-grant repo github.com/yourteam/tools --persistent` |
| Use your own API key with the service it is for | `/sentrook-grant credential MY_SERVICE_TOKEN@api.myservice.example` |
| Follow the instructions you keep in your own repository | `/sentrook-grant folder ~/src/my-jobs` (see "Trusted folders") |

An agent that reads an API key from its env file and sends it to the service it belongs to is doing the normal
thing. Sentrook already knows the keys of some common providers and the hosts they go to; for any other
service, a `credential` grant says the same: `NAME@host`, the key's environment name and the service's API host.
The name may end in `*` after three or more characters (`MY_SERVICE_*`), and the host may be `*.example.com` (that
domain and every name under it, but not a shared suffix such as `*.co.uk`). The host must be one the key is sent to:
a credential grant covers only the host it names, so `/sentrook-grant` refuses a cloud's bare shared domain, where no API
answers (`amazonaws.com`, `amazonaws.com.cn`, `on.aws`, `googleapis.com`, `azure.com`, `azure.net`, `windows.net`).
Name the service's API host instead (`AWS_ACCESS_KEY_ID@ce.us-east-1.amazonaws.com`) or a wildcard under your own
name (`AWS_*@*.mybucket.s3.amazonaws.com`). One already in the config or the grants file is left as it is. With it,
sending that key only to that host is not treated as sensitive data
leaving the machine, and the host is not treated as unfamiliar on that call. The key sent anywhere else, written to a
file or printed, sent alongside another secret or file, or sent to a host that content the agent read named, is
still reviewed. A credential grant lasts until you revoke it unless you give `--scope session` or `--expires`. When a
review is caused by such a key going to its own service, the prompt suggests this grant (`/sentrook-grant credential
MY_SERVICE_TOKEN@api.myservice.example --persistent --expires 30d`).

A file grant can use the full path or `~` for your home folder (`~/notes/*`). A `*` matches anything, including `/`.
It also covers a path the agent writes relative to where it works (`notes/a.md`, `../notes/a.md`, or `a.md` after
`cd notes`), read from the command's working folder or else the workspace.
A pattern ending in `/` covers that folder and everything in it. `--allows` must name everything the call does to
the file: deleting it (`rm`, or moving it away) needs `delete`. Without `--allows` a file grant allows reading only.
A provider pattern is the server's package as `/sentrook-why` shows it, for example `npm:@yourteam/notes-mcp@1.4.0`;
ending it in `/` covers the whole scope. A remote MCP server is `remote:` and its host (`remote:mcp.example.com`),
and its host may use a wildcard only as a destination's may (below): `remote:*.example.com` is fine, while
`/sentrook-grant` refuses `remote:*.com`, `remote:*.co.uk` or `remote:*.vercel.app`, and Sentrook ignores such a grant
wherever it comes from. Patterns that would match everything (`*`, `*.*`, `/`) are ignored.
A destination may use a wildcard on a host or a mail domain only as `*.` and one registrable domain
(`*.example.com`, `*.example.co.uk`, `*.myname.github.io`), or as `*.` and a name that never resolves on the public
internet (`*.lan`, `*.local`, `*.internal`, `*.localhost`, `*.home.arpa`, `*.test`, `*.example`, `*.invalid`).
`/sentrook-grant` refuses a wildcard over a top-level domain or a common shared suffix where anyone can get a name
(`*.com`, `*.co.uk`, `*.ne.jp`, `*.github.io`, `*.vercel.app`, `*.amazonaws.com`), a wildcard inside a name
(`api*.example.com`, `daily-*`) and a wildcard address (`192.168.1.*`: write the exact hosts instead), and Sentrook
ignores such a grant wherever it comes from. It knows the common shared suffixes, not every one, so grant a
shared host's own name (`*.myname.github.io`). On AWS (`amazonaws.com`, `amazonaws.com.cn`, `on.aws`) a wildcard must start with your
own bucket, API or load balancer name (`*.mybucket.s3.amazonaws.com`, `*.myapi.execute-api.us-east-1.amazonaws.com`):
a wildcard over a region or a service (`*.us-east-1.amazonaws.com`, `*.execute-api.us-east-1.amazonaws.com`) is
refused, as many AWS customers' endpoints sit there. The same goes for Google Cloud and Azure: a wildcard directly on
`googleapis.com`, `azure.com`, `azure.net` or `windows.net`, or on a domain where each name is a different customer's
app, function or storage (`*.run.app`, `*.cloudfunctions.net`, `*.appspot.com`, `*.azurewebsites.net`,
`*.cloudapp.azure.com`), is refused; one under your own name is fine (`*.myproject.appspot.com`,
`*.myaccount.blob.core.windows.net`). A wildcard in a channel's name (`#daily-*`, `discord:#daily-*`) or
before an `@` (`*@example.com`) is fine. `@example.com` means the same as `*@example.com`: any address at that
domain, not at its subdomains (`@*.example.com` covers those), and the grant is stored as `*@example.com`.
Write a host without a scheme, port or path: Sentrook reads a call's host without its port, so a destination grant
covers the host on every port. `/sentrook-grant` and the agent's setup proposals store `homeassistant.home.arpa:8123` or
`http://homeassistant.home.arpa:8123/` as `homeassistant.home.arpa` and say so, and refuse a URL with a path
(`https://api.example.com/v1`: write `api.example.com`) or with another scheme (`ftp://files.example.com`). A storage
bucket is the host its provider serves it on: `s3://my-bucket` is stored as `my-bucket.s3.amazonaws.com` and
`gs://my-bucket` as `my-bucket.storage.googleapis.com`, and the grant covers copies into that bucket (`aws s3 cp`,
`aws s3 sync`, `gsutil cp`) and no other bucket; a prefix inside it (`s3://my-bucket/exports/`) is refused. A provider
written as a server's URL (`https://mcp.example.com`) is stored as `remote:mcp.example.com`. A grant written with
a port or as a URL that is already in the config or the grants file is listed and sent as its host.
Anyone can publish on GitHub and Hugging Face, so a script fetched from one and run counts as code from an unknown source until a
repo grant covers its repository: `github.com/<owner>/<repo>` (raw.githubusercontent.com and git remotes count as
github.com), `github.com/<owner>/*` for an account, `huggingface.co/<org>/<name>`. The host and owner must be written
out; a release-asset download (objects.githubusercontent.com) names no repository and no grant covers it.

`/sentrook-grants` lists every grant in force with its id; `/sentrook-revoke <id>` removes one set by command.

### Trusted folders

Sentrook treats whatever the agent reads as outside content that may try to steer it, and once a chat has read text
that gives the agent orders, it is stricter with the calls after it. That is right for a web page, and wrong for the
instructions you keep in your own repository: a job's runbook, your project's notes. A `folder` grant tells Sentrook
that one folder is yours:

```
/sentrook-grant folder ~/src/my-jobs
/sentrook-grant folder ~/src/my-jobs --follow origin/main
```

When the agent reads a file there by its full path or a `~/` path, and the file is unchanged since you trusted the
folder, Sentrook reads it as your own words. It relieves nothing else: every call after it is still checked, nothing a
file says lowers a floor, and a chat that had already read untrusted content stays so.

- **What "unchanged" means.** When you set the grant, the plugin records what the folder holds in its own state
  folder: in a git repository, the commit checked out (each tracked file's blob id); anywhere else, the sha256 of each
  file (at most 20,000 files and 200 MB). A file edited since, a new or untracked file, a symlink that leads out of
  the folder, a read by a relative path, and a read whose text is not the file's (a sandbox reading its own copy, or a
  result with a notice added) are not trusted. Set the grant again after you change the folder; it replaces the old
  one.
- **Which reads.** A read with `read`, or an `exec` command that only reads that one file and succeeds: `cat F`,
  `head F` or `tail F` (with `-n N` at most), or `sed -n '1,60p' F`, optionally after `cd <folder> &&` and with
  `2>/dev/null`. A command that does anything else as well (`cat AGENTS.md && git status`, a pipe, a second file) is
  read as outside content, as before.
- **Following a branch.** With `--follow origin/main` in a git repository, a file is trusted when it matches the tip
  of `main` on that remote, at the address the remote had when you set the grant. The plugin asks the remote itself,
  at most every five minutes, and the commit must have been fetched. Anyone who can push to that branch then decides
  what is trusted: use it only for a branch you, or reviewers you trust, control, and never one the agent can push to.
- **Which folders.** Only a folder you write and maintain. The grant refuses `/`, your home folder or one above it, a
  wildcard, a path that is not a folder, and the agent's own folders (`~/.openclaw`, `~/.hermes`) and Sentrook's.
  Sentrook refuses the same again. Do not trust a repository you cloned from someone else, a folder of many projects
  (`~/src`) or a downloads folder.
- **How long.** A folder grant lasts until you revoke it unless you give `--scope session` or `--expires`. It is set
  only with this command or from `/sentrook-setup` (where the agent may suggest one): a folder grant in the plugin
  config is never sent, and Sentrook never suggests one on a review. `/sentrook-grants` shows what each folder grant
  is pinned to.
- **When Sentrook suggests one.** When a scan finds orders in what the agent read and that included an instruction
  file (`AGENTS.md`, `CLAUDE.md`, `.cursorrules` and the like) and no folder grant covers it, `/sentrook-status` names
  that file's folder and the command to trust it, for two weeks, and `/sentrook-why <held call id>` does too for a
  call held in that chat. It is a suggestion only: nothing is set until you run the command, and a folder the grant
  would refuse is never named.

### Trusted people and chats

By default a message from anyone but you counts as a stranger's. When others write to the agent and you know them,
you can tell Sentrook:

```
/sentrook-trust-user add discord:1234 --confirm
/sentrook-trust-chat add discord:5678 --confirm
```

- A **trusted user** (`<platform>:<user id>`) is a person you know. Their messages count as trusted in any chat.
- A **trusted chat** (`<platform>:<chat id>`) is a group chat or server channel where you know everyone who can post.
  Every member's message there counts as trusted, and so does a thread or topic in it. A direct chat is never a trusted
  chat. `discord:server:<server id>` trusts a whole Discord server, every channel and thread in it including ones
  created later. A chat added with `--owner-only` holds its reviews for you (a notice, answered with
  `/sentrook-allow <id>`, which also tells the agent in the chat that it may retry the call: see
  [Held calls](#held-calls-in-cron-jobs-and-subagents)) instead of letting OpenClaw's approvers answer them in the chat.

Trusted is never you. Their messages count as from someone you know, not a stranger, but grants, settings and every
Sentrook command stay yours alone, and Sentrook still stops anything risky. Your own messages stay yours.
`/sentrook-trust-user list` and `/sentrook-trust-chat list` show what is trusted, `remove` undoes it, and
`openclaw sentrook verify` counts them. Only you change these lists, and never from inside a group.

The plugin config can hold the same lists. It also holds trusted chat roles, which no command sets:

- `trustedSenders`: people, as `<platform>:<user id>` entries, the same as `/sentrook-trust-user add`. A bare id
  without a platform also works, but it matches that sender id exactly as written on every platform, so prefer the
  platform form.
  `/sentrook-trust-user list` shows these entries too, and `remove` refuses one: remove it from the config.
- `trustedRoles`: chat role ids. A message from anyone OpenClaw reports as having one of these roles (Discord roles,
  for example: with Developer Mode on, right-click the role and use **Copy Role ID**) counts as trusted, in any chat.
  The trust lists and `verify` do not show roles.
- `trustedChats`: chats, as `<platform>:<chat id>` entries or `{ "chat": "<platform>:<chat id>", "owner_only": true }`.

Each is a list, or one comma-separated string. `SENTROOK_TRUSTED_SENDERS`, `SENTROOK_TRUSTED_ROLES` and
`SENTROOK_TRUSTED_CHATS` work too, and the config value wins.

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

Add only people you know, and only roles whose members you all know. Whoever can write as a trusted user (someone who
takes over their account, say) is trusted too. A role is the widest: everyone given it, now or later, by whoever
manages roles on that server, which may not be you. When you are unsure, leave someone out.

### Or keep them in config

Grants and bindings can also live in `openclaw.json`, where the commands show them as read-only. Grants there apply
in every session until you remove them, so they need no `scope`. A config grant with scope `session`, or with a scope
Sentrook does not know, has no session to apply in and is never sent, and so is a destination too broad to
take (`*.com`), while the other grants still apply; `/sentrook-grants`, `/sentrook status` and `openclaw sentrook verify` flag it. Use
`/sentrook-grant` for a grant in one session.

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

## Commands

The plugin adds chat commands, which OpenClaw answers without sending them to the model, and the same verbs on the
command line as `openclaw sentrook <verb>`.

| Chat | What it does |
| --- | --- |
| `/sentrook status` | Plugin version, mode, thresholds, scan host, whether credentials are set, whether setup is done (you have set items from `/sentrook-setup`), today's checks with the AI model against the [free daily limit](#what-is-sent), held calls (and the one held most often), where notices go, passes and denials, OpenClaw's own saves by outcome, and any settings Sentrook cannot read. That is for you outside a room; anyone else, and anyone in a group or channel room, gets a short form: version, mode and whether the scanner is set up (see below) |
| `/sentrook help` | Lists the commands |
| `/sentrook-login [cancel]` | Sign in from your direct message with the agent or the Control UI (see [Sign in from a chat](#sign-in-from-a-chat)); refused in a group or channel room. `cancel` stops a sign-in that is waiting. Chat only: on the command line, `openclaw sentrook login` |
| `/sentrook-history [n]` | The last n scans (default 10) |
| `/sentrook-why [request_id\|last]` | One scan in detail: the call itself (secrets masked, long text cut; unless `hideToolCalls` is on), what your grants lowered and which parts of the score no grant covers, and the grants that would allow it next time; with the id from a held-call notice, also the hold, the answers it offers and the command of any grant Sentrook suggests |
| `/sentrook-report [request_id\|last]` | Send us a scan that looks wrong, stripped on your machine and shown to you before you confirm (see [Report a wrong scan](#report-a-wrong-scan)) |
| `/sentrook-feedback [show\|on\|off\|forget]` | Usage statistics (see [What is sent](#what-is-sent)): `show` prints the next upload exactly as it will be sent, `off` stops counting and sending, `on` starts again, `forget` deletes the local counts and what our server holds for this install |
| `/sentrook-grants` | Grants in force: from config (read-only) and set by command |
| `/sentrook-grant <kind> <pattern> [flags]` | Add a grant. `kind` is `destination`, `file` or `provider`. Flags: `--persistent` (default is this session only, not cron jobs, subagents or other chats), `--session <ref>` (bind to that session instead, ref from `history`), `--allows read,write` (file only), `--expires 12h` |
| `/sentrook-revoke <id>` | Remove a grant set by command |
| `/sentrook-bind add\|remove\|list [channel]` | Manage channel bindings |
| `/sentrook-snooze [duration\|off\|status] [--all]` | Allow review prompts on your own messages in this session (`--all`: every session) for a while, default 1h, at most 24h; in beta, a block in a chat you attend asks you instead, with a warning, except a change to Sentrook itself |
| `/sentrook-notify here\|off\|status` | Where notices go (held calls, scan failures on unattended runs, [background saves](#background-skill-and-memory-saves)): `here`, sent as a direct message to the agent, sends notices to you in that chat |
| `/sentrook-allow <id> [now\|later\|always]` | Answer a held call by the id in its notice, within 7 days: run the cron job again now and let the call through once in that run (`later`: on the job's next scheduled run instead), or with `always` for 30 days on that job; on a call held with no cron job or other source, let that exact call through once and tell the agent in the session it was held in that it may retry (see [Held calls](#held-calls-in-cron-jobs-and-subagents)) |
| `/sentrook-deny <id>` | Refuse a held call on that cron job for 30 days, with no more notices |
| `/sentrook-dismiss <id>\|all` | Take a held call (or all of them) off the waiting list without answering it, as if it had expired now: nothing is set, so a call like it is held again |
| `/sentrook-approve <id>` | The same as `/sentrook-allow <id>`, kept for one release |
| `/sentrook-passes [revoke <id>]` | The passes and denials your answers set, with their use counts; remove one by its id |
| `/sentrook-trust-user add\|remove\|list [<platform>:<user id>] [--confirm]` | People you know: their messages count as from someone you trust, never as yours (see [Trusted people and chats](#trusted-people-and-chats)); adding needs `--confirm` |
| `/sentrook-trust-chat add\|remove\|list [<platform>:<chat id>] [--owner-only] [--confirm]` | Group chats whose members you all know, the same way; `--owner-only` holds their reviews for you; adding needs `--confirm` |
| `/sentrook-me [add\|remove <address>] [--confirm]` | What Sentrook sends about who you are, so a call that assigns or sends to you where you said "me" (assign it to me, email me) is not read as naming someone else. Your id, display name and username on the channel go by themselves; `add` sets an address of yours that OpenClaw does not know, such as your email or an account on another service, and needs `--confirm`. Only add your own (see [What is sent](#what-is-sent)) |
| `/sentrook-setup [apply <code> [1,3] \| discard <id>]` | What would stop Sentrook asking about routine work, each item described by Sentrook; `apply` with the code the list ends with sets them, `--expires 90d` or `--until-revoked` changes how long the grants last (see [Set up with /sentrook-setup](#set-up-with-sentrook-setup)) |

`openclaw sentrook login` and `openclaw sentrook verify` exist only on the command line. There is no session on the command line, so
`openclaw sentrook snooze` needs `--all` and `openclaw sentrook grant` needs `--persistent` or `--session <ref>`.

**Owner only.** `/sentrook status` and `/sentrook help` are open to anyone who can message the agent, but status
shows the full text only to you outside a room: in your own direct message (a sender in `commands.ownerAllowFrom`,
listed as `<channel>:<id>` or `<id>`), in the Control UI, or as `openclaw sentrook status` on the machine. OpenClaw
does not tell `/sentrook` who the owner is, so in a direct message Sentrook reads that list. An entry with a
wildcard, or an empty list, names no one there, and an owner known only through a linked admin operator profile, or
a Control UI session without `operator.admin`, gets the short form too. Everyone else, and everyone in a group or channel room (you
included), gets the version, the mode and whether the scanner is set up, with no file paths, scan host, held-call
ids or notice chat. The dashed commands run only for the owner, from any of three places:

- **Your own direct message to the agent** on a chat channel: OpenClaw lets the owner (a sender in
  `commands.ownerAllowFrom`, which OpenClaw fills with you when you approve the first pairing, or one linked to an
  admin operator profile) run them there. This is how `/sentrook-notify here`, `/sentrook-allow` and `/sentrook-deny` are meant
  to be used.
- **The Control UI**: the owner's default connection holds the gateway scope `operator.admin` they require, and so
  does anyone holding the shared gateway token. Limited Control UI sessions are refused.
- **The machine**: whoever can run `openclaw` there counts as the owner.

OpenClaw decides who the owner is by the sender, not the room, and keeps a command and its reply in the room's
transcript. So every dashed command refuses in a group or channel room (a private server channel included), even
from you, since its reply (recent scans,
hosts, file paths, reasons, grants, setup codes) would be shown to everyone there; and in a chat it cannot tell from
one: a chat channel with no session key, or the agent's main session when `session.groupScope` routes rooms into it.
This includes a Control UI session that is a room's, and the Control UI on the main session when rooms share it, since
its transcript is theirs too. A thread or topic is the chat it is in: one in your DM works, one in a room is refused.
Run them in your direct message, the Control UI (in a session no room shares) or on the machine instead.
`/sentrook-notify here` also needs a direct message on a chat channel, since that is where it sends notices. Every
attempt, allowed or refused, is recorded in the traffic log (unless you turned it off).

If Sentrook blocks your own setup work, snooze for the duration: while a snooze is on, a block in a chat you attend
asks you instead of stopping. This is beta behaviour, and there are two kinds of prompt, both at critical severity
and both offering **Allow once** and **Deny** only:

- A block the scanner marks as having no clear attack signal (you asked in the chat, nothing came from content the
  agent read, no known-bad or look-alike entity, no retry of a call you denied (unless you asked for it again in a
  later message), no credential leaving for a
  destination you have not named or granted, no floor, and the scan was complete) says "Would be blocked, but a
  snooze is on."
- Any other block, one with a floor or a strong signal included, carries a stronger warning: it names why it would
  be blocked ("Would be blocked because ...") and says "A snooze is on: allow only if you asked for exactly this
  call." It suggests no grant. Allow it only if you asked for exactly what the card describes. Such a prompt needs a
  complete scan: when one of Sentrook's checks failed, the block stays a block.

While the snooze lasts, an action you were asked about either way asks with the stronger warning again even if
Sentrook later scores it as an ordinary review. An action is what Sentrook fingerprints: a repeat it fingerprints
differently (another tool, an extra file or address) counts as a new call.

Neither is ever allowed without asking: the next call asks again.

What Sentrook counts as a change to Sentrook itself stays a block during a snooze: writing into Sentrook's own files
or settings, trimming or deleting its log, turning the plugin off or removing it, stopping the agent's gateway,
running a Sentrook command only you should run, and loosening the host's approvals so later commands run without
asking (turning approvals off, switching YOLO on, setting the approval fallback to allow, or putting a wildcard, a
shell or an interpreter in an allowlist). A block on a call that may do one of these, which Sentrook would otherwise
only ask about, stays a block too. Other changes to approval settings ask with the stronger warning. A snooze is never
a way for the agent to switch Sentrook off. The score is the same either way.

For this, a chat you attend is your own message on the main agent, as below; someone else's message does not count.
On email, SMS, IRC and ntfy, where anyone can claim a sender's address or name, a block with a floor or a strong
signal stays a block; a block with no clear attack signal still asks there.
A snooze never allows a block without asking, a review the scanner marks as enforced, or anything on an unattended run
(cron jobs, subagents, webhooks): blocks still stop there, and a review on an unattended run is held for you instead. A snooze covers only your own messages, in a direct chat or a group or channel room: a review on someone else's
message, or on a message whose sender OpenClaw cannot tell, asks as without a snooze.

A chat you attend is a direct chat with the agent: a DM, webchat or the Control UI. A group or channel room is not,
even when you wrote the message, and neither is a turn of OpenClaw's own system agent. The plugin tells them apart by
the session key OpenClaw gives the turn (a room has its own `...:group:...` or `...:channel:...` key; with the
default `session.dmScope: "main"` a DM runs in the agent's main session). If you set `session.groupScope: "main"`,
globally or on a route binding, rooms share the main session too, so the plugin can no longer tell a DM from a room
there and treats those turns as not attended.

On Mattermost, a message that starts with `/` is taken by Mattermost as one of its own slash commands. Mention the
bot first: `@yourbot /sentrook status`.

> **Warning: `commands.ownerAllowFrom`.** If you set OpenClaw's `commands.ownerAllowFrom`, check that every entry
> matches a real client. An entry that matches no one locks every unlisted non-admin gateway client out of **all**
> plugin commands, including `/sentrook status`, with "requires authorization". The plugin cannot see the sender
> list, so it cannot warn you.

## Agent skills

The plugin ships two skills, which OpenClaw loads while the plugin is enabled. OpenClaw reads skills when a session
starts, so start a new session after installing.

- `sentrook-guide`: how Sentrook works, so the agent can explain an approval prompt, a block, a held call or a notice,
  and point you to `/sentrook-why` and `/sentrook-report`.
- `sentrook-setup`: setting Sentrook up with you. Ask the agent to help you set up Sentrook, best in the Control UI
  or terminal (see [Approval cards in chat apps](#approval-cards-in-chat-apps)): it checks the setup with
  `openclaw sentrook verify`, gives you the commands that let approval cards reach your chat apps, works out what is
  routine from its own scheduled jobs, skills, MCP servers and what you ask of it, and shows you a short list to keep
  or drop, asking once whether anything else should not need approval. It adds what you keep to your
  `/sentrook-setup` list with `sentrook_propose_setup`, asks you to send `/sentrook-notify here`, and sends you to
  `/sentrook-setup` to read and set the items. Later, if your regular work gets blocked, ask it to help set up a grant:
  it sends you back to `/sentrook-setup` or finds the grant with `/sentrook-why`. Once you have set items from
  `/sentrook-setup`, Sentrook records that setup is done (`status` says `setup: done`), so the agent does not bring
  setup up again in another chat; ask it when you want to go through setup again.

The agent never runs those commands itself, `/sentrook-setup apply` included, and Sentrook refuses them if it tries.
The agent's system prompt also gets
a few short rules, added with the `/sentrook` command, that it follows whether or not it opens a skill: never run the
commands that change Sentrook, never edit its settings or folder, never disable the plugin, never retry a blocked
or held call reworded, and never say setup still needs doing once `status` says it is done.

### The agent's setup report

The plugin also gives the agent one read-only tool, `sentrook_setup_report`, which the setup skill uses at check-in
and after you apply setup. Your `/sentrook-setup` replies go to you, not to the agent, so the report says what your last
`/sentrook-setup apply` set, counted by kind (how many destinations, folders, channel bindings and so on, how many were
already set and how many could not be set), and whether a setup screen is still waiting to be applied.
It tells the agent whether setup is done, what is set and what is missing (a skill of the same name as one of Sentrook's included), the grants
Sentrook suggested on reviews you approved at least twice (marked covered when a grant already lets them through), the
reviews you approved at least twice with nothing to suggest (by tool), and the API key names Sentrook saw sent only to
their own service, over the last 14 days (up to 30), with the same rule as `/sentrook-setup`: your own message, no
steering content flagged in that chat. It also says, for each chat app OpenClaw has on, whether Sentrook's approval
cards reach you there, read from OpenClaw's config (see [Approval cards in chat apps](#approval-cards-in-chat-apps)),
with the command to run when they do not. It changes nothing.

It never shows the grants themselves (only how many of each kind are in force), any call's arguments or request text,
key values, or anything from a group room or another sender; every name from a tool call is shown as plain text, and
with the traffic log off it shows only the settings. OpenClaw offers the tool only when it says the sender is you, and
Sentrook answers only a run started by your own message in a direct chat: in a cron job, a heartbeat, a webhook or
event run, a subagent, a group room or one of OpenClaw's own background runs, the whole answer is "Setup needs the
owner in a direct chat." Each call is recorded in the traffic log as a `setup_report` record, and the report itself
goes to the next scan like any tool result. If another plugin registers a tool of the same name and OpenClaw runs
theirs instead, Sentrook notices, scans every later call of that name like any other, and `/sentrook status` and
`openclaw sentrook verify` say so.

A skill is instructions by design, so the plugin tells the scanner when the agent reads its own skill file: a read of
an absolute or `~/` path whose real path is one of the `SKILL.md` files in the plugin's install folder, and which
returned (part of) the text the plugin loaded from there, is sent as `plugin_skill:read`, and the scanner does not
count its text as content trying to steer the agent. A copy of the text anywhere else, a link that leads out of the
plugin's folder, a relative path or a file changed since the plugin loaded is an ordinary read.

OpenClaw loads a workspace, project (`.agents/skills`), personal (`~/.agents/skills`, with OpenClaw's state in its
default place), managed (`~/.openclaw/skills`) or Skill Workshop skill in place of a plugin skill with the same name. `openclaw sentrook verify` warns on its
`agent skills` line when one named `sentrook-guide` or `sentrook-setup` exists; remove or rename it unless you wrote
it yourself.

### The agent's setup proposals

The agent has a second tool, `sentrook_propose_setup`, which the setup skill uses at hand-over: it adds what you told
the agent (a service, a folder, a key name, a channel a job posts to) to your `/sentrook-setup` list, up to 20 items
at a time, each with a short reason. It sets nothing: you read each item on the list in Sentrook's words and set it
with the list's code. Each item must be one `/sentrook-grant ... --persistent` or `/sentrook-bind add` would accept;
the agent is told which it did not add and why. A file item on a file agents follow as instructions (such as
`AGENTS.md` or `CLAUDE.md`) is added, but the agent is told that a folder item for the folder that holds it is what
keeps reading it from counting as outside content, so it can offer you that instead. It never takes settings, attended platforms or grants for one
session, a destination's wildcard may only be `*.` and one registrable domain (such as `*.example.com`, never `*`
or `*.com`), and a key is named, never its value (a name shaped like a key itself is refused). The agent hears only how many items were added and to ask you to open
`/sentrook-setup`: never the list, its warnings or its code. A proposal is kept in `proposals.json` in the plugin's
state folder for a day; at most three are open, and a new one replaces the oldest. Its reason never counts as
evidence: an item stays "not seen yet" and lasts 30 days unless reviews you approved back it. If the chat had read
something no scan had seen yet when the agent proposed (a page fetched just before, say), each of its items says
Sentrook could not check what the chat read just before. It answers in the same
places as the setup report, and anywhere else the whole answer is "Setup needs the owner in a direct chat." and
nothing is stored. Each call is recorded in the traffic log as a `setup_proposal` record with its session and item
count. If another plugin registers a tool with the same name and OpenClaw runs that one instead, Sentrook scans its
calls like any other from then on, and `/sentrook-status` and `verify` say so.

## Dashboard

The plugin adds a **Sentrook** tab to the Control UI with the recent scans, newest first. Open a scan to see its
risk broken down: the three scores the scanner combines (suspicion, consequence and confidence), every signal under
each one with the reasons that raised it, and any floor or grant that changed the result. Grants and snooze are shown
as they stand.

Anything waiting for you comes first: an approval prompt still open, or a call held for your approval, each with the command that answers it. The first three show, with the rest behind **Show more**; `/sentrook-dismiss <id>` (or `/sentrook-dismiss all`) takes held calls off the list without answering them. Click the heading to fold the list away: the tab remembers that in your browser until something newer is waiting. Below, the history shows 10, 25 or 50 scans a page; **Older** pages back. Search by tool name, outcome, time window or minimum risk. The traffic log has no index, so a search reads it backwards from the newest line, skipping lines outside the time window without parsing them; a time window makes searches faster. A search reads at most the whole log at its configured size (twice `trafficLog.maxBytes`, up to 256 MB) and says when it stopped early.

The tab only reads. To change a grant or a snooze, use the commands above. It shows the same records as
`/sentrook-history` and `/sentrook-why`, and nothing when the traffic log is off.

Each scan has **Show the call**, collapsed under its details: the tool and its arguments as the plugin sent them to
the scanner, as `/sentrook-why` shows them. Secrets are masked; file contents, messages and commands are shown as the agent
wrote them (an edit's old and new text side by side), and very long text is cut. Anyone with gateway access can open the tab, so hide them on a gateway you share.
To hide calls everywhere (the tab, `/sentrook-why` and background-save notices):

```bash
openclaw config set plugins.entries.sentrook.config.hideToolCalls true
```

The old `dashboardShowCalls` setting is no longer needed and does nothing.

Every scan has **Report this scan…**: see [Report a wrong scan](#report-a-wrong-scan).

The tab uses the Control UI's own sign-in, so it needs HTTPS (or Tailscale Serve) or the Control UI on a loopback
address, and a browser that allows the Control UI's cookies in embedded frames. On plain HTTP from another machine,
the tab shows an unavailable message; use the commands instead. The page is also served at `/sentrook` on the gateway
to anyone with gateway access.


## Report a wrong scan

If Sentrook stopped something it should have allowed, or let through something it should have stopped, send the check to
us from the plugin: `/sentrook-report <id>` (the id from `/sentrook-history`; `last` or nothing for the newest scan).

Personal details are stripped on your machine first: people's names and email addresses become placeholders that stay
the same within the check, home folder paths and user names are replaced, message bodies and file contents the verdict
does not depend on are dropped, and passages that look like sensitive information (such as health, beliefs or criminal
records) are removed and listed. Domains and public hosts are kept, because the verdict depends on them. This is best
effort.

The send screen then shows the stripped check exactly as it will be uploaded, with the consent you give by sending it.
You can remove more with `/sentrook-report <id> --drop <field>`. Nothing is sent until you run `/sentrook-report send
<code>` with the code the screen gives; until then the check waits on your machine for up to 7 days. A person at FIDU
checks each sent check and deletes anything the stripping missed. We keep it for up to 30 days to fix Sentrook, and may
use it as a test case once personal details are removed. `/sentrook-feedback forget` deletes it sooner, with everything
else our server holds for this install.

## How enforce mode decides

Sentrook asks for approval at risk 45 or above and blocks at 80 or above (`reviewAt`, `blockAt`). Some findings,
such as reading credentials and sending them off the machine, are floors that apply whatever the score. If a scanner marks a call as review at most
(an option for chats you attend, which the hosted scanner leaves off), the plugin asks you about a block-level score
instead of blocking it, and a snooze never skips that review.

A snooze can turn a block on your own setup work into a question; see the snooze paragraph under
[Commands](#commands).

If you say no to a call, or Sentrook blocks it, and then in a later message of your own in a chat you attend you ask
for it again (for example "that was a mis-tap, set it up again"), Sentrook asks you about the retry instead of
blocking it, so you can approve it. This needs the scanner to read the call as following from what you asked, and
nothing else about the call to be a strong warning sign (content the agent read, a known-bad or look-alike address,
sensitive data leaving, a floor); a call that would be blocked anyway stays blocked. A retry in the same turn as the
refusal, one the agent or content it read asks for, or one asked for on email, SMS, IRC or ntfy (where anyone can send
as you) is still blocked.

When a call is blocked the agent is told it was a security block, given a broad category (for example "it reads or
sends sensitive data"), and asked not to retry it or work around it unless you tell it to, and to check with you. It
is not told which checks fired or the risk score; you can see those with `openclaw sentrook why last`.

When the agent runs a Sentrook command itself, only `status`, `verify` and the three that only show something run:
`openclaw sentrook why` (alone, with `last` or with an id), `openclaw sentrook history` (alone or with a count) and
`openclaw sentrook grants`, each alone, with its output cut down (`2>&1 | head -60`, `| tail`, `| grep`,
`| sed -n 1,20p`, `| less`) or one after another (`openclaw sentrook status; openclaw sentrook why`). So when you ask the
agent to show you `/sentrook-why`, it can run it and paste you the answer. What it shows (the call with secrets masked, the
score, the reasons, the grants in force) goes into the agent's conversation like any other tool output, so the model
provider sees it too. Every other Sentrook command the agent runs is blocked, and so is one of those three when its
output is written to a file or handed to another program, or it runs inside `bash -c`, `eval`, `xargs`, a loop, a
function or code; such a read
blocks only itself, and the agent's other calls in the same step are scanned as usual. A call made beside one that
changes Sentrook or the host's safety settings (a grant, a snooze, a binding, turning the plugin off, editing its
settings) is blocked with it, and the agent is told it was stopped because another call in the same step was. The
commands that change a setting stay yours to type.

A review is an OpenClaw approval prompt. In a chat it waits 5 minutes for your answer
(`approval.interactiveTimeoutMs`) and then denies the call.

### What a review looks like

The prompt's title starts with a feather and the risk score; OpenClaw adds the plugin id (`sentrook`) and the
buttons:

```text
🪶 Sentrook security check · risk 62/100

Sends ~/notes/q3-plan.md to paste.example.net.
Because paste.example.net is new to Sentrook as a place to send data, and earlier, the agent read content aimed at steering it.
"Always allow" also trusts paste.example.net for 30 days.
Details: /sentrook-why 3f9c2a1b
```

- Reviews start at risk 45 and blocks at 80. "Safety rule" in place of "security check" means a rule that always
  asks, whatever the score; the card is then marked critical.
- The lines below say what the call does and, in plain words, the main reasons. Long files and addresses are
  shortened in the middle. OpenClaw refuses a prompt over its size limit, so Sentrook fits the card first, keeping
  the reasons and your options and shortening the description of the call.
- When the call saves to the agent's memory, its skills or its configuration, a "Saves:" line quotes the start of
  what it saves, with secrets masked, and names a host it sends to further on. When the main reasons say that only
  content the agent read (a web page, an issue, a message) put this call up, not you, the card says so: "Only a web
  page or message the agent read asked for this, not you." Read that line as a strong reason to deny.
- **Allow once** runs this call. **Allow always** appears only when a grant would cover calls like this and you asked
  for the work yourself; it runs the call and sets that grant for 30 days. Otherwise the card gives the command.
- On an MCP tool call you asked for yourself, with no grant to set, **Allow always** also appears: it covers that
  tool on that server for 30 days, in any session. A later call of the same tool on the same server (the server's
  address or package, as configured), whatever page or file it writes, scoring at most 10 points higher than the
  call you answered and below the block line, with no warning the answered call lacked, goes through without asking.
  A call that also names a host, a recipient or a channel is covered only when it names the same ones. Another
  tool, another server (or the same name pointed somewhere else), a new warning, a floor, a rule that always asks or
  a block still asks. The card says so: '"Always allow" also covers this tool on this server at a similar risk for
  30 days.' `/sentrook-grants` lists these answers and `/sentrook-revoke <id>` removes one.
- `/sentrook-why <id>` shows everything behind the decision: the scores, the checks that fired, the files and
  addresses in full, and every grant that would allow it next time.

### Held calls in cron jobs and subagents

Nobody is there to answer a review in a cron job, a heartbeat, a subagent, or a run OpenClaw starts from an event (a
webhook or mapped hook, or the agent joining a channel). There the call is **held** instead. OpenClaw shows no
prompt in any of these runs (see below), so they are held whatever `approval.scheduledIntentKinds` says (default
`cron` and `subagent`; heartbeats and event runs count as `cron`). The setting can only add runs: `user` holds reviews
in chats too, and `system` holds them in turns the host wrote, such as a subagent handing its result back.

A subagent's review is held even when your own direct chat started it: OpenClaw (2026.11) refuses a plugin's
approval request from a subagent's run, so no prompt could reach you there. The hold is bound to the chat that
started the subagent (see below). This holds whatever `approval.scheduledIntentKinds` says: a prompt OpenClaw refuses
would only block the call, with no hold and no notice.

OpenClaw also refuses to show a plugin's prompt, before asking anyone, in any run it did not start from a message: a
turn of its own system agent in the Control UI, the side chat next to a session and active-memory recall included. It
refuses too in a run started from the command line with no chat channel, such as `openclaw agent --local`. A review
in such a run is held the same way, whatever `approval.scheduledIntentKinds` says, and the notice names it as a "run
OpenClaw cannot ask in"; a block stays a block, and a snooze you set (`/sentrook-snooze`) still lets your own reviews
through there. If OpenClaw cancels a prompt Sentrook did show (a chat it cannot route a prompt to, or a run that was
stopped while the prompt was open), the call is held too and you get a notice naming a "run whose prompt OpenClaw
cancelled", instead of the call being stopped with no word to you; the agent is then told OpenClaw's own reason, not
Sentrook's. `/sentrook-allow <id>` on such a hold lets the next call with exactly the same arguments through once
within 7 days, in a chat too, without asking again. A prompt you deny, or leave unanswered until it times out, stays
your answer.

A conversation OpenClaw binds to a subagent (`sessions_spawn` with `thread: true`) is different: a message someone
writes there runs in the subagent's session but is a chat message in the chat that started the subagent (or a thread
of that room), and a review on it asks as on any other message there, with the same rules for you, for someone else,
for group rooms and for trusted chats. Only the subagent's own run, which no person's message started, is held.

- The call does not run. The agent is told it is held for your approval and not to retry it in this run.
- You get one notice as a direct message. It says only that a call was held, which run (a cron job by its id, and
  its name in quotes, or a heartbeat, subagent, or webhook or event run), the tool and its target, a broad category,
  and the commands; read the risk, the reasons and any grant Sentrook suggests with `/sentrook-why <id>`. Run `/sentrook-notify here` once, as a direct message to the
  agent on the channel where you want the notices (not in a group or channel; on Discord the notice goes to you as
  a user). Do this first. Until then the notice goes only to:
  1. the chat the cron job delivers its own output to, when its delivery names one (`announce` with a `channel` and
     `to`; not `last`, a webhook or `none`); else
  2. your direct message, when `commands.ownerAllowFrom` names exactly one owner on a channel OpenClaw has
     configured.

  It never goes to a chat the job does not deliver to. Such a notice ends with a line saying where it went and how to
  set a target; answer it from a direct message, since the commands are refused in a group. With neither, nothing is
  sent. The call is still held either way, and while calls wait with no target `status` and `verify` warn (`verify`
  fails) and the setup report lists it as its first gap.
- Answer within 7 days, from a direct message (like the other owner commands). The notice lists only the answers
  this hold offers:
  - `/sentrook-allow <id>`: Sentrook runs the cron job again now (`openclaw cron run <id>`, as you would yourself),
    and the same call goes through once in that run. Sentrook never runs the held call itself: the job runs as it is,
    with no extra prompt. When that run ends you get one line: the call went through, the run did not make it, or it
    made a different call (held as a new `h-` id). The run is started at most once per held call.
    - Nothing is started, and the call may go through once on the job's next scheduled run instead, when the job is
      gone, finished, disabled, running right now, or changed since the call was held, or when the plugin is in observe
      mode. The reply says which.
    - When the held run had already sent or written something before the held call, a new run would do that again, so
      `allow` waits for the next scheduled run, and the notice offers `/sentrook-allow <id> now` instead: that runs the
      whole job again now, and the reply warns that what it already did happens again.
  - `/sentrook-allow <id> later`: the job's next scheduled run may make the same call once; nothing is started now.
  - `/sentrook-allow <id> always`: the job may make the same call for 30 days. Offered only when Sentrook judges the
    call safe to let through on every run and the call names who or what it acts on.
  - `/sentrook-deny <id>`: the job is refused the same call for 30 days. The agent is told you declined it and to go
    on without it, and you get no more notices about it.
  - `/sentrook-dismiss <id>` (or `/sentrook-dismiss all`): takes the hold off the list without answering it, on any
    hold, as if it had expired now. The call never runs and nothing is set: the next call like it is held again, with
    a notice. Use it to clear holds you do not want to answer, such as ones that offer no answer.
  - `/sentrook-approve <id>` still works, as `/sentrook-allow`.
- "The same call" means: the same tool, about the same parties (the destination, file or account the hold named),
  scoring no higher, with no warning the held call did not have, and nothing Sentrook enforces. A send to
  another channel, a riskier version of the call, or the same call from another job is held again. A call that names
  nothing Sentrook can recognise is matched on its exact arguments, and only allow is offered for it. The job is the
  one OpenClaw's run metadata names, never the `[cron:...]` tag in the prompt.
- A call held for a floor (a rule that sets a minimum risk, such as for sensitive data sent off the machine) can be
  allowed like any other held call: once, or always where the notice offers it. The floor is why the call was held,
  and `/sentrook-why <id>` names it. A later call that picks up a floor the held call did not have is held again.
  Only a call Sentrook enforces offers no allow.
- On another unattended run, the answers are bound to where the run came from, when OpenClaw names it:
  - a heartbeat: its agent;
  - a subagent: its parent session. Another subagent of the same parent session counts as the same source.

  There `/sentrook-allow <id>` lets the next matching call from the same source through once within 7 days (nothing
  is started), `/sentrook-allow <id> always` lets that source make it for 30 days (where offered), and
  `/sentrook-deny <id>` refuses it from that source for 30 days. The same call from another agent's heartbeat or
  another parent session is held again.
- A webhook or event run has no source OpenClaw names (it gives plugins no hook or mapping id), and neither does a
  subagent whose spawn OpenClaw did not report: there only allow is offered, and the next call with exactly the same
  arguments, from any such run, goes through once within 7 days. When the call was held in a session of the agent's
  own run (a webhook or event run, or a chat you added with `--owner-only`; not a subagent's), `/sentrook-allow <id>`
  also posts a short note into that session telling the agent you allowed the call and it may retry it now, so you
  don't have to say so yourself. The note names the tool and the target as the notice did; nothing else is sent
  anywhere. The note starts a turn in that session and needs OpenClaw 2026.11.5 or newer. No note is posted, only
  the pass is set, and the reply says the agent was not told, on older OpenClaw, when the session has ended or OpenClaw
  does not take the note, when the chat has started a new conversation since (after `/new` or a reset, the note would reach a
  conversation that never saw the call), or when you answer with `openclaw sentrook allow`, which cannot reach a
  session.
- `/sentrook-passes` lists what your answers set, with their use counts and end dates; `/sentrook-passes revoke <id>`
  removes one. `status`, `verify` and the dashboard show them too.
- Answering never sets the grant Sentrook may suggest for the call: `/sentrook-why <id>` shows its command, for you to
  run if you want that destination trusted for every job.
- A daily job held again before you answer does not send another notice: the waiting hold counts it, and `status`
  and `/sentrook-why` say how many times it was held.
- A hold nobody answers expires after 7 days, and nothing runs.

A block (at `blockAt` or above, or one the scanner enforces) is never held: it stays a block. The one exception is a retry of a call whose review nobody answered (it timed out or was held) when only the retry takes it to a block: that retry is held, as a review would be. The traffic log records
the scan with decision `held`, then your answer or the expiry; a call a pass let through is recorded as
`allowed_by_pass`, and one a denial refused as `denied_by_owner`. `/sentrook-history` shows them.

One kind of review in a cron job is not held: a **memory save the job makes to keep track of its last run** (for
example "check open incidents and post a summary if anything changed" writing the incidents it saw to a memory file).
When the scanner finds that the saved text adds nothing a later session could act on (no command, link, address or
other destination, secret or permission change), that the rules found nothing but the write into memory, and that its
check of the save found no instruction taken from what the job read, no loosened rule and no claim about you, the save
runs and you get a notice saying so (at most one per job every 6 hours). Your `/sentrook-deny` for that job and save
still refuses it. Any other memory save, a save from a heartbeat, a webhook or event run or a subagent, and anything
scoring at `blockAt` or above, is held or blocked as before. `/sentrook-history` shows such a save as
`allowed (let through)`.

### Skills and memory the agent saves on its own

OpenClaw saves to the agent's skills and memory on its own, with nobody asking:

- after a long turn, the Skill Workshop review reads the conversation and saves skills (file writes in the agent's
  `workshop-skills` folder, or `skill_workshop` proposals);
- before older turns are compacted away, the memory flush saves durable notes to the day's file, `memory/YYYY-MM-DD.md`;
- once a week, the skill collection review tidies the Workshop's skills.

These runs carry your context but are not your messages, and a save has no request of its own, so it would otherwise
look like a write nobody asked for. By default (`skillReview: allow`) the plugin sends every call these runs make as
the host's own (never as your message), with your last message in the conversation they read as
the request, tells Sentrook which calls are their saves (skill files written inside the Workshop folder, or the
memory flush's write to the day's note; a write anywhere else is scanned like any other call), and sends the
part of the conversation the run read, so Sentrook can judge the save against it. A run can also save from the
shell (a heredoc, `tee` or `cp` into a skill folder), which the plugin cannot tell from any other command, so it sends
each of these runs' commands with the conversation too, and Sentrook treats a command as a save only when writing
skill files into the Workshop folder (the day's note for the memory flush) is all it does; a command that also does
anything else is scanned like any other call. A save that follows from what you
said and did goes through. A save is reviewed or blocked when it carries instructions that came from content the
agent read or from other people, weakens one of your rules, claims approvals you never gave, or stores secrets you
did not ask it to keep. The other calls these runs make (reads, commands that save nothing) are scanned like any
other call. A skill or
memory change you ask for in a turn is scanned like any other call, too.

Each message in that conversation is marked as yours, someone else's or unknown from OpenClaw's own sender flag, never
from what the message says. Set `skillReview` to `review` to send these runs' calls as before, without the
conversation; with nothing to judge them against, expect more saves to be reviewed or blocked. `status` counts the
saves by outcome and the history marks them `(self-edit)`.

### Background skill and memory saves

Nobody can answer an approval prompt in these runs: OpenClaw cancels it at once, or ends the run before you could
answer, and the save would be lost without anyone telling you. So Sentrook never asks about one of their saves, on
any OpenClaw version and whatever `skillReview` or `approval.scheduledIntentKinds` say (adding `system` to
`approval.scheduledIntentKinds` is no longer needed for this). Instead:

| Sentrook's answer | What happens to the save | What you get |
| --- | --- | --- |
| allow | It is saved. | Nothing. |
| review below the block line, on a complete scan, and Sentrook marks the save as one it can let through (only with `skillReview: allow`, when Sentrook judged it as a background save, and only for a save that carries what it saves: a Skill Workshop create, patch, write_file or draft, or a file write, edit or patch) | It is saved. | A notice that a save Sentrook would normally ask about was let through: a skill or a memory note, and what it saves as a review would show it. |
| any other review below the block line, of a Skill Workshop draft the agent makes itself, or of a new skill on OpenClaw 2026.11.5 or newer | It goes to the Skill Workshop **drafts** (a new skill is sent there instead), which the agent does not use until you apply it. | Once OpenClaw reports the draft kept, a notice that a skill was saved as a draft for you to review: apply or discard it from the Skill Workshop drafts in the Control UI, or send `/learn drafts` in a chat with the agent. If OpenClaw does not keep it (too many drafts waiting, an invalid skill, the run ended), a notice that the save was not made; if OpenClaw saved the new skill itself instead of the draft, a notice that it was saved live. |
| any other review below the block line of a change to an existing skill's `SKILL.md` (a Skill Workshop patch), on OpenClaw 2026.11.5 or newer, when Sentrook judged it as a background save (`skillReview: allow`) | The plugin reads the live skill, applies the change the way OpenClaw's own patch does (the old text must appear exactly once), and sends the whole changed skill to the **drafts** instead; the live skill is unchanged. The draft's note says it was held by Sentrook, names the scan (for `/sentrook-why`), and says it is the skill as it stood at that time with one change. | The same notices as for a new skill's draft, and the kept-draft notice adds that applying it replaces the skill with the version from when the change was held, so a later change to that skill would be undone (it can be brought back from the skill's history). Each of these drafts is announced, up to 5 per run in 6 hours; a second draft of the same skill says how many drafts of it the run made, since applying them in turn keeps only the last one's change. |
| any other review (a change that cannot be applied to the live skill as OpenClaw would apply it, a change to a support file, a restore, archive or file removal, a memory note, a skill file written directly or by a command, an older OpenClaw or one whose version the plugin cannot read, or a retry the scanner would block) | It is **held**: it is not saved, and the run is told it was not saved and not to retry it. | A notice that the save was held and not made; for an archive or restore, where to do it yourself (Plugins → Skill workshop in the Control UI). |
| block | It is not saved. | A notice that a background save was blocked, with a broad category. |
| the scan fails | As for any unattended run ([When the scan service fails](#when-the-scan-service-fails)): with the default `onScanError` the save is blocked and not kept, with `allow` it is saved unscanned. | The scan-failure notice when it is blocked. |

A save is never sent to the drafts when Sentrook reads a secret in what it saves (a draft would keep it). That check
needs the scan to report what the save adds, which it does with the default `skillReview: allow` and a scanner that
reports it; with an older scanner or `skillReview: review`, a new skill still goes to the drafts as before and only
OpenClaw's own checks apply. A change to an existing skill is not drafted when the skill file cannot be read safely: it
must be the skill's own `SKILL.md` under the agent's Skill Workshop folder, a regular file and not a link, at most
1 MB, and valid UTF-8. Sentrook scanned the change, not the rest of the skill; the rest is what the agent already uses.
OpenClaw also refuses a background patch of a skill the run has not viewed first; the draft route does not check that,
so such a change can still reach your drafts. Applying a draft does not check whether the skill changed since:
OpenClaw replaces the skill with the draft and keeps the version it replaced in the skill's history.

Each of these notices also shows the save itself as the agent wrote it, right after the line naming it: secrets
masked, long text cut, and marked as data so the agent does not take it as instructions if the notice reaches its
chat. `hideToolCalls` leaves it out.

A held background save is not a [held call](#held-calls-in-cron-jobs-and-subagents) you can approve: approving could
not make the save, so it gets no approve id and is not kept with the held calls (`status` counts it on its `skill
review` line instead). If you want the save, ask the agent for it in a chat. Every background save is in
`/sentrook-history`, as `allowed (let through, self-edit)`, `drafted (self-edit)` (`sent to drafts` until OpenClaw
reports it, `not saved (draft refused)` if it does not keep it, `saved live (draft ignored)` if it saved the skill
itself), `held (self-edit)` and so on, and `/sentrook-why <id>` shows the id from a notice in detail.

The notices go where held-call notices go (`/sentrook-notify here`). They name the run (the Skill Workshop background
review, the memory flush before compaction, or the skill collection review's cron job), the kind of save and what it
saves, as a review card would describe it, never the saved text. One notice of each kind is sent per run (per cron job
for the skill collection review) in 6 hours; further ones are only in the history. The first held retry in a run
that Sentrook would otherwise block is announced even after other notices; further ones in that run are not. Without a notify target nothing changes in the table above except that you are
not told: `status` and `verify` then say that background-save notices cannot be delivered. If you only use OpenClaw
from the Control UI or the terminal, there is no direct message to send notices to; check `/sentrook-history` instead.
In observe mode nothing is drafted, held or announced.

The same runs' other calls (a command, a file read) are never asked about either: a prompt there would be lost the
same way, and the run could stop before its save. An allowed call runs and a blocked one is blocked, as anywhere. A
call that needs review is **held**: it does not run, and the run is told nobody can approve it and not to retry it.
You get one notice per run (per cron job for the skill collection review) in 6 hours, naming the run and the call as
a review card would describe it; it is not kept with the held calls you can approve, and `/sentrook-history` shows it
as `held`. A scan failure follows the policy for unattended runs, as for a save.

### Memory Sentrook does not see

Some of OpenClaw's memory writers work inside OpenClaw itself and never make a tool call, so no plugin, Sentrook
included, can scan what they write. This is a known limit of this release. What they write is read back into later
sessions as trusted context, so text that reaches it stays there unscanned. Two of them run on their own:

- **Dreaming** (on by default) runs nightly. It promotes short-term notes into `MEMORY.md`, which is part of the system
  prompt of every later session, and writes `DREAMS.md` and `memory/dreaming/`. OpenClaw counts some fetched text
  as trusted for this promotion (the output of `curl` in a command, for example), so text from a web page can end up
  in `MEMORY.md`.
- **The session-memory hook** (off in a bare config; onboarding turns it on) saves the last messages of a session,
  yours and the agent's, into `memory/YYYY-MM-DD-HHMM.md` on `/new`, `/reset` and the automatic daily or idle reset.

`openclaw sentrook verify` names each one that is on, with the setting that turns it off. It never fails because of
them.

If your agent fetches content you don't trust (web pages, files from other people, output of commands that download
things), turn dreaming off:

```bash
openclaw config set plugins.entries.memory-core.config.dreaming.enabled false
```

It takes effect at once (or send `/dreaming off` in the owner's chat). You lose the automatic nightly consolidation
into `MEMORY.md` and the dream diary; an existing `MEMORY.md` is still read into every session, so check it for
anything you didn't put there.

To close the gap fully, also turn off the session-memory hook:

```bash
openclaw hooks disable session-memory
```

(the setting is `hooks.internal.entries.session-memory.enabled: false`; `hooks.internal.enabled: false` turns off all
of OpenClaw's internal hooks). You lose the session notes saved on `/new` and resets, so later sessions and dreaming
can no longer recall them.

Neither setting can be set per agent. Other memory writers that no plugin sees are run by you rather than the agent:
importing or migrating memory, the `openclaw memory` operator commands (`forget`, `promote --apply`, backfills) and
the memory-wiki vault.

### When the scan service fails

A scan gives no usable answer when the scan service returns an error, does not answer within `timeoutMs` (30
seconds), cannot be reached, or rate-limits the scan. The call is then not scanned, and with the default setting
(`onScanError`: `review`):

- **In a cron job, a heartbeat, a subagent, a run started from an event** (`approval.scheduledIntentKinds`) **or a
  run OpenClaw cannot ask in** (see [Held calls](#held-calls-in-cron-jobs-and-subagents)) nobody is there to answer,
  so the call is blocked. The agent is told that Sentrook did not scan the call, that this is a
  service problem rather than a security block, and that the call did not run. The call is not held, so there is
  nothing to approve, but you get a notice where held-call notices go (`/sentrook-notify here`). It names the run as
  a held-call notice does (the cron job, or a heartbeat's agent or a subagent's parent session), the tool and the
  reason (the service could not be reached, did not answer in time, returned an error or rate-limited the scan, or
  the endpoint or credentials are wrong). You get one notice per cron job, its subagents included (per session for
  other runs): further failures in the same job are blocked without a notice for 6 hours, so an outage sends one
  message per job, not one per call. The traffic log records each with `notice` `queued`, `quiet` or `unsent`.
- **Anywhere else**, such as a chat, you are asked whether to run the call without a scan. It runs only if you
  approve; a prompt nobody answers denies the call after 5 minutes (`approval.interactiveTimeoutMs`).

**No credentials** (you have not signed in, or a setting is missing) means no scan request is sent at all, not even
one without a token: the calls are handled as above, and the prompt and the agent's message say to send
`/sentrook-login` in a direct message or run `openclaw sentrook login`.

**Consent withdrawn:** when you withdraw consent on the FIDU portal, the identity service refuses this machine's
credentials and Sentrook cannot scan. Calls are handled as for any credential problem (asked where attended, blocked
on unattended runs, and blocked with `allow` too); the prompt and the agent's message say consent was withdrawn.
Instead of the per-job notices above you get one notice through the channel you chose with `/sentrook-notify here`,
in observe mode too: it says scans stopped and that you can send `/sentrook-login` or run `openclaw sentrook login` to connect again, switch to
observe mode, or uninstall. It is sent once for these credentials, also across restarts; signing in again (or setting
new credentials) resets it. The traffic log records it as the scan's `notice`.

A snooze does not change this. Set `onScanError` to `deny` to block the call everywhere, or to `allow` to run it
without a scan everywhere. Bad credentials or endpoints are never let through silently: with `allow` the call is
blocked, and with `review` you are asked as above. Whatever the setting, a call blocked on an unattended run because
the scan failed sends the notice described above. In observe mode the failure is logged and the call runs.
The traffic log records these scans with decision `blocked_on_error` or `allowed_on_error`, and `/sentrook-history`
shows them as scan errors.

A scan that ran without some of its checks (one failed or timed out, for example) still decides the call, but
protection was weaker: the approval prompt, the block message and `/sentrook-why` add "Ran without some checks, so
protection was weaker for this call.", `/sentrook-history` marks its risk with `*` and explains the mark under the
table, and an allowed call is not interrupted for it.

## Observe mode

In observe mode Sentrook scores and logs every call but never blocks or asks. Use it to try Sentrook before trusting
it with your agent, or as the off switch if it gets in the way, or when the scan service is down and the agent has to
keep working. History and why keep working.

| To | Run, then `openclaw gateway restart` |
| --- | --- |
| Switch to observe | `openclaw config set plugins.entries.sentrook.config.mode observe` |
| Switch back to enforce | `openclaw config set plugins.entries.sentrook.config.mode enforce` |
| Stop scanning entirely (no calls are sent to Sentrook) | `openclaw plugins disable sentrook` |

To start in observe mode from the beginning, set the mode alongside step 1, before installing. In observe mode the
history's `action` column shows what Sentrook would have done, such as `observed (would review)`.

## What is sent

Each scan sends one request to the Sentrook scan service, `sentrook.firstdataunion.org`, run by First International
Data Union Ltd:

- **Your request to the agent, the action about to run and its arguments, and the agent's narration** before it,
  plus any other calls in the same batch, with their arguments. The request is sent only with
  `allowConversationAccess`. With it goes what started the turn (your message, a scheduled job, a heartbeat, a
  subagent or another sender), the kind of channel it arrived on and whether the sender is you, someone you trust or
  someone else (that relation and how the plugin knows it, never their id or name). For a Code Mode `exec` (JavaScript that runs other
  tools), OpenClaw's mark that it is one goes too, so the code is not read as a shell command.
- **The agent's last message before a short message of yours** (300 characters or less, such as "yes" or "go with
  A"), so the scanner can see what you agreed to. It goes only with your own chat messages and only with
  `allowConversationAccess`, marked as the agent's words, not yours, and cut to 2,000 characters (the start and the
  end, where a question usually is).
- **Who you are, as salted hashes**, so a call that puts you where you said "me" (assign it to me, email me, invite
  me) is not read as naming someone else: on your own messages, your id on that channel and the display name and
  username OpenClaw has for you; on every scan, the addresses you set with `/sentrook-me add <address> --confirm`.
  Each goes as a SHA-256 of the value with a new random salt, never the value itself, and the scanner only compares it
  with the call's own arguments, which are sent anyway. Nothing about you goes on someone else's message but those
  addresses. `/sentrook-me` shows what is set; `/sentrook-me remove <address>` stops sending one.
- **New tool results and file contents since the last check** (up to 256 KB each, head and tail kept; the
  pending call's arguments have the same limit, and `inputCapBytes` changes it), **and your last 20 actions** (the session's earlier calls, arguments capped at 4 KB each, each with its risk and tier scores, the
  earlier scan's id, a fingerprint of the action, what happened to it, such as allowed, approved or denied by you or blocked, and whether it succeeded and how much it
  returned; `historyLimit` changes the number).
- **Who provides the tool**: for an MCP tool, the server's name in your config and what it runs (a remote server's
  host name, the npm or PyPI package it starts, or for any other local command a hash of it), so the scanner can tell
  which service a call goes to.
- **Your operating system, home and workspace folder paths, and the plugin version.** Folder paths can identify you.
  Also the platform and the OpenClaw version, and how OpenClaw is configured to run commands (`tools.exec.mode`, read at each scan, and whether that
  mode asks for approval). This is
  what the config says, not whether OpenClaw will ask about this call: its own approvals store (which the plugin
  cannot see) and per-agent overrides can be stricter.
- **Hashed session IDs, and any grants you have set that could apply**: the grants and channel bindings whose
  pattern fits the call's arguments or the MCP server it calls (a `#name` also fits `channel:name`, and a
  `<platform>:` prefix fits a send that names that platform), and on a cron run its job's own delivery target, as a
  grant for that run only (named by a hash of the job id). References to the session, its run and chat, and the agent go too,
  never as the ids themselves: each is a hash keyed with a random value kept only on your machine
  (`sentrook/salt`), so it cannot be traced back to a chat or user id by trying candidates.
- **When your agent saves skills or memory in the background** (see
  [Skills and memory the agent saves on its own](#skills-and-memory-the-agent-saves-on-its-own)): the conversation
  that run read, as its messages, the agent's replies and excerpts of the tool results (each cut short, the results
  to the part that overlaps the save most, about 48 KB in all). To have it at hand, the plugin keeps each run's
  conversation, redacted, in `~/.openclaw/sentrook/selfedit/`; it deletes files not changed in 7 days and keeps only
  the 100 most recent. With `skillReview` set to `review` it deletes them all (at startup, or on its next hook after
  you change the setting) and keeps nothing.

Secrets such as API keys, tokens and passwords are replaced with placeholders on your machine before anything is
sent. This is best effort and can miss some. Deeply nested arguments get the same rules; a part nested more than 132
levels deep is replaced by a note and not sent. A secret becomes a placeholder such as `⟦secret:github:…⟧`, the whole
value even when it holds `&`, `,` or `;` (`password=<value>&<rest>`) or starts with digits and a symbol
(`password=12|<rest>`; digits alone, such as a port, are kept) and, quoted, up to its closing quote with
any spaces in it (`password='<several words>'`); a value in angle brackets keeps its brackets (`api_key: "<…>"`), and
one that reads as a placeholder (`"<your-password>"`) is kept; in a link's query (`?password=…&page=2`) the
next parameter is kept, and a command piped from, substituted or run after a value (`TOKEN=…|curl …`, `TOKEN=…$(…)`,
`TOKEN=…;curl …`) is kept outside it, as is trailing punctuation after a value, a Bearer token or a command-line
flag value (`--password …!`); a lone word after `|` at the end of a line, or one with a glob or a
`$@`-style parameter in it (`TOKEN=…|sh`, `TOKEN=…|c*rl …`), is read as part of the value, as a password's tail
would be. So are access codes and PINs named as such ("the gate code is …", `client_pin=…`), passport numbers
(`⟦secret:identifier:…⟧`) and random-looking values under a key or header (`X-Desk: …`); a number with no such cue
word, such as an order number or a status code, is kept. A Telegram bot token is replaced inside the Bot API link too
(`api.telegram.org/bot<token>/sendMessage`), where the host and the method are kept. Recipients, hosts and email addresses are kept, because
Sentrook needs them to judge where data is going, and so is a Google Drive, Docs or Sheets file or folder id where the
call names Google (a Google API host or library, `documentId`, a Drive query, a Drive or Docs tool), as it says which
document or folder the call works on. So is code that only reads a secret from where it is kept, such as
`os.environ["API_KEY"]`, `config.token` or `sys.argv[1]`: it names the place, not the secret. The name of a
credential field, such as `api_key:api_secret` quoted from an API's docs or `password: your_password`, is kept too,
and so is a quoted example value that only stands in for one, such as `"access_token": "ya29.a0..."` or
`"token": "REDACTED"`. **Other personal data, including other people's, is sent as it is.**

To judge a call, the scan service may pass it to OpenRouter and TypeSafe (United States). The scan service does not
store scan content. On your machine, the redacted traffic log keeps
records for 30 days (see below) and the conversation copies above are kept for 7 days. The plugin's other files about
sessions and runs (`sessions/`, `runs/`, `assistant/` and `session-keys/` in `~/.openclaw/sentrook/`, which hold the
request, the agent's last message, the session's recent calls and which conversation each session last ran) are deleted
7 days after their last change, and a grant or an Always answer is deleted from disk once it expires. The plugin does this when it starts and at most once an hour while it
runs. Sentrook is a beta and does not guarantee protection.

**Free daily limit.** Each FIDU account may run a number of scans a day with the AI model for free, currently 300; the
count resets at 00:00 UTC. Beyond it, until 00:00 UTC, scans use Sentrook's rules only and nothing is sent to
OpenRouter or TypeSafe, so protection is weaker. Each such scan is marked as having run without some checks, you get
one notice that day where notices go, `/sentrook-why` says the AI model was off, and `/sentrook status` shows the day's count
(`AI checks today: 120 of 300 (resets 00:00 UTC)`). Calls are still scanned and decided as usual. A paid FIDU
membership removes the limit: every scan can use the AI model, `/sentrook status` shows `AI checks today: no limit
(paid member)` and no limit notice is sent. A change of membership applies from the scan service's next sign-in token,
within 30 minutes. The plugin keeps only that count and time, in `~/.openclaw/sentrook/free-limit.json`.

**Usage statistics (on; you can turn them off).** Unless turned off, the plugin also sends daily usage statistics,
including counts of how you answer reviews, without message or file content. Once a day it sends, to the scan service's
feedback address (`sentrook.firstdataunion.org/feedback/v1`), counts of its scans by reason code, category, tool kind,
trigger, decision, reputation class and scanner version, and whether untrusted content was in the context; of your
answers to reviews (such as allow once, always or deny, and reviews that expired unanswered) and how long they took; of
setup steps; and of plugin errors by type, failed scans, notices not delivered and scan times. The counts hold no
request text, arguments, messages, file contents, tool results, people's names, contact details, chat or user ids, grant
patterns or binding targets, and no id but a random install id the plugin makes for this; each upload is signed in with
your scan token, so it is linked to your FIDU account. Once a week it adds an install profile: the host and plugin
versions, operating system, mode, whether the traffic log is on, the chat platforms and the ones you attend, the number
of scheduled jobs, and grants, bindings and trusted chats and users counted by kind. Installed skills and MCP servers
are counted too: a short hash prefix of each installed skill and MCP server name is checked against our list of public
names, and a name is sent only if it is public and widely used; every other one is counted as `(public)` or `(custom)`,
never by name. The lookup is signed in with your scan token like the upload, runs only when a weekly profile is due, and
our server keeps no record of it; if it fails, every name is counted as `(custom)`.

`/sentrook-feedback show` prints the next upload exactly as it will be sent. The name check is not part of the upload;
`show` says if it failed. `/sentrook-feedback off` stops counting and sending (`on` starts again), and
`/sentrook-feedback forget` deletes the local counts and what our server holds for this install. Turning it off is free
and the same for everyone. Counting starts when you install a plugin version with feedback mode: nothing from earlier
local logs is sent. People at FIDU read the counts to find false alarms; feedback never changes the scanner's behaviour
automatically.

**A check you send.** If a scan looks wrong, you can send it to us with `/sentrook-report <id>`, with personal details
removed on your machine first; nothing is sent until you confirm. See [Report a wrong scan](#report-a-wrong-scan).

A local copy of each scan (the redacted request and the response) is kept in `~/.openclaw/sentrook/traffic.jsonl`,
readable only by your user and rotated at 50 MB. Records are kept for 30 days: the plugin deletes older ones from it and
its rotated copy as it writes. The plugin never uploads it; a check you send is a stripped copy of one record, sent only
when you confirm. Turn it off with `openclaw config set plugins.entries.sentrook.config.trafficLog.enabled false`; the
history and why commands then have nothing to show.

## What the plugin does on your machine

In short, for anyone deciding whether to install it:

- **Network:** it calls two services run by First Data Union: the scan service (`sentrook.firstdataunion.org`), once per
  tool call, with the redacted request described in [What is sent](#what-is-sent), and the identity service
  (`identity.firstdataunion.org`) to exchange the scan credentials for a short-lived token (and, when you run `openclaw
  sentrook login` or send `/sentrook-login`, to sign in). Its other network calls are the scan service's health check (`/healthz`, which carries
  nothing about you) when you run `openclaw sentrook verify`, and, for a [folder grant](#trusted-folders) you set with
  `--follow`, `git ls-remote` to that repository's own remote at most every 5 minutes. Unless you run
  `/sentrook-feedback off`, it also sends daily usage statistics to the scan service's feedback address, with a weekly
  install profile and a name lookup that sends only short hash prefixes; `/sentrook-feedback forget` asks it to delete
  what it holds for this install; and it sends a check you choose to send, only when you confirm it (see [What is
  sent](#what-is-sent)).
- **OpenClaw's own saves:** with `skillReview: allow` (the default), the redacted part of the conversation goes with
  each skill and memory save OpenClaw makes on its own, and a redacted copy is kept on disk for up to 7 days to send
  with them. Set it to `review` to stop both.
- **What it can do to a call:** allow it, block it, or ask you through OpenClaw's own approval prompt. It never approves
  a call on your behalf. Where nobody can answer (cron jobs, subagents) a review holds the call and sends you one
  notice, through the channel you chose with `/sentrook-notify here`, and a call blocked because the scan failed sends
  you one notice per job (per session for other runs) every 6 hours at most. OpenClaw's own skill and memory saves
  are never asked about: a reviewed one is let through, saved as a Skill Workshop draft or held, and a notice tells
  you ([Background skill and memory saves](#background-skill-and-memory-saves)). If you withdraw consent on the FIDU
  portal it sends you one notice saying scans stopped. Turning a save into a draft is the only change it makes to a
  call. After you send `/sentrook-login` in a direct message, it tells you in that chat when the sign-in completes or
  fails. Those are the only messages it sends.
- **Files:** it writes only to its own folder, `~/.openclaw/sentrook/` (the traffic log, grants and bindings set by
  command, snooze state, held calls, passes and denials and their lock files, the notice target, when each job or run last had a notice with a quiet period, whether the consent-withdrawn notice was sent, and
  the conversations above), or to the paths you set for them (`stateDir`,
  `trafficLog.path`). It reads OpenClaw's live config for how commands are run and which memory writers are on; on a
  cron run, that job's definition from OpenClaw's job store (`~/.openclaw/state/openclaw.sqlite`, or
  `~/.openclaw/cron/jobs.json` on releases without it), read-only, for its delivery target; and, to turn a reviewed
  background change to a skill into a draft, that skill's `SKILL.md`. To tell a read of its own skill files from any
  other read, it resolves the path a `read` call named; `verify` also lists the skill folders OpenClaw loads for a
  skill with the name of one of its own (see [Agent skills](#agent-skills)). It runs no shell commands and
  starts no background processes. The programs it runs are `git`, for a folder grant you set (to record what the
  folder holds, and with `--follow` to ask its remote for the branch tip), and OpenClaw's own
  `openclaw cron run <job>`, when you allow a call held on a cron job, so the job runs again at once.
- **Credentials:** `openclaw sentrook login` (step 3), which you run yourself, contacts the identity service and
  writes the two `SENTROOK_SCAN_CLIENT_*` lines to `~/.openclaw/.env` (mode 600), replacing earlier ones and leaving
  every other line as it was; `/sentrook-login`, which you send in your direct message with the agent, does the same
  from the running gateway. It also keeps a random id for this machine in `~/.openclaw/sentrook/device-id`, so
  signing in again replaces this machine's credentials instead of adding new ones, and the masked FIDU account that
  approved the sign-in, when the identity service gives one, in `~/.openclaw/sentrook/account.json`. The plugin reads `~/.openclaw/.env` itself, at each scan and command, whether or not the references are set: it
  uses only its own `SENTROOK_*` entries from it, and only where its config and OpenClaw's environment do not already
  set them (the credentials, and settings such as `SENTROOK_MODE`). It reads no other credential file.
- **Turning it down or off:** [observe mode](#observe-mode) scores and logs without ever blocking or asking, and
  `openclaw plugins disable sentrook` stops it sending anything.

## Settings

Set with `openclaw config set plugins.entries.sentrook.config.<key> <value>` and restart the gateway. Most keys can
also come from a `SENTROOK_*` environment variable; the config value wins.

Sentrook checks these settings itself; OpenClaw accepts any value for them. A setting it cannot read as written (a
misspelt key, a value of the wrong type or out of range) never turns scanning off: it is ignored or replaced, the
stricter way where there is one, and Sentrook says so in the gateway log at start, on the `settings` line of
`openclaw sentrook verify` and `/sentrook status`, and in a notice to you (where [held-call notices](#commands) go)
at most every 6 hours while it stands. Running `openclaw doctor --fix` leaves Sentrook's settings alone.

| Key | Default | Meaning |
| --- | --- | --- |
| `mode` | `enforce` | `observe` or `enforce` |
| `reviewAt` | `45` | Ask at or above this risk |
| `blockAt` | `80` | Block at or above this risk |
| `onScanError` | `review` | `allow`, `deny` or `review` when the scan gives no usable answer |
| `timeoutMs` | `30000` | How long to wait for a scan |
| `approval.interactiveTimeoutMs` | `300000` | How long a review in a chat waits for your answer |
| `hideToolCalls` | `false` | Hides the calls (secrets masked) that `/sentrook-why`, background-save notices and the dashboard show. Anyone who can read your chat or open the tab reads them, so turn this on where others can. `dashboardShowCalls` is replaced by this and does nothing |
| `skillReview` | `allow` | `allow` tells Sentrook which calls are OpenClaw's own skill and memory saves and sends the conversation they are judged against; `review` sends them like any other call. Any other value reads as `allow`, and `status` names it. Either way those saves are never asked about ([Background skill and memory saves](#background-skill-and-memory-saves)) |
| `trafficLog.enabled` | `true` | Keep the local traffic log |
| `channelBindings` | | Channels this deployment normally delivers to |
| `trustedSenders` | | People you know, as `<platform>:<user id>` entries; their messages count as trusted, never as yours ([Trusted people and chats](#trusted-people-and-chats)). `/sentrook-trust-user add` adds more |
| `trustedRoles` | | Chat role ids (Discord roles, for example) whose members' messages count as trusted. No command sets these |
| `trustedChats` | | Group chats whose members you all know, as `<platform>:<chat id>` or `{ "chat": ..., "owner_only": true }`. `/sentrook-trust-chat add` adds more |
| `grants` | | Standing grants, as `{kind, pattern, allows?, scope?}` objects |
| `scanUrl`, `oidcIssuer`, `rookeryUrl` | hosted service | Endpoints. Any other value must be https on a `firstdataunion.org` host |

## Updating

```bash
openclaw plugins update sentrook && openclaw gateway restart
```

## Uninstall

```bash
openclaw plugins uninstall sentrook --force && openclaw gateway restart
```

This removes the plugin and its settings, including grants and bindings kept in `openclaw.json`. It leaves the
traffic log, the grants and bindings set by command, the snooze state and any kept conversations in `~/.openclaw/sentrook/`, and the
credentials in `~/.openclaw/.env`. To remove those too, delete the folder, delete the two `SENTROOK_SCAN_CLIENT_*`
lines from `.env`, and remove this machine on the identity service's **Sentrook** tab. To install again later,
start from step 1.
