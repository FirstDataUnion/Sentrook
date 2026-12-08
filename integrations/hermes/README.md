# Sentrook for Hermes Agent

The Sentrook plugin scans each tool call your Hermes agent is about to make (terminal commands, file reads and
writes, web fetches, messages and so on), in the context of what you asked for and what the agent did on the way.
Depending on the risk score it allows the call, asks you through Hermes's own approval prompt, or blocks it.

This guide installs Sentrook in **enforce mode**, where it protects the agent from the first call. To try it without
it ever blocking or asking, use [observe mode](#observe-mode) instead.

The plugin is a beta (2.0.0-beta). Report problems at <https://github.com/FirstDataUnion/Sentrook/issues>.

## Requirements

- Hermes Agent **v0.23.0 or newer** (`hermes --version`), the oldest version the plugin declares.
  Tested on v0.23.0 and v0.23.6.
  On an older Hermes, update Hermes first (`hermes update`).
- Plugins loaded inside Hermes (`plugins.isolation: in_process`, the default). With `plugins.isolation: host` every
  call is still scanned, but Hermes's background skill and memory saves are not recognised (see
  [Background skill and memory saves](#background-skill-and-memory-saves)), and Hermes offers no `hermes sentrook`
  commands (`verify`, `history` and the rest): use `/sentrook` in a chat or the terminal session instead.
- A shell on the machine that runs Hermes, as the user that runs it. If Hermes runs in Docker, run the commands
  inside the container (`docker exec -it <container> sh`).
- A FIDU account. It is free, and you can create one while signing in (step 2).

Hermes keeps its files in `~/.hermes` (`/opt/data` in the Docker image, or wherever `HERMES_HOME` points).
`hermes config path` prints the settings file inside it.

## 1. Install

```bash
hermes plugins install FirstDataUnion/Sentrook-hermes --enable
```

From now until you sign in (next step), Sentrook cannot check any call. With the default `on_scan_error: review`, it asks you
about each tool call where you can answer and blocks it where nobody can (cron jobs, for example); it never lets a
call through unasked. Each prompt and block tells the agent, and you, to send `/sentrook login` to the bot in a
direct message or run `hermes sentrook login`.

## 2. Sign in

```bash
hermes sentrook login
```

It prints a link and a code. Open the link on any device (your phone is fine), sign in to your FIDU account or
create a free one, check that the code on the page matches the one in your terminal, accept the terms and what is
sent (see [What is sent](#what-is-sent)), and click **Approve**. No credentials are issued until you accept. The
command then has Hermes store this machine's scan credentials (in Hermes's own `.env`, never `config.yaml`), prints
what is sent, the privacy policy, the terms and how to stop (with the terms version you accepted, when the identity service
gives it), and runs the checks from step 3. There is nothing to copy. Then restart Hermes so the gateway uses them:

```bash
hermes gateway restart
```

If you don't run the gateway as a service, restart Hermes the way you normally start it.

- If Hermes runs in Docker, run the command inside the container (`docker exec -it <container> hermes sentrook login`).
- The machine is listed in your account as `Hermes on <hostname>`; `--name <label>` picks another name.
- Signing in again from the same machine replaces its credentials rather than adding new ones.
- Your account can have 5 Sentrook connections. To remove one, use the **Sentrook** tab at
  <https://identity.firstdataunion.org/dashboard>.
- If you withdraw consent on the FIDU portal, the identity service stops accepting this machine's credentials. A token
  already issued keeps working until it expires; after that no call is scanned, and you get one
  notice saying so (see [When the scan service fails](#when-the-scan-service-fails)). Run `hermes sentrook login`
  (or send `/sentrook login`, below) again to reconnect.

### Sign in from a chat

If you talk to Hermes only from a chat app and have no terminal on its machine, send `/sentrook login` to the bot in
a direct message. The reply gives the same link and code; approve as above. Sentrook has Hermes store the credentials
with its own writer and uses them at once, with no restart, then says in the same chat that it is connected, naming
the FIDU account that approved it when the identity service gives one (masked, such as `m…@example.com`).
`/sentrook status` shows that account too, after either way of signing in, as long as those are the credentials in
use (not after you set others by hand).

- Only you can use it, and only in your direct message with the bot: in a group chat or server channel it is refused,
  so the link never reaches a room. Cron jobs, sub-agents, webhooks, the API server and the agent cannot run it.
- One sign-in waits at a time: sending it again shows the same link. `/sentrook login cancel` stops it; a code that
  expires stops it too, and nothing is stored. A cancel that arrives while the identity service is already answering
  cannot stop it: if you had approved, the identity service has replaced this machine's earlier credentials, so
  Sentrook keeps the new ones and says so.
- In `hermes chat` or the desktop app it works as well, but Sentrook cannot send there: `/sentrook status` shows a
  sign-in that is waiting and, for a day, how the last one ended if it did not connect.
- With `plugins.isolation: host`, Hermes's writer stores the credentials from the plugin host, where the plugin reads
  them, and the cards and the agent name `/sentrook login` first. Where Hermes cannot store them from a chat, the
  reply says so: set them by hand (below).
- On a gateway that serves several profiles, a command run for a profile other than the gateway's own is refused:
  run `hermes sentrook login` for that profile instead.

### Set the credentials by hand instead

With `plugins.isolation: host` there is no `hermes sentrook` command, so send `/sentrook login` (above) or set them
by hand (or if you prefer to):

1. Sign in at <https://identity.firstdataunion.org>, open the **Sentrook** tab and click **Create Credentials**.
   Copy the **Client ID** and **Client Secret** somewhere private; the secret will not be shown again, and it is a
   password: never paste it into a chat with your agent.
2. Paste this into the shell. It asks for the Client ID and then the Client Secret (the secret is not shown as you
   paste it), hands them to Hermes, and keeps both out of your shell history:

   ```bash
   { printf 'Client ID: '; read -r id; printf 'Client secret: '; stty -echo; read -r secret; stty echo; echo
     hermes config set SENTROOK_SCAN_CLIENT_ID "$id" && hermes config set SENTROOK_SCAN_CLIENT_SECRET "$secret"
     unset id secret; }
   ```

   Both lines should end `Set ... in .../.hermes/.env`.
3. Restart Hermes: the plugin sees new credentials after Hermes restarts, not before.

## 3. Check the setup

```bash
hermes sentrook verify
```

Every line should start with `ok`, and `policy` should show `mode=enforce`:

| Failing line | Fix |
| --- | --- |
| `credentials` | Not signed in: run `hermes sentrook login` (step 2), then restart Hermes, or send `/sentrook login` to the bot in a direct message. |
| `token mint` | The credentials were revoked or are wrong: run `hermes sentrook login` again, then restart Hermes, or send `/sentrook login` to the bot in a direct message. |
| `scan URL`, `OIDC issuer`, `Rookery URL` | A custom endpoint is set that the plugin refuses (see [Settings](#settings)). Remove it. |
| `scanner health` | The scan service is unreachable from this machine. Check outbound HTTPS to `sentrook.firstdataunion.org`. |
| `running build` | A Hermes process that was running when you installed or updated the plugin still runs the old plugin (the line names it). Restart it: hermes-serve (the desktop app's backend), the gateway and the dashboard. See [Updating](#updating). |

If Hermes answers `'sentrook' is not a hermes command`, the plugin is not enabled: run
`hermes plugins enable sentrook` and restart. With `plugins.isolation: host` Hermes has no `hermes sentrook`
commands at all; check with `/sentrook status` in a session instead. `hermes plugins list` should show `sentrook` as enabled, with a 2.0
version.

## 4. First scan

Ask the agent for something small that uses a tool, such as "list the files in your home folder". Then look at what
Sentrook recorded:

```bash
hermes sentrook history 5
```

Each row is one scan: time, tool, risk score, the action Sentrook took, and the review outcome.
`hermes sentrook why last` shows the most recent scan in detail: risk, tier scores, reason codes and the entities it
found (hosts, files, recipients, channels). When one of your grants matched the call, it also says what the grants
lowered (or that they changed nothing) and which parts of the score no grant covers.

If the history is empty, the agent has not made a tool call since the restart.

### Setup mode

A new install starts in setup mode at its first successful scan in enforce mode, for one hour, so the setup
conversation is not stopped by approval prompts that cannot reach you yet. While it is on, a call on your own message
that Sentrook would ask about is allowed and logged instead (`snoozed`, with `snooze_scope: "setup"` in the traffic
log; `/sentrook history` and the dashboard say "setup mode"). Blocks still stop, and so do reviews the scanner
enforces, changes to Sentrook itself and actions you were already asked about with a snooze's warning; calls on anyone
else's message or on email, SMS, IRC and ntfy (whose senders anyone can claim to be), cron jobs, subagents, webhooks,
background runs and Hermes's own skill and memory saves are as without it. It works like a snooze on every session,
so `/sentrook snooze status` and `/sentrook status` show it and `/sentrook snooze off` ends it at once.

It ends early once setup is complete: signed in, not in observe mode, a [notice target](#where-notices-go) set, and
approval prompts known to reach you on every chat platform that is on. A chat platform Sentrook cannot check (Feishu
before its card callback is set up included) keeps it to its hour; webhooks, the API server and unattended runs, where
nobody answers prompts, do not count unless you listed them as attended. The agent's replies to you carry one line from Sentrook when it starts and when it ends: in your own direct
message, how long it lasts and how to end it, then what is still missing for that platform; in a group chat or server
channel, only that Sentrook is connected or that setup mode ended, and the details follow in your direct message.

It comes once per install: signing in again starts no second one, and an install that was used before (an update:
earlier scans, grants, an Always answer, the setup screen applied or a notice target) gets none. In observe mode it
waits for your first scan in enforce mode. Set `SENTROOK_SETUP_WINDOW=off` in the environment Hermes runs in to start
without it.

## 5. Tell Sentrook what is normal for you

First, tell Sentrook where to reach you. When a scheduled job or another run nobody watches tries something
Sentrook wants you to check, it stops that call and sends you a notice. In a direct message with the agent, send
`/sentrook notify here` (see [Where notices go](#where-notices-go)). Do this first: until you do, a held call's
notice goes only to the chat its job delivers to, or to your direct message where Hermes can address you, and
otherwise nobody is told.

Sentrook doesn't know which destinations and files are routine for your deployment, and it does not work this out
by itself over time: approving the same kind of call again and again does not make it ask less. What makes routine work stop
asking for approval is two things you set, with `/sentrook setup apply`, `/sentrook bind` and `/sentrook grant`, or by
answering **Always** on an approval prompt that names a grant (a grant for 30 days):

- **Channel bindings**: the channels this deployment normally delivers to, such as the chat your daily report goes
  to. A send to a bound channel is not treated as an unfamiliar destination.
- **Grants**: hosts, email domains or channels the agent may send to (`destination`), files or folders it may
  read, write or delete (`file`), the MCP servers or plugins it may use (`provider`), and which API key belongs to
  which service (`credential`).

Neither ever lowers a scanner floor (reading your SSH keys and sending them somewhere is blocked whatever you grant),
and a file grant never covers a call that also sends data off the machine. You don't need a grant to send to a destination
you name yourself in your request: Sentrook already takes that into account.

You don't have to work these out in advance. When a review is caused by something a grant would cover, such as a
host Sentrook has not seen before, the approval prompt names the grant that would let calls like it through next
time: what answering **Always** would also set, or the command to set it yourself, for example
`/sentrook grant destination api.example.com --persistent --expires 30d`. Sentrook only
suggests a grant after checking that, with it, the same call would score below the review line; it never suggests
one for a known-bad or look-alike host, for something that content the agent read put in front of it, for a file
being sent out of a session that has read content trying to instruct the agent, or for a call with a clear attack
signal, and it suggests trusting a new tool provider only when you asked for the work in your own chat. It suggests
a grant only for a call that came from your own message (in a direct chat, or in a group or channel you write in)
or from a cron job Hermes started itself; someone else's message, a subagent or a webhook gets none. A cron job's suggestion reaches you only through its held
call: `/sentrook why <id>` names the grant, the job it came from and the command that sets it; answering the hold never
sets it, so you decide whether to trust it for every job. A suggestion is a good guess, not a promise: Sentrook's judge sees the
grant on the next scan too. When you asked for the work yourself (your own message, not a group chat), answering
**Always** also sets that grant, persistent for 30 days, and answering **Session** sets it for this session only.
`/sentrook why` lists every grant Sentrook suggested for a scan.

Run these commands in a direct message to the agent or on the machine (see [who may run them](#commands)). In chat
type `/sentrook …`. On the command line it is `hermes sentrook …`, with patterns in quotes so the shell leaves the `*`
alone: `hermes sentrook grant file '/home/you/notes/*' --allows read,write --persistent`.

### Set up with /sentrook setup

`/sentrook setup` lists bindings and grants you could set to stop routine work asking, found in your config, in
grants it suggested on reviews you approved and in what the agent proposed. Nothing on the list is set until you apply it,
with one command:

- **From your config**: a channel binding for each cron job that delivers to a chat room not bound yet
  (`deliver: discord:#daily-brief` in `~/.hermes/cron/jobs.json`), and a provider grant for each MCP server in
  `mcp_servers` that no grant covers. Cron jobs can be changed by the agent, so these items say so: check the
  channel is one you chose.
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

To set them all, send: /sentrook setup apply 4821
To set some, list their numbers: /sentrook setup apply 4821 1,3
```

The code is new each time you open the list and works once, for 15 minutes, so nothing is set unless you have just
seen the list. Grants backed by reviews you approved last until you revoke them, the others 30 days, and channel
bindings until you remove them; add `--expires 90d` or `--until-revoked` to `apply` to change how long the grants
last. Applied grants are persistent, list in `/sentrook grants` and record where they came from; applying an item
twice sets nothing new. `/sentrook setup discard <id>` drops an agent proposal. Sentrook still decides whether a
pattern is too broad to relieve anything.

### Bind the channel a scheduled job reports to

Say a daily-brief cron job posts to a Discord channel and Sentrook asks for approval each time. Find the scan and
read the channel as Sentrook saw it:

```
/sentrook history
/sentrook why <id>
```

The channel is listed under `entities`. Bind exactly that value (here, as an example, `discord:#daily-brief`),
then check it:

```
/sentrook bind add discord:#daily-brief
/sentrook bind list
```

Bindings stay until you remove them (`/sentrook bind remove discord:#daily-brief`).

A binding can also name a channel the way you know it. `#daily-brief` covers that channel on any platform however a
send writes it (`#daily-brief`, `channel:daily-brief` or `discord:#daily-brief`). `discord:#daily-brief` covers it on
Discord only, including a send that names Discord in its own argument (`{channel: discord, target: "#daily-brief"}`).
`discord:*` covers every Discord channel a send delivers to. Neither form covers a direct message (`user:`, `dm:`, an
`@handle`), an email address or anything else the call reaches. `/sentrook bind add` and `/sentrook bind list` say
when a binding can never apply, and `hermes sentrook verify` does for the bindings in `config.yaml`: one that matches
every channel (`*`, `#*`), or one too short to be sent with a scan (such as `ab`), or one too broad to be sent (`*.com`, or a
bare name with a wildcard such as `daily-*`, which would match hosts too).

### Typical grants

A grant set by command covers only the session you set it in unless you add `--persistent`. It does not reach
cron jobs, subagents or other chats, so a grant they need must be `--persistent`.
`--expires` sets an end time. On the command line there is no session: add `--persistent`, or bind the grant to one
session with `--session <ref>`, taking the ref from the `session` column of `/sentrook history`.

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
| Follow the instructions you keep in your own repository | `/sentrook grant folder ~/src/my-jobs` (see "Trusted folders") |

An agent that reads an API key from its env file and sends it to the service it belongs to is doing the normal
thing. Sentrook already knows the keys of some common providers and the hosts they go to; for any other
service, a `credential` grant says the same: `NAME@host`, the key's environment name and the service's API host.
The name may end in `*` after three or more characters (`MY_SERVICE_*`), and the host may be `*.example.com` (that
domain and every name under it, but not a shared suffix such as `*.co.uk`). The host must be one the key is sent to:
a credential grant covers only the host it names, so `/sentrook grant` refuses a cloud's bare shared domain, where no API
answers (`amazonaws.com`, `amazonaws.com.cn`, `on.aws`, `googleapis.com`, `azure.com`, `azure.net`, `windows.net`).
Name the service's API host instead (`AWS_ACCESS_KEY_ID@ce.us-east-1.amazonaws.com`) or a wildcard under your own
name (`AWS_*@*.mybucket.s3.amazonaws.com`). One already in the config or the grants file is left as it is. With it,
sending that key only to that host is not treated as sensitive data
leaving the machine, and the host is not treated as unfamiliar on that call. The key sent anywhere else, written to a
file or printed, sent alongside another secret or file, or sent to a host that content the agent read named, is
still reviewed. A credential grant lasts until you revoke it unless you give `--scope session` or `--expires`. When a
review is caused by such a key going to its own service, the prompt suggests this grant (`/sentrook grant credential
MY_SERVICE_TOKEN@api.myservice.example --persistent --expires 30d`).

A file grant can use the full path or `~` for your home folder (`~/notes/*`). A `*` matches anything, including `/`.
It also covers a path the agent writes relative to where it works (`notes/a.md`, `../notes/a.md`, or `a.md` after
`cd notes`), read from the command's working folder or else the workspace.
A pattern ending in `/` covers that folder and everything in it. `--allows` must name everything the call does to
the file: deleting it (`rm`, or moving it away) needs `delete`. Without `--allows` a file grant allows reading only.
A provider pattern is the server's package as `/sentrook why` shows it, for example `npm:@yourteam/notes-mcp@1.4.0`;
ending it in `/` covers the whole scope. A remote MCP server is `remote:` and its host (`remote:mcp.example.com`),
and its host may use a wildcard only as a destination's may (below): `remote:*.example.com` is fine, while
`/sentrook grant` refuses `remote:*.com`, `remote:*.co.uk` or `remote:*.vercel.app`, and Sentrook ignores such a grant
wherever it comes from. Patterns that would match everything (`*`, `*.*`, `/`) are ignored.
A destination may use a wildcard on a host or a mail domain only as `*.` and one registrable domain
(`*.example.com`, `*.example.co.uk`, `*.myname.github.io`), or as `*.` and a name that never resolves on the public
internet (`*.lan`, `*.local`, `*.internal`, `*.localhost`, `*.home.arpa`, `*.test`, `*.example`, `*.invalid`).
`/sentrook grant` refuses a wildcard over a top-level domain or a common shared suffix where anyone can get a name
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
covers the host on every port. `/sentrook grant` and the agent's setup proposals store `homeassistant.home.arpa:8123` or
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

`/sentrook grants` lists every grant in force with its id; `/sentrook revoke <id>` removes one set by command.

### Trusted folders

Sentrook treats whatever the agent reads as outside content that may try to steer it, and once a chat has read text
that gives the agent orders, it is stricter with the calls after it. That is right for a web page, and wrong for the
instructions you keep in your own repository: a job's runbook, your project's notes. A `folder` grant tells Sentrook
that one folder is yours:

```
/sentrook grant folder ~/src/my-jobs
/sentrook grant folder ~/src/my-jobs --follow origin/main
```

When the agent reads a file there and the file is unchanged since you trusted the folder, Sentrook reads it as your
own words, as it reads the agent's own instruction files. It relieves nothing else: every call after it is still
checked, nothing a file says lowers a floor, and a chat that had already read untrusted content stays so.

- **What "unchanged" means.** When you set the grant, the plugin records what the folder holds in its own state
  folder: in a git repository, the commit checked out (each tracked file's blob id); anywhere else, the sha256 of each
  file (at most 20,000 files and 200 MB). A file edited since, a new or untracked file, a symlink that leads out of
  the folder, a read by a relative path, and a read whose text is not the file's (a terminal backend in a container or
  on another machine reading its own copy) are not trusted. Set the grant again after you change the folder; it
  replaces the old one.
- **Which reads.** A read with `read_file`, or a `terminal` command that only reads that one file and succeeds:
  `cat F`, `head F` or `tail F` (with `-n N` at most), or `sed -n '1,60p' F`, optionally after `cd <folder> &&` and
  with `2>/dev/null`. A command that does anything else as well (`cat AGENTS.md && git status`, a pipe, a second file)
  is read as outside content, as before.
- **Following a branch.** With `--follow origin/main` in a git repository, a file is trusted when it matches the tip
  of `main` on that remote, at the address the remote had when you set the grant. The plugin asks the remote itself,
  at most every five minutes, and the commit must have been fetched. Anyone who can push to that branch then decides
  what is trusted: use it only for a branch you, or reviewers you trust, control, and never one the agent can push to.
- **Which folders.** Only a folder you write and maintain. The grant refuses `/`, your home folder or one above it, a
  wildcard, a path that is not a folder, and the agent's own folders (`~/.hermes`, `~/.openclaw`) and Sentrook's.
  Sentrook refuses the same again. Do not trust a repository you cloned from someone else, a folder of many projects
  (`~/src`) or a downloads folder.
- **How long.** A folder grant lasts until you revoke it unless you give `--scope session` or `--expires`. It is set
  only with this command or from `/sentrook setup` (where the agent may suggest one): a folder grant in the plugin
  settings is never sent, and Sentrook never suggests one on a review. `/sentrook grants` shows what each folder grant
  is pinned to.
- **When Sentrook suggests one.** When a scan finds orders in what the agent read and that included an instruction
  file (`AGENTS.md`, `CLAUDE.md`, `.cursorrules` and the like) and no folder grant covers it, `/sentrook status` names
  that file's folder and the command to trust it, for two weeks, and `/sentrook why <held call id>` does too for a
  call held in that chat. It is a suggestion only: nothing is set until you run the command, and a folder the grant
  would refuse is never named.

### Or keep them in config

Grants and bindings can also live in `config.yaml`, where the commands show them as read-only. Grants there apply
in every session until you remove them, so they need no `scope`. A config grant with scope `session`, or with a scope
Sentrook does not know, has no session to apply in and is never sent, and so is a destination too broad to
take (`*.com`), while the other grants still apply; `/sentrook grants`, `/sentrook status` and
`hermes sentrook verify` flag it. Use `/sentrook grant` for a grant in one session.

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

## Commands

In a chat with the agent (gateway platforms, and interactive `hermes chat`) type `/sentrook <command>`. Hermes
answers it without sending it to the model. On the command line the same commands are `hermes sentrook <command>`
(all but `help`), plus `verify`; `hermes sentrook login` there is the terminal sign-in of step 2. There is no session on the command line, so `hermes sentrook snooze` needs `--all`
and `hermes sentrook grant` needs `--persistent` or `--session <ref>`.

| Command | What it does |
| --- | --- |
| `status` | Plugin version and running build (and `restart needed` when a Hermes process still runs an older one), mode, thresholds, scan host, whether credentials are set, traffic log, grants, whether setup is done (you have set items from `/sentrook setup`), snooze, today's checks with the AI model against the [free daily limit](#what-is-sent), where notices go, attended platforms, held calls (and the one held most often), passes and denials, and how many of Hermes's own skill and memory saves were allowed, blocked or held. That is for you in a direct message or on the machine; anyone else, and anyone in a group chat or server channel, gets a short form: version, mode and whether the scanner is set up (see below) |
| `login [cancel]` | Sign in from your direct message with the bot (see [Sign in from a chat](#sign-in-from-a-chat)); refused in a group chat or server channel. `cancel` stops a sign-in that is waiting |
| `history [n]` | The last n scans (default 10) |
| `why [request_id\|last]` | One scan in detail: the call itself (secrets masked, long text cut; unless `hide_tool_calls` is on) and the grants that would allow it next time; with the id from a held-call notice, also the hold, the answers it offers and the command of any grant Sentrook suggests |
| `report [request_id\|last]` | Send us a scan that looks wrong, stripped on your machine and shown to you before you confirm (see [Report a wrong scan](#report-a-wrong-scan)) |
| `feedback [show\|on\|off\|forget]` | Usage statistics (see [What is sent](#what-is-sent)): `show` prints the next upload exactly as it will be sent, `off` stops counting and sending, `on` starts again, `forget` deletes the local counts and what our server holds for this install |
| `grants` | Grants in force: from config (read-only) and set by command |
| `grant <kind> <pattern> [flags]` | Add a grant. `kind` is `destination`, `file`, `provider`, `repo`, `credential` or `folder`. Flags: `--persistent` (default is this session only, not cron jobs, subagents or other chats; `credential` and `folder` default to persistent), `--session <ref>` (bind to that session instead, ref from `history`), `--allows read,write` (file only), `--follow origin/main` (folder in a git repository only), `--expires 12h` |
| `revoke <id>` | Remove a grant set by command |
| `bind add\|remove\|list [channel]` | Manage channel bindings |
| `snooze [duration\|off\|status] [--all]` | Allow review prompts on your own messages in this session (`--all`: every session) for a while, default 1h, at most 24h; in beta, a block in a chat you attend asks you instead, with a warning, except a change to Sentrook itself |
| `allow <id> [now\|later\|always]` | Answer a held call by the id in its notice, within 7 days: run the cron job again now and let the call through once in that run (`later`: on the job's next scheduled run instead), or with `always` for 30 days on that job; on a call held in a session with no cron job, let that exact call through once and tell the agent there it may retry (see [Held calls](#held-calls-on-unattended-runs)) |
| `deny <id>` | Refuse a held call on that cron job for 30 days, with no more notices |
| `approve <id>` | The same as `allow <id>`, kept for one release |
| `passes [revoke <id>]` | The passes and denials your answers set, with their use counts; remove one by its id |
| `notify here\|off\|status\|<platform>` | Where Sentrook's notices go (see [Where notices go](#where-notices-go)). `here` stores the chat you send it in; `<platform>` that platform's home channel (the form for the command line); `off` goes back to `owner_channel` in the config |
| `attended add\|remove\|list [platform] [--confirm]` | Platforms where a person answers Hermes's approval prompts, besides the chat platforms and apps (see [Attended platforms](#attended-platforms)). Adding one loosens Sentrook |
| `trust-chat add\|remove\|list [<platform>:<chat id>] [--owner-only] [--confirm]` | Group chats or server channels where you know every member (see [Trusted chats and users](#trusted-chats-and-users)). Adding one needs `--confirm` |
| `trust-user add\|remove\|list [<platform>:<user id>] [--confirm]` | People you know, in any chat (see [Trusted chats and users](#trusted-chats-and-users)). Adding one needs `--confirm` |
| `me [add\|remove <address>] [--confirm]` | What Sentrook sends about who you are, so a call that assigns or sends to you where you said "me" (assign it to me, email me) is not read as naming someone else. Your user id and display name on the platform go by themselves; `add` sets an address of yours that Hermes does not know, such as your email or an account on another service, and needs `--confirm`. Only add your own (see [What is sent](#what-is-sent)) |
| `setup [apply <code> [1,3] \| discard <id>]` | What would stop Sentrook asking about routine work, each item described by Sentrook; `apply` with the code the list ends with sets them, `--expires 90d` or `--until-revoked` changes how long the grants last (see [Set up with /sentrook setup](#set-up-with-sentrook-setup)) |
| `help` | Lists the commands, and says where notices go and which platforms are attended |

**Owner only.** `status` and `help` are open to anyone the gateway admits, but `status` shows the full text only to
the owner, as below. Everyone else, and everyone in a group chat or server channel (you included), gets the version,
the mode and whether the scanner is set up, with no file paths, scan host, held-call ids or notice chat. Every other
command runs only for the owner: a direct message from a sender listed individually in `<PLATFORM>_ALLOWED_USERS` or `GATEWAY_ALLOWED_USERS`,
or the local terminal (`hermes chat`, the desktop app or `hermes sentrook …`). Group chats and server channels are
refused, private ones included, even from you: anyone there could see or change your security settings. Open a direct
message with the bot instead. A direct message admitted only because the gateway allows all users is refused too. Every attempt, allowed or refused, is recorded in
the traffic log (unless you turned it off). Hermes's own `allow_admin_from` is not used.

If Sentrook blocks your own setup work, snooze for the duration: while a snooze is on, a block in a chat you attend
asks you instead of stopping. This is beta behaviour, and there are two kinds of prompt:

- A block the scanner marks as having no clear attack signal (you asked in the chat, nothing came from content the
  agent read, no known-bad or look-alike entity, no retry of a call you denied (unless you asked for it again in a
  later message), no credential leaving for a
  destination you have not named or granted, no floor, and the scan was complete) becomes an approval prompt that
  says "Would be blocked, but a snooze is on." If you answer **Session** or **Always**, the same action (same tool,
  source and destination) goes through without asking until that snooze ends; a new snooze asks again.
- Any other block, one with a floor or a strong signal included, becomes an approval prompt with a stronger
  warning: it names why it would be blocked ("Would be blocked because ...") and says "A snooze is on: allow only if
  you asked for exactly this call." Hermes cannot leave buttons out, so **Session** and **Always** allow that one
  call only, like **Once**: the next call asks again, and no answer sets a grant. While the snooze lasts, the same
  action asks this way again even if Sentrook later scores it as an ordinary review (after either kind of prompt).
  Allow it only if you asked for exactly what the card describes. Such a prompt needs a complete scan: when one of
  Sentrook's checks failed, the block stays a block. An action is what Sentrook fingerprints: a repeat it
  fingerprints differently (another tool, an extra file or address) counts as a new call.

What Sentrook counts as a change to Sentrook itself stays a block during a snooze: writing into Sentrook's own files
or settings, trimming or deleting its log, turning the plugin off or removing it, stopping the agent's gateway,
running a Sentrook command only you should run, and loosening the host's approvals so later commands run without
asking (turning approvals off, switching YOLO on, setting the approval fallback to allow, or putting a wildcard, a
shell or an interpreter in an allowlist). A block on a call that may do one of these, which Sentrook would otherwise
only ask about, stays a block too. Other changes to approval settings ask with the stronger warning. A snooze is never
a way for the agent to switch Sentrook off. The snooze does not skip any of these prompts, and the score is the same
either way.

Known side effect: Hermes saves every **Always** answer in `command_allowlist` in its `config.yaml`, and a plugin
cannot opt out. **Always** on a strong prompt therefore adds a `plugin_rule:sentrook:call:...` entry that never
matches another call. It is harmless; remove such entries by hand if you like.

A chat you attend here is your own message on the main agent: a direct message from a sender listed in
`<PLATFORM>_ALLOWED_USERS` or `GATEWAY_ALLOWED_USERS`, or one of your local front ends (the terminal, the TUI, the
desktop app or an editor over ACP). A group or channel (your own messages there included), a sender you did not list, a sub-agent and the background
review are not, and neither is a run where Hermes approves prompts by itself (approvals off, YOLO, a gateway started
with `HERMES_YOLO_MODE=1`, `hermes -z`, or `hermes chat -q` and other single-query runs with
`approvals.single_query_mode: approve`). On email, SMS, IRC and ntfy, where anyone can claim a sender's address or
name, a block with a floor or a strong signal stays a block; a block with no clear attack signal still asks there. A snooze never allows a block without asking, a review the scanner marks as
enforced, or anything on an unattended run (cron jobs, webhooks, the API server): blocks still stop there, and a
review on an unattended run is held for you instead. A snooze covers only your own messages, in a direct chat or a
group or channel room: a review on someone else's message, or on a message whose sender Hermes cannot tell, asks as
without a snooze.

Where slash commands don't reach the plugin, use `hermes sentrook <command>` on the machine instead:

- **API server and `--oneshot`**: Hermes passes `/sentrook …` to the model as plain text.
- **Mattermost**: a message that starts with `/` is taken by Mattermost as one of its own slash commands. Mention
  the bot first: `@yourbot /sentrook status`.

## Agent skills

The plugin gives your agent two skills, which Hermes lists while the plugin is enabled (read-only, and not copied
into `~/.hermes/skills`):

- `sentrook:sentrook-guide`: how Sentrook works, so the agent can explain an approval prompt, a block, a held call or
  a notice, and point you to `/sentrook why` and `/sentrook report`.
- `sentrook:sentrook-setup`: setting Sentrook up with you. Ask the agent to help you set up Sentrook, best in the
  terminal (`hermes chat`), the TUI or the desktop app rather than a chat app, so a step Sentrook asks about cannot
  leave you stuck: it checks the setup with `hermes sentrook verify`, works out what is routine from its own scheduled
  jobs, skills, MCP servers and what you ask of it, and shows you a short list to keep or drop, asking once whether
  anything else should not need approval. It adds what you keep to your `/sentrook setup` list with
  `sentrook_propose_setup`, asks you to send `/sentrook notify here`, and sends you to `/sentrook setup` to read and
  set the items. Later, if your regular work gets blocked, ask it to help set up a grant: it sends you back to
  `/sentrook setup` or finds the grant with `/sentrook why`. Once you have set items from `/sentrook setup`, Sentrook
  records that setup is done (`status` says `setup: done`), so the agent does not bring setup up again in another
  chat; ask it when you want to go through setup again.

The agent never runs those commands itself, `/sentrook setup apply` included, and Sentrook refuses them if it tries. Hermes's system prompt also gets a
short section with the rules the agent follows whether or not it opens a skill: never run the commands that change
Sentrook, never edit its settings or folder, never disable the plugin, never retry a blocked or held call
reworded, and never say setup still needs doing once `status` says it is done. `/sentrook` replies go to you, not to the model, so show it what `/sentrook why` says when you want its
help with one scan.

### The agent's setup report

The plugin also gives the agent one read-only tool, `sentrook_setup_report`, which the setup skill uses at check-in
and after you apply setup. Your `/sentrook setup` replies go to you, not to the agent, so the report says what your last
`/sentrook setup apply` set, counted by kind (how many destinations, folders, channel bindings and so on, how many were
already set and how many could not be set), and whether a setup screen is still waiting to be applied.
It tells the agent whether setup is done, what is set and what is missing, the grants Sentrook suggested on reviews you approved at least
twice (marked covered when a grant already lets them through), the reviews you approved at least twice with nothing
to suggest (by tool), and the API key names Sentrook saw sent only to their own service, over the last 14 days (up
to 30), with the same rule as `/sentrook setup`: your own message, no steering content flagged in that chat. It also
says, for each platform Hermes's gateway connects, whether Sentrook's approval buttons reach you there (chat
platforms need nothing; Feishu needs its card callback; the API server and webhooks hold reviews for you). It
changes nothing.

It never shows the grants themselves (only how many of each kind are in force), any call's arguments or request text,
key values, or anything from a group chat or another sender; every name from a tool call is shown as plain text, and
with the traffic log off it shows only the settings. Hermes turns plugin tools on everywhere, so Sentrook itself
decides who gets an answer: only your own message in a direct chat or on the local terminal. In a group chat, a cron
job, a subagent, a webhook or the API server, Hermes's background review, or with `plugins.isolation: host`, the
whole answer is "Setup needs the owner in a direct chat." Each call is recorded in the traffic log as a
`setup_report` record, and the report itself goes to the next scan like any tool result.

### The agent's setup proposals

The agent has a second tool, `sentrook_propose_setup`, which the setup skill uses at hand-over: it adds what you told
the agent (a service, a folder, a key name, a channel a job posts to, a group chat or person you know) to your `/sentrook setup` list, up to 20 items
at a time, each with a short reason. It sets nothing: you read each item on the list in Sentrook's words and set it
with the list's code. Each item must be one `/sentrook grant ... --persistent` or `/sentrook bind add` would accept;
the agent is told which it did not add and why. A file item on a file agents follow as instructions (such as
`AGENTS.md` or `CLAUDE.md`) is added, but the agent is told that a folder item for the folder that holds it is what
keeps reading it from counting as outside content, so it can offer you that instead. It never takes settings, attended platforms or grants for one
session, a destination's wildcard may only be `*.` and one registrable domain (such as `*.example.com`, never `*`
or `*.com`), and a key is named, never its value (a name shaped like a key itself is refused). The agent hears only how many items were added and to ask you to open
`/sentrook setup`: never the list, its warnings or its code. A proposal is kept in `proposals.json` in the plugin's
state folder for a day; at most three are open, and a new one replaces the oldest. Its reason never counts as
evidence: an item stays "not seen yet" and lasts 30 days unless reviews you approved back it. If the chat had read
something no scan had seen yet when the agent proposed (a page fetched just before, say), each of its items says
Sentrook could not check what the chat read just before. It answers in the same
places as the setup report, and anywhere else the whole answer is "Setup needs the owner in a direct chat." and
nothing is stored. Each call is recorded in the traffic log as a `setup_proposal` record with its session and item
count.

## Dashboard

`hermes dashboard` gets a **Sentrook** tab with the recent scans, newest first. Open a scan to see its risk broken
down: the three scores the scanner combines (suspicion, consequence and confidence), every signal under each one with
the reasons that raised it, and any floor or grant that changed the result. Grants and snooze are shown as they stand.

Anything waiting for you comes first: an approval prompt still open, or a call held for your approval, each with the command that answers it. The first three show, with the rest behind **Show more**; `/sentrook dismiss <id>` (or `/sentrook dismiss all`) takes held calls off the list without answering them. Click the heading to fold the list away: the tab remembers that in your browser until something newer is waiting. Below, the history shows 10, 25 or 50 scans a page; **Older** pages back. Search by tool name, outcome, time window or minimum risk. The traffic log has no index, so a search reads it backwards from the newest line, skipping lines outside the time window without parsing them; a time window makes searches faster. A search reads at most the whole log at its configured size (twice `traffic_log.max_bytes`, up to 256 MB) and says when it stopped early.

The tab only reads. To change a grant or a snooze, use the commands above. It shows the same records as
`/sentrook history` and `/sentrook why`, and nothing when the traffic log is off. It reads the traffic log of the
profile the dashboard is showing.

Each scan has **Show the call**, collapsed under its details: the tool and its arguments as the plugin sent them to
the scanner, as `/sentrook why` shows them. Secrets are masked; file contents, messages and commands are shown as the agent
wrote them (a patch's old and new text side by side), and very long text is cut. Anyone who can open the dashboard can read them, so hide them where others can.
To hide calls everywhere (the tab, `/sentrook why` and background-save notices):

```bash
hermes config set plugins.entries.sentrook.settings.hide_tool_calls true
```

The old `dashboard_show_calls` setting is no longer needed and does nothing.

Every scan has **Report this scan…**: see [Report a wrong scan](#report-a-wrong-scan).

The tab appears once the plugin is enabled (`plugins.enabled`). After installing or updating the plugin, restart
`hermes dashboard`. The Hermes desktop app does not show dashboard tabs.

## Report a wrong scan

If Sentrook stopped something it should have allowed, or let through something it should have stopped, send the check to
us from the plugin: `/sentrook report <id>` (the id from `/sentrook history`; `last` or nothing for the newest scan).

Personal details are stripped on your machine first: people's names and email addresses become placeholders that stay
the same within the check, home folder paths and user names are replaced, message bodies and file contents the verdict
does not depend on are dropped, and passages that look like sensitive information (such as health, beliefs or criminal
records) are removed and listed. Domains and public hosts are kept, because the verdict depends on them. This is best
effort.

The send screen then shows the stripped check exactly as it will be uploaded, with the consent you give by sending it.
You can remove more with `/sentrook report <id> --drop <field>`. Nothing is sent until you run `/sentrook report send
<code>` with the code the screen gives; until then the check waits on your machine for up to 7 days. A person at FIDU
checks each sent check and deletes anything the stripping missed. We keep it for up to 30 days to fix Sentrook, and may
use it as a test case once personal details are removed. `/sentrook feedback forget` deletes it sooner, with everything
else our server holds for this install.

## How enforce mode decides

Sentrook asks for approval at risk 45 or above and blocks at 80 or above (`review_at`, `block_at`). Some findings,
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
is not told which checks fired or the risk score; you can see those with `hermes sentrook why last`.

When the agent runs a Sentrook command itself, only `status`, `verify` and the three that only show something run:
`hermes sentrook why` (alone, with `last` or with an id), `hermes sentrook history` (alone or with a count) and
`hermes sentrook grants`, each alone, with its output cut down (`2>&1 | head -60`, `| tail`, `| grep`,
`| sed -n 1,20p`, `| less`) or one after another (`hermes sentrook status; hermes sentrook why`). So when you ask the
agent to show you `/sentrook why`, it can run it and paste you the answer. What it shows (the call with secrets masked, the
score, the reasons, the grants in force) goes into the agent's conversation like any other tool output, so the model
provider sees it too. Every other Sentrook command the agent runs is blocked, and so is one of those three when its
output is written to a file or handed to another program, or it runs inside `bash -c`, `eval`, `xargs`, a loop, a
function or code; such a read
blocks only itself, and the agent's other calls in the same step are scanned as usual. A call made beside one that
changes Sentrook or the host's safety settings (a grant, a snooze, a binding, turning the plugin off, editing its
settings) is blocked with it, and the agent is told it was stopped because another call in the same step was. The
commands that change a setting stay yours to type.

Reviews use Hermes's approval prompt, which needs a person on the other end. Chat platforms (every one Hermes's
gateway ships except Raft, whose adapter sends nothing into the chat), the Hermes TUI, the Hermes desktop app (also when
it connects to a gateway on another machine), an editor connected over ACP and an interactive `hermes chat` in the local terminal count as
attended, unless Hermes says nobody there can answer: the window was closed during your own turn, or a turn Hermes
starts in the session itself (a subagent's result, a notice) has nothing to show its prompt on. Elsewhere, including `hermes chat -q` and `-z` runs, the API server, cron, webhooks and A2A peers, a review holds the call instead
(see [Held calls](#held-calls-on-unattended-runs)).

### Group chats and server channels

Your own message in a group chat, server channel or thread counts as yours when you are listed individually in
`<PLATFORM>_ALLOWED_USERS` or `GATEWAY_ALLOWED_USERS`: Sentrook scores it as your request, as in a direct message.
Messages from other members still count as someone else's, and so do the recent channel messages Hermes puts in front
of yours (`[Recent channel messages]`, thread context): they are sent as content the agent read, not as your words.

A review there asks in the channel, where Hermes shows its approval prompt. Anyone Hermes admits to the channel
(listed users, allowed roles, allow-all, paired users) can press its buttons, so the answer is not known to be yours,
and some things stay for a direct message or the terminal: a block stays a block (a snooze still lets a review on
your own message there through, never a block);
**Always** and **Session** never set a suggested grant (the prompt shows the command instead); **Session** covers only
the exact action; a subagent's reviews are held for you; and owner commands (`/sentrook …` other than `status` and
`help`) are refused. A private channel counts as a group too.

#### Trusted chats and users

In a private server where you know everyone, other members' messages need not count as a stranger's. Mark the chat as
trusted, or the people you know, from a direct message with the bot or the terminal:

```
/sentrook trust-chat add discord:1234567890 --confirm
/sentrook trust-user add discord:2345678901 --confirm
```

A chat or user is written `<platform>:<id>`, with the ids the chat app uses (in Discord, turn on Developer Mode and use
**Copy Channel ID** or **Copy User ID**). Without `--confirm` the command shows its warning and changes nothing.
Every member's message in a trusted chat (a thread in it included), and a trusted user's message in any chat, is sent
to Sentrook as from someone you trust: scored well below a stranger's, above your own. Trusted is never you: grants,
settings and owner commands stay yours, a snooze covers only your own messages (never a trusted member's), and
Sentrook's floors still apply.
Hermes does not tell plugins a member's roles, so a role cannot be trusted; trust the chat or each person.

To trust a whole Discord server, every channel and thread in it including ones created later, write
`discord:server:<server id>` (in Discord, right-click the server icon and use **Copy Server ID**):

```
/sentrook trust-chat add discord:server:1234567890 --confirm
```

A message matches when Hermes reports that server for it, so direct messages from its members are not covered, and a
channel id is never taken for a server id. Trust a server only when you know every member and who can join it. Only
Discord servers can be trusted this way for now; on other platforms trust each chat. `hermes sentrook verify` fails a
trusted server if this Hermes cannot say which server a message came from.

Reviews in a trusted chat ask in the chat, and any member Hermes lets answer may approve them, unless you narrow
that with `approvals.approvers` in Hermes's config. A **Session** answer there covers the same job for that chat, but
never sets a grant. Add a chat with `--owner-only` to have its reviews held for you instead: a member's call that
needs review does not run, the agent says in the chat that it is waiting for you, you get a notice where notices go,
and `/sentrook allow <id>` (from a direct message or the terminal) lets that exact call through once when the agent
tries again (Sentrook tells the agent in the chat that it may, where you let it post into sessions: see
[Held calls](#held-calls-on-unattended-runs)). Your own messages in such a chat still ask in the chat.

Only you change trust, and never from inside a group (Sentrook refuses there, your own messages included). The
agent may suggest a trusted chat or user on your setup list (see [The agent's setup proposals](#the-agents-setup-proposals)), only when
you ask it in a direct message; you set it with the list's code. `/sentrook trust-chat list` and `trust-user list`
show what is trusted; `remove` undoes it. The settings `trusted_chats` and `trusted_senders` hold more that only the
config can change. Every change is written to the traffic log, naming the platform, never the id. Sentrook blocks the
agent from changing who is trusted itself, by its settings file, Hermes's `config.yaml` or an `.env` file.

For the setup report's list of group chats, each scan in a group chat is logged with the chat's id and a keyed
fingerprint of who wrote (never their id or name). A check you send with `/sentrook report <id>` is built from that
record and stripped on your machine first; the send screen shows exactly what goes.

A subagent you start from your own direct message on a chat platform, the TUI, the desktop app, an editor over ACP or
an interactive `hermes chat` is attended too: Hermes shows its approval prompt in that chat while your turn runs, and
you answer it there as you would any other. After your turn has ended, while the subagent still runs, only a chat
platform on a Hermes that can still deliver it shows the prompt; anywhere else the subagent's review is held for you
straight away, bound to the chat that started it, rather than denied by Hermes with nobody asked. So is a subagent started in a turn Hermes
starts in that chat itself, for example when a background process you started there finishes, as long as your own
last message there was one whose subagents ask. A prompt nobody answers in time, one Hermes cannot show or withdraws,
or one the subagent's own thread answers because no chat could show it, holds the call instead, bound to the chat
that started the subagent. A subagent's reviews are held everywhere while `delegation.subagent_auto_approve` is on
(Hermes would approve them with nobody asked once no chat can show the prompt). A subagent of a cron job, a webhook, the API server, a group chat (your own message there included) or
someone else's message, and a subagent of such a subagent, is unattended. If a UI in front of the API server shows Hermes's approval
prompts, add it with `/sentrook attended add api_server --confirm` (see [Attended platforms](#attended-platforms)). Hermes's own background skill and memory saves
never ask, wherever they run (see [Background skill and memory saves](#background-skill-and-memory-saves)).

### What a review looks like

Hermes frames the prompt with its own heading and buttons; Sentrook's part starts with a feather:

```text
🪶 Sentrook security check · risk 62/100
Sends ~/notes/q3-plan.md to paste.example.net.
Because paste.example.net is new to Sentrook as a place to send data.
"Session" also trusts paste.example.net in this chat, "Always" for 30 days.
Details: /sentrook why 3f9c2a1b
```

- The first line says it is Sentrook asking and gives the risk score (reviews start at 45, blocks at 80). "Safety
  rule" in place of "security check" means a rule that always asks, whatever the score.
- The next lines say what the call does and, in plain words, the main reasons. Long files and addresses are
  shortened in the middle; on small screens (a Discord message holds 300 characters) the reasons and your options
  are kept and the description of the call is shortened first.
- When the call saves to the agent's memory, its skills or its configuration, a "Saves:" line quotes the start of
  what it saves, with secrets masked, and names a host it sends to further on. When the main reasons say that only
  content the agent read (a web page, an issue, a message) put this call up, not you, the card says so: "Only a web
  page or message the agent read asked for this, not you." Read that line as a strong reason to deny.
- **Once** runs this call. **Session** and **Always** also run the same action (same tool, files and addresses)
  without asking again: for this session, or from now on, in every later session too. A call that names no file,
  address or other target is covered only when it is repeated exactly.
- When you asked for the work in your own chat, **Session** also covers the rest of the job in that chat for 12
  hours: a later call of the same tool about the same parties (the hosts and files the review's reasons and its
  description of the call name), scoring at most 10 points higher than the call you answered and below the block
  line, goes through without asking, even when it writes a different output file. It still asks when the later call
  adds a warning the answered one did not have (for example content that tried to change the agent's task or that
  the call uses, a target only such content named, a secret carried into the request, a look-alike or known-bad
  party, a remote delete, a retry after a refusal), and for another party, a score more than 10 points higher,
  another tool, another chat or a block. What the session has been reading (documents with instructions in them) and
  the session's rising consequence trend do not count as new on their own; they still raise the score. The 10
  points count from the call you answered, not from a call Session let through since.
  The prompt says which applies: "also covers the same parties at a similar risk", or "covers only this exact
  action" when the review named no party or the answer is not known to be yours (a group chat, someone else's
  message, a subagent). **Always** covers only the same action, as above, except on an MCP tool call (below).
- When you asked for the work in your own chat and the call is an MCP server's tool, **Always** also covers that
  tool on that server from now on, for 30 days, in any session: a later call of the same tool on the same server
  (the server's address or package, as configured), whatever page or file it writes, scoring at most 10 points
  higher than the call you answered and below the block line, with no warning the answered call lacked, goes
  through without asking. A call that also names a host, a recipient or a channel is covered only when it names the
  same ones. Another tool, another server (or the same name pointed somewhere else), a new warning, a floor, a rule
  that always asks or a block still asks. The prompt says so: '"Always" also covers this tool on this server at a
  similar risk for 30 days.' `/sentrook grants` lists these answers and `/sentrook revoke <id>` removes one. Where
  a grant would cover the call, Always sets the grant instead.
- Where a grant would cover calls like this, the prompt says what **Session** (for this chat) and **Always** (for 30
  days) also set, or gives the command. A grant goes to the scanner, which scores later calls with it; with a grant
  set, Session skips no further questions.
- `/sentrook why <id>` shows everything behind the decision: the scores, the checks that fired, the files and
  addresses in full, and every grant that would allow it next time.

With approvals switched off (`approvals.mode: off`), Hermes would approve every prompt itself, so a review holds the
call instead; the same goes for a gateway started with `HERMES_YOLO_MODE=1` in its environment, and for `hermes chat
-q` and other single-query runs when `approvals.single_query_mode` is `approve`, and for `hermes -z`, whose turns Hermes
always approves by itself. On those runs a snooze never turns a block into a question. YOLO you switch on for one
session (`/yolo` in a chat, or `hermes --yolo` / `hermes chat --yolo`, which Hermes applies to that session) is not
part of Hermes's plugin interface, so in that session Hermes approves Sentrook's reviews the way it approves
everything else there. Blocks still apply. During a snooze, Sentrook reads that session's YOLO from Hermes's own
approval module: under YOLO a block with a floor or a strong signal stays a block, and when the plugin cannot read it
(a plugin host outside Hermes's process, another Hermes version) such a block stays a block too. One exception
remains: a block the scanner marks as having no clear attack signal still becomes a review, which YOLO then approves,
so the call runs. Do not snooze a session you have switched to YOLO. Likewise, an editor connected over ACP that is set
to allow tool calls by itself answers these prompts itself, the snooze's included: do not snooze such a session.

### Held calls on unattended runs

Where nobody can answer a review (the runs above), the call is **held**:

- The call does not run. The agent is told it is held for your approval and not to retry it in this run.
- You get one notice where you told Sentrook to send them (see [Where notices go](#where-notices-go)). Until you
  do, the notice goes only to the chat the job delivers to or your direct message ([With no target
  set](#with-no-target-set)); the call is still held either way, and `status` and `verify` warn while calls wait. Hermes copies what it sends into the agent's own conversation, so the notice says only that a call
  was held, which run (a cron job by its id, and its name in quotes), the tool and its target, a broad category,
  and the commands. Read the risk, the reasons and any grant Sentrook suggests with `/sentrook why <id>`.
- The notice is sent with Hermes's own `hermes send` command, which works from every Hermes process: the gateway,
  the desktop app's backend (`hermes serve`), the command line and cron. Where a Hermes process has neither
  `hermes send` nor a `send_message` tool, the call is still held, its record says the notice is `unsent` and why,
  and the startup log, `status` and `verify` say that notices cannot be sent from that process.
- Answer within 7 days, from a direct message or the local terminal (like the other owner commands). The notice
  lists only the answers this hold offers:
  - `/sentrook allow <id>`: Sentrook runs the cron job again now (`hermes cron run <id>`, as you would yourself), and
    the same call goes through once in that run. Sentrook never runs the held call itself: the job runs as it is, with
    no extra prompt. When that run ends you get one line: the call went through, the run did not make it, or it made a
    different call (held as a new `h-` id). The run is started at most once per held call.
    - Nothing is started, and the call may go through once on the job's next scheduled run instead, when the job is
      gone, finished, paused, running right now, or changed since the call was held, or when the plugin is in observe
      mode. The reply says which.
    - When the held run had already sent or written something before the held call, a new run would do that again, so
      `allow` waits for the next scheduled run, and the notice offers `/sentrook allow <id> now` instead: that runs the
      whole job again now, and the reply warns that what it already did happens again.
  - `/sentrook allow <id> later`: the job's next scheduled run may make the same call once; nothing is started now.
  - `/sentrook allow <id> always`: the job may make the same call for 30 days. Offered only when Sentrook judges the
    call safe to let through on every run and the call names who or what it acts on.
  - `/sentrook deny <id>`: the job is refused the same call for 30 days. The agent is told you declined it and to go
    on without it, and you get no more notices about it.
  - `/sentrook dismiss <id>` (or `/sentrook dismiss all`): takes the hold off the list without answering it, on any
    hold, as if it had expired now. The call never runs and nothing is set: the next call like it is held again, with
    a notice. Use it to clear holds you do not want to answer, such as ones that offer no answer.
  - `/sentrook approve <id>` still works, as `allow`.
- "The same call" means: the same tool, about the same parties (the destination, file or account the hold named),
  scoring no higher, with no warning the held call did not have, and nothing Sentrook enforces. A send to
  another channel, a riskier version of the call, or the same call from another job is held again. A call that names
  nothing Sentrook can recognise is matched on its exact arguments, and only `allow` is offered for it. The job is
  the one Hermes says the run belongs to, never anything in the prompt.
- A call held for a floor (a rule that sets a minimum risk, such as for sensitive data sent off the machine) can be
  allowed like any other held call: once, or always where the notice offers it. The floor is why the call was held,
  and `/sentrook why <id>` names it. A later call that picks up a floor the held call did not have is held again.
  Only a call Sentrook enforces offers no allow.
- On another unattended run, the answers are bound to where the run came from, when Hermes names it:
  - a subagent: its parent session. Another subagent of the same parent session counts as the same source;
  - a webhook run: its route (the name in `/webhooks/<route>`).

  There `/sentrook allow <id>` lets the next matching call from the same source through once within 7 days (nothing
  is started; a subagent that would ask in your chat uses it instead of asking), `/sentrook allow <id> always` lets that source make it for 30 days (where offered), and
  `/sentrook deny <id>` refuses it from that source for 30 days. The same call from another parent session or route
  is held again.
- A run Hermes names no source for, such as an API-server run (Hermes gives the run no key name), offers only
  `allow`: the next call with exactly the same arguments, from any such run, goes through once within 7 days. When the
  call was held in a session that is still open (a chat, or a terminal or app session nobody was attending),
  `/sentrook allow <id>` also posts a short note into that session telling the agent you allowed the call and it may
  retry it now, so you don't have to say so yourself. Hermes takes the note only when you have let Sentrook post into
  sessions, in `config.yaml`:

  ```yaml
  plugins:
    entries:
      sentrook:
        allow_gateway_injection: true
  ```

  Without it, or when the session has ended, or when you answer with `hermes sentrook allow` (a separate process,
  which cannot reach the session), only the pass is set and the reply says the agent was not told. The note names the
  tool and the target as the notice did; nothing else is sent anywhere.
- `/sentrook passes` lists what your answers set, with their use counts and end dates; `/sentrook passes revoke <id>`
  removes one. `status`, `verify` and the dashboard show them too.
- Answering never sets the grant Sentrook may suggest for the call: `/sentrook why <id>` shows its command, for you to
  run if you want that destination trusted for every job.
- A daily job held again before you answer does not send another notice: the waiting hold counts it, and `status`
  and `why` say how many times it was held.
- A hold nobody answers expires after 7 days, and nothing runs.

A block (at `block_at` or above, or one the scanner enforces) is never held: it stays a block. There are two exceptions, both held as a review would be: a retry of a call whose review nobody answered (it timed out, was held, or was auto-denied by the review loop) when only the retry takes it to a block, and an `execute_code` program that calls nothing on the network when only the URLs or commands written in its strings take it to a block. The traffic log records
the scan with decision `held`, then your answer or the expiry; a call a pass let through is recorded as
`allowed_by_pass`, and one a denial refused as `denied_by_owner`. `/sentrook history` shows them.

One kind of review in a cron job is not held: a **memory save the job makes to keep track of its last run** (for
example "check open incidents and post a summary if anything changed" saving the incidents it saw). When the scanner
finds that the saved text adds nothing a later session could act on (no command, link, address or other destination,
secret or permission change), that the rules found nothing but the write into memory, and that its check of the save
found no instruction taken from what the job read, no loosened rule and no claim about you, the save runs and you get
a notice saying so (at most one per job every 6 hours). Your `deny` for that job and save still refuses it. Any other
memory save, a save from a webhook, the API server or a subagent, and anything scoring at `block_at` or above, is held
or blocked as before. `/sentrook history` shows such a save as `allowed (let through)`.

### Where notices go

In the chat where you want Sentrook's notices (a direct message with the agent), send:

```
/sentrook notify here
```

From then on the notices of held calls, of scan failures on unattended runs and of Hermes's background saves go to
that chat, and Sentrook sends a test notice there straight away. The first notice may take a few minutes to arrive:
on some platforms (Mattermost, for one) Hermes can reach a new chat only once it has listed it, which it does every
few minutes. The gateway (or the app's `hermes serve`) tries such a notice again for up to 10 minutes, including one a
scheduled job's own process could not send; if it still cannot reach the chat, it sends
the notice to the platform's home channel when there is one (set with `/sethome`), with a line saying why. A notice
waiting to be tried again is dropped if you send `notify off` or set another target first. Until a notice
gets through, `/sentrook notify status` (and `status` and `verify`) says whether it is still being tried, went to the
home channel instead, or was not delivered; for the last, check the Hermes log and send `/sentrook notify here`
again. On the command line, which has no chat, name a platform instead: `hermes sentrook notify telegram` sends
them to that platform's home channel (set with `/sethome` in the chat you want). If Hermes does not say which chat a
command came from, `notify here` uses the platform's home channel and the reply names it, so you can tell when that
is not the chat you are in. A platform with no home channel is refused, with what to set.

`owner_channel` in the config (a platform whose home channel gets the notices) still works. A target set with
`notify` wins over it, and `status` names both; `/sentrook notify off` removes the one set by command, so
`owner_channel` applies again. `status`, `verify`, `help` and `/sentrook notify status` explain the setting in force,
for example:

> Notices: the telegram chat where you sent /sentrook notify here (set by command). When a scheduled job or another
> run nobody watches tries something Sentrook wants you to check, Sentrook stops that call and tells you there.

> Notices not set: a call held on a scheduled job or another run nobody watches is announced only in the chat the
> job delivers to, or in your direct message where Hermes can address you; otherwise it is held silently. In a
> direct message with the agent, send /sentrook notify here.

#### With no target set

With neither `notify` nor `owner_channel` set, the notice of a held call (and a run's end line, and the line on how a
run started for your answer went) goes to:

1. the chat the cron job delivers its own output to: its `deliver` setting, when it names a chat (`origin`, the chat
   the job was made in; `<platform>:<chat>`; or `<platform>`, that platform's home channel). `local`, `all` and a job
   with no origin name no chat of the job's own, so nothing is sent there;
2. else your direct message, where Hermes can address you: on Telegram, when `TELEGRAM_ALLOWED_USERS` lists only you
   (a private chat's id is your user id). Several people on the list, a wildcard or `GATEWAY_ALLOWED_USERS` name no
   one owner, so nothing is sent.

It never goes to a home channel or group the job does not deliver to. The notice ends with a line saying where it
went and how to set a target, and is not tried again later. Answer it from a direct message with the agent: the
commands are refused in a group. Until you set a target, `status` and `verify` warn (and `verify` fails) while held
calls are waiting, and the setup report lists it as its first gap.

### Attended platforms

On chat platforms, the local terminal, the TUI, the desktop app and editors (ACP), a review shows you Hermes's
approval prompt. Everywhere else (scheduled jobs, the API server, webhooks and the like) nobody is assumed to be
watching, so a review holds the call for you. If a person does answer Hermes's approval prompts on one of those, for
example a UI in front of the API server that shows them, add it:

```
/sentrook attended add api_server --confirm
```

This loosens Sentrook: on that platform a review shows an approval prompt instead of holding the call. Only front
ends that can put a person in front of the prompts can be added (`api_server`, `webhook`, `a2a`, `relay`,
`homeassistant`, `msgraph_webhook`, `wecom_callback`), and without `--confirm` the reply only warns you. Runs Hermes
starts itself (cron jobs, subagents, batch runs, the curator, kanban workers and the like) and Raft can never be
added: where nobody answers, Hermes may approve a prompt on its own. Nor can the local terminal (`cli`, `local`),
which is attended when it has a terminal; a scripted run without one stays unattended. An unknown name is refused
with the list of known platforms. `/sentrook attended remove api_server` holds its reviews again, and
`/sentrook attended list` shows what is added and where it came from (`attended_platforms` in the config, or set by
command). The plugin settings' `attended_platforms` still applies alongside.

Both `notify` and `attended` are owner-only, recorded in the traffic log, and kept in `settings.json` in the plugin's
folder. The agent cannot run them: `hermes sentrook notify …` or `hermes sentrook attended …` in one of its own
commands is blocked like any other `hermes sentrook` command but `status` and `verify`.

### Hermes's own skill and memory saves

After a turn, Hermes reviews what it learned and saves skills (`skill_manage`) and memory (`memory`) in the
background; when idle, its curator tidies those skills. This background review has no request of its own, so a
save would otherwise look like a write nobody asked for. By default (`skill_review: allow`) the plugin tells
Sentrook that the call is one of these background saves and sends the part of the conversation the review read,
and Sentrook judges the save against that conversation. A save that follows from what you said and did goes
through. A save is reviewed or blocked when it carries instructions that came from content the agent read or from
other people, weakens one of your rules, claims approvals you never gave, or stores secrets you did not ask it to
keep. These saves never ask you (see [Background skill and memory saves](#background-skill-and-memory-saves)).

Every background save is scanned and logged, and `status` counts them: allowed, blocked, held, staged and let through. Only Hermes's
automatic review and curator count: a skill or memory change you ask for in a turn, or a `/refine` you run, is
scanned like any other call. Every other tool those background runs call is scanned as usual too, but never asks
(see [Background skill and memory saves](#background-skill-and-memory-saves)). Every call a background run
makes is sent with your last message as its request and the number of the turn it follows, and does not count as
a turn of its own; if you have not written anything in the session yet, the request names the background review
instead. Set `skill_review` to `review`
to send the background saves like any other call, without the conversation; with nothing to judge them against,
expect more of them to be reviewed or blocked.

On the local terminal the background review cannot show you its prompts, so Hermes denies them itself. That still
happens to the calls of a `/refine` you run there; history shows such a call as "auto-denied by the review loop". If you then ask the agent to make that call, or one whose review
timed out, Sentrook treats it as a retry of a review nobody answered: it can ask you (or, on an unattended run, be
held for you), but it is not blocked for being a retry. A retry of a call you denied yourself, or one Sentrook blocked, is scored as before.

### Background skill and memory saves

Hermes's background review and curator save after your turn is over, so nobody is there to answer a question about
a save: on the local terminal Hermes would deny it unseen, and in a chat the question would reach nobody. So
Sentrook never asks about these saves, wherever Hermes runs and whatever your approval settings, and tells you
instead:

| Sentrook's verdict | What happens to the save | What you get |
|---|---|---|
| Allow | It is saved. | Nothing; it is in history. |
| Review, and Sentrook finds nothing in the save that needs you | It is saved without asking. | A notice that a save Sentrook would normally ask about was let through. |
| Review, and Hermes can keep it for you (see below) | It is held, not saved, and **staged** in Hermes's own pending list: you can look at it and approve or reject it with Hermes's commands. | A notice with its pending id and the commands. |
| Review, otherwise | It is held: not saved, and nothing keeps it; to keep it, ask the agent for it in a chat. | A notice that a background save was held. |
| Block | It is not saved. | A notice that a background save was blocked. |
| The scan failed | As on an unattended run: with `on_scan_error` `review` or `deny` it is not saved, with `allow` it is (see [When the scan service fails](#when-the-scan-service-fails)). | The scan-failure notice when it is not saved. |

The notices go where you set them (see [Where notices go](#where-notices-go)). They say whether it was a skill or a memory
save and what it saved, as a review would describe it, then the save itself as the agent wrote it (secrets masked,
long text cut, marked as data so the agent does not take it as instructions; hidden with `hide_tool_calls`), and
point to `/sentrook why <id>` and `/sentrook history`.
You get at most one notice of each kind (let through, held, staged, blocked) per session every 6 hours; history has
every save, and shows a held one as "not saved" and a staged one as "pending in Hermes". Once you approve or reject a
staged save with Hermes's commands, history, `status` and the dashboard show it as "approved in Hermes" or "rejected
in Hermes" for a new skill (whether the skill now exists), and "resolved in Hermes" for any other save, where Sentrook
cannot tell which you chose; `status` counts it as resolved, not staged. Sentrook only looks at Hermes's pending list,
never changes it.
Without a notice target (for example when you use Hermes only on the local terminal) the saves are handled the same
way, but nothing tells you: `status` and `verify` say so, and the saves show only in `/sentrook history` and the
`skill review` counts in `status`. A snooze on the session (or on every session) lets a save through that would
otherwise be held, with the "let through" notice, when the save follows a chat, a local terminal, TUI or desktop app
session, or an [attended platform](#attended-platforms) you added; it never lets a blocked save through, and never one from the curator or after a
cron job, a webhook, the API server or any other platform. History marks these saves "(self-edit)".

The background review's and the curator's other calls (reading a file, a terminal command) never ask either: a
prompt there would be lost the same way, and the review could stop before its save. An allowed call runs and a
blocked one is blocked, as anywhere. A call that needs review is held: it does not run, and the review is told nobody
can approve it and not to retry it. You get one notice per session every 6 hours, naming the call as a review would
describe it; it is not kept with the held calls you can approve, and history shows it as "held". A scan failure
follows `on_scan_error` as for any unattended run. An owner's `/refine` still asks.

All of this needs the plugin to run inside Hermes, which is Hermes's default (`plugins.isolation: in_process`). With
`plugins.isolation: host` Hermes runs plugins in a separate process, where the plugin cannot tell a background save
from your own call: background saves are then scanned like any other call of your session, without the conversation,
and none of the above applies. A save Sentrook would ask about becomes an ordinary approval prompt in your session, or
on the local terminal is refused by Hermes's background review, which cannot ask you (history then shows it as denied,
not as auto-denied by the review loop). `/sentrook status` shows `background saves: not recognised`, and the plugin
logs a warning when it starts (in Hermes's `agent.log`, as a line from the plugin host). To have them recognised, set
it back:

```bash
hermes config set plugins.isolation in_process
```

then restart Hermes.

#### Approving a held save in Hermes

A held background save that Hermes can replay is put in Hermes's own pending list (the one its `skills.write_approval`
and `memory.write_approval` settings use; you do not need to switch those on). The notice gives its id and the
commands, which work in a chat and on the local terminal:

- A skill save: `/skills diff <id>` shows what it would write; then `/skills approve <id>` saves it, or
  `/skills reject <id>` drops it. `/skills pending` lists every pending skill save.
- A memory save: `/memory pending` lists it; then `/memory approve <id>` or `/memory reject <id>`. The list shows
  what kind of change it is, not the text; the text is in `pending/memory/<id>.json` in the Hermes home folder.

Approving replays the save through Hermes's own skill or memory tool, with Hermes's own checks. If the skill has
changed since, so that an edit no longer fits, the diff and the approval say so and nothing is written; reject it.
Sentrook writes each entry's summary itself ("Held by Sentrook ...": the kind of change, never what it saves), makes
the staged file readable by you only, and keeps at most 20 of its own entries waiting in each list; past that, saves
are held as before until you approve or reject some. The agent is told the save was not made, is waiting for you,
and must not be retried in that run.

What is staged: a new skill, a skill edit or patch, writing or removing a file in a skill (alone or in one batch),
and adding memory entries (alone or in one batch). These stay held and are lost, as before:

- deleting a skill (Hermes deletes an approved skill for good, not to its archive);
- a save Sentrook finds a secret in, which staging would write to a file in plain text;
- a save too large for Sentrook to scan whole (over `input_cap_bytes`);
- a save Sentrook blocks, or one that scored at the block line;
- with `skill_review: review`, every held save.

Changing or removing memory entries is held too, except on Hermes builds Sentrook has verified. Hermes itself never
lets its unattended background review change or remove memory entries: it puts the change in its pending list
instead. Sentrook checks the code of that safeguard in the Hermes it runs in against a list of Hermes builds it has
verified (at present Hermes 0.23.0 to 0.23.6). On those builds it leaves the change to Hermes, and the notice says
what Hermes did: staged it (with its id), or, if Hermes reports otherwise, that it may have been saved without your
approval; after that, Sentrook holds such changes until Hermes restarts. On any other Hermes build the change is held
and lost as before.

Staging needs the plugin to run inside Hermes's own process, as Hermes loads plugins by default. If staging fails
for any reason, the save is held as before and the notice says it was not saved.

### When the scan service fails

A scan gives no usable answer when the scan service returns an error, does not answer within `timeout_ms` (30
seconds), cannot be reached, or rate-limits the scan. The call is then not scanned, and with the default setting
(`on_scan_error`: `review`):

- **Where reviews are attended** (chat platforms, the TUI and desktop app, the local terminal, and the
  [attended platforms](#attended-platforms) you added) you are
  asked, with Hermes's approval prompt, whether to run the call without a scan. It runs only if you approve, except
  in a session where you switched on YOLO, where Hermes approves the prompt itself (see above). Answering
  **Session** or **Always** stops these questions in that chat until Sentrook can scan again; another chat, or a
  different kind of failure (for example credentials that expire meanwhile), still asks.
- **On unattended runs** (the API server, cron, webhooks, subagents of those, and anywhere Hermes approvals are switched off
  as described above) nobody can answer, so the call is blocked. The agent is told that Sentrook did not scan the
  call, that this is a service problem rather than a security block, and that the call did not run. The call is not
  held, so there is nothing to approve, but you get a notice where notices go, like a held call's.
  It names the run, the tool and the reason (the service could not be reached, did not answer in time, returned an
  error or rate-limited the scan, or the endpoint or credentials are wrong). You get one notice per cron job (per
  session for other runs): further failures in the same job are blocked without a notice for 6 hours, so an outage
  sends one message per job, not one per call. The traffic log records each with `notice` `queued`, `quiet` or
  `unsent`.

**No credentials** (you have not signed in, or a setting is missing) means no scan request is sent at all, not even
one without a token: the calls are handled as above, and the prompt and the agent's message say to send
`/sentrook login` in a direct message or run `hermes sentrook login`.

**Consent withdrawn:** when you withdraw consent on the FIDU portal, the identity service refuses this machine's
credentials and Sentrook cannot scan. Calls are handled as for any credential problem (asked where attended, blocked
on unattended runs, and blocked with `allow` too); the prompt and the agent's message say consent was withdrawn.
Instead of the per-job notices above you get one notice, wherever notices go and in observe mode too: it says scans
stopped and that you can send `/sentrook login` or run `hermes sentrook login` to connect again, switch to observe mode, or uninstall. It is
sent once for these credentials, also across restarts; signing in again (or setting new credentials) resets it. The
traffic log records it as the scan's `notice`.

A snooze does not change this. Set `on_scan_error` to `deny` to block the call everywhere, or to `allow` to run it
without a scan everywhere. Bad credentials or endpoints are never let through silently: with `allow` the call is
blocked, and with `review` you are asked as above. Whatever the setting, a call blocked on an unattended run because
the scan failed sends the notice described above. In observe mode the failure is logged and the call runs. The
traffic log records these scans with decision `blocked_on_error` or `allowed_on_error`, and `/sentrook history` shows
them as scan errors.

A scan that ran without some of its checks (one failed or timed out, for example) still decides the call, but
protection was weaker: the approval prompt, the block message and `/sentrook why` add "Ran without some checks, so
protection was weaker for this call.", `/sentrook history` marks its risk with `*` and explains the mark under the
table, and an allowed call is not interrupted for it.

## Observe mode

In observe mode Sentrook scores and logs every call but never blocks or asks. Use it to try Sentrook before trusting
it with your agent, or as the off switch if it gets in the way, or when the scan service is down and the agent has to
keep working. History and why keep working.

| To | Run, then restart |
| --- | --- |
| Switch to observe | `hermes config set plugins.entries.sentrook.settings.mode observe` |
| Switch back to enforce | `hermes config set plugins.entries.sentrook.settings.mode enforce` |
| Stop scanning entirely (no calls are sent to Sentrook) | `hermes plugins disable sentrook` |

To start in observe mode from the beginning, install with `--no-enable` in step 1, set the mode, then run
`hermes plugins enable sentrook` and restart. In observe mode the history's `action` column shows what Sentrook
would have done, such as `observed (would review)`.

## What is sent

Each scan sends one request to the Sentrook scan service, `sentrook.firstdataunion.org`, run by First International
Data Union Ltd:

- **Your request to the agent, the action about to run and its arguments, and the agent's narration** before it,
  plus any other calls in the same batch, with their arguments. With the request goes what started the turn (your
  message, a scheduled job, a subagent, another sender or Hermes's own background skill review), the kind of channel
  it arrived on (chat, API, cron and so on) and whether the sender is you, someone you trust or someone else (that
  relation and how the plugin knows it, never their id or name).
  In a group chat or server channel, the recent channel messages and a quoted reply Hermes puts in front of the
  message go too, with the display names Hermes gives them: they are other people's words, sent as content the agent
  received, not as your request.
  Hermes also starts turns with its own text: when a sub-agent or a background process the agent started finishes
  (or a process matches a watch, is still running or has its watch turned off), for a kanban task's update or
  next step, and for your heartbeats, `/loop` wakeups and standing goals. None of these is counted as your
  message. For a result or event, the calls carry your last request and the turn it came from, and the text is
  sent with the other new inputs as content the agent received, not as your words; a heartbeat, `/loop` wakeup or
  goal step is sent as the run's request, like a cron job's prompt, except that a failed quality gate's output is
  sent as content. Someone else in a chat who types one of these forms gets nothing from it: they keep their own
  sender, a result or event they type is sent as content with no earlier request in its place, and a heartbeat,
  `/loop` or goal form they type stays their own request. Short notes Hermes puts in front of your next message
  (a model switch, a skills reload, a system note) are left out of the request. When the gateway resumes a turn a
  restart or shutdown interrupted, its note is not your request either: the calls carry the interrupted turn's
  request and the turn it came from, and the note is sent as content. A message another Hermes plugin injects into
  the chat is not recognised and is sent as the turn's request, as before: Hermes does not tell plugins which
  messages were injected.
- **The agent's last message before a short message of yours** (300 characters or less, such as "yes" or "go with
  A"), so the scanner can see what you agreed to: the last text the agent wrote on the turn before. It goes only
  with your own chat messages, marked as the agent's words, not yours, and cut to 2,000 characters (the start and
  the end, where a question usually is).
- **Who you are, as salted hashes**, so a call that puts you where you said "me" (assign it to me, email me, invite
  me) is not read as naming someone else: on your own messages, your user id and the display name Hermes has for you
  on that platform; on every scan, the addresses you set with `/sentrook me add <address> --confirm`. Each goes as a
  SHA-256 of the value with a new random salt, never the value itself, and the scanner only compares it with the
  call's own arguments, which are sent anyway. Nothing about you goes on someone else's message but those addresses.
  `/sentrook me` shows what is set; `/sentrook me remove <address>` stops sending one.
- **New tool results and file contents since the last check** (up to 256 KB each, head and tail kept; the
  pending call's arguments have the same limit, and `input_cap_bytes` changes it), **and your last 20 actions** (the session's earlier calls, arguments capped at 4 KB each, each with its risk and tier scores, the
  earlier scan's id, a fingerprint of the action, what happened to it, such as allowed, approved or denied by you or blocked, and whether it succeeded and how much it
  returned; `history_limit` changes the number).
- **Who provides the tool**: for an MCP tool, the server's name in your config and what it runs (a remote server's
  host name, the npm or PyPI package it starts, or for any other local command a hash of it), so the scanner can tell
  which service a call goes to.
- **Your operating system, home and workspace folder paths, and the plugin version and build.** Folder paths can
  identify you. The build is a hash of the plugin's files, with the Git revision Hermes installed when it recorded one.
  Also the platform and the Hermes version, and whether Hermes's approvals and secret redaction are on.
- **Hashed session IDs, and any grants you have set that could apply**: the grants and channel bindings whose
  pattern fits the call's arguments or the MCP server it calls (a `#name` also fits `channel:name`, and a
  `<platform>:` prefix fits a send that names that platform). References to the session, its run and chat, and the agent go too,
  never as the ids themselves: each is a hash keyed with a random value kept only on your machine
  (`sentrook/salt`), so it cannot be traced back to a chat or user id by trying candidates.
- **When your agent saves skills or memory in the background** (see
  [Hermes's own skill and memory saves](#hermess-own-skill-and-memory-saves)): recent messages with who sent them,
  the agent's replies and excerpts of the tool results the save draws on, all redacted the same way. To have them at
  hand, the plugin keeps the last 200 or so messages and tool results of each session, redacted, in
  `~/.hermes/sentrook/conversations/`. Each message and tool result is deleted from the log 7 days after it was
  added, and only the 100 most recently changed logs are kept. With `skill_review` set to `review` it deletes them
  all (at startup, or on its next hook after you change the setting) and keeps nothing.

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
sessions and turns (`sessions/` and `turns/` in `~/.hermes/sentrook/`, which hold the request, the agent's reply and
the session's recent calls) are deleted 7 days after their last change, and a grant or an Always answer is deleted
from disk once it expires. The plugin does this when it starts and at most once an hour while it runs. Sentrook is a
beta and does not guarantee protection.

**Free daily limit.** Each FIDU account may run a number of scans a day with the AI model for free, currently 300; the
count resets at 00:00 UTC. Beyond it, until 00:00 UTC, scans use Sentrook's rules only and nothing is sent to
OpenRouter or TypeSafe, so protection is weaker. Each such scan is marked as having run without some checks, you get
one notice that day where notices go, `/sentrook why` says the AI model was off, and `/sentrook status` shows the day's count
(`AI checks today: 120 of 300 (resets 00:00 UTC)`). Calls are still scanned and decided as usual. A paid FIDU
membership removes the limit: every scan can use the AI model, `/sentrook status` shows `AI checks today: no limit
(paid member)` and no limit notice is sent. A change of membership applies from the scan service's next sign-in token,
within 30 minutes. The plugin keeps only that count and time, in `~/.hermes/sentrook/free-limit.json`.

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

`/sentrook feedback show` prints the next upload exactly as it will be sent. The name check is not part of the upload;
`show` says if it failed. `/sentrook feedback off` stops counting and sending (`on` starts again), and `/sentrook
feedback forget` deletes the local counts and what our server holds for this install. Turning it off is free and the
same for everyone. Counting starts when you install a plugin version with feedback mode: nothing from earlier local logs
is sent. People at FIDU read the counts to find false alarms; feedback never changes the scanner's behaviour
automatically.

**A check you send.** If a scan looks wrong, you can send it to us with `/sentrook report <id>`, with personal details
removed on your machine first; nothing is sent until you confirm. See [Report a wrong scan](#report-a-wrong-scan).

A local copy of each scan (the redacted request and the response) is kept in `~/.hermes/sentrook/traffic.jsonl`,
readable only by your user and rotated at 50 MB. Records are kept for 30 days: the plugin deletes older ones from it and
its rotated copy as it writes. The plugin never uploads it; a check you send is a stripped copy of one record, sent only
when you confirm. Turn it off with `hermes config set plugins.entries.sentrook.settings.traffic_log.enabled false`; the
history and why commands then have nothing to show.

## What the plugin does on your machine

In short, for anyone deciding whether to install it:

- **Network:** it calls two services run by First Data Union: the scan service (`sentrook.firstdataunion.org`), once per
  tool call, with the redacted request described in [What is sent](#what-is-sent), and the identity service
  (`identity.firstdataunion.org`) to exchange the scan credentials for a short-lived token (and, when you run `hermes
  sentrook login` or send `/sentrook login`, to sign in). Its other network calls are the scan service's health check (`/healthz`, which carries
  nothing about you) when you run `hermes sentrook verify`, and, for a [folder grant](#trusted-folders) you set with
  `--follow`, `git ls-remote` to that repository's own remote at most every 5 minutes. Unless you run `/sentrook
  feedback off`, it also sends daily usage statistics to the scan service's feedback address, with a weekly install
  profile and a name lookup that sends only short hash prefixes; `/sentrook feedback forget` asks it to delete what it
  holds for this install; and it sends a check you choose to send, only when you confirm it (see [What is
  sent](#what-is-sent)).
- **Hermes's own saves:** with `skill_review: allow` (the default), the redacted recent conversation goes with each of
  Hermes's background skill and memory saves, and a redacted copy of recent messages is kept on disk to send with
  them. Set it to `review` to stop both.
- **What it can do to a call:** allow it, block it, or hand it to Hermes's own approval prompt. It never approves a
  call on your behalf. Where nobody can answer a prompt (cron, webhooks, the API server) a review holds the call and
  sends you one notice in the chat or home channel you set, with Hermes's own `hermes send`, and a call blocked because the scan
  failed sends you one notice per job (per session for other runs) every 6 hours at most. If you withdraw consent on
  the FIDU portal it sends you one notice saying scans stopped. After you send `/sentrook login` in a direct message,
  it tells you in that chat when the sign-in completes or fails. Those are the only messages it sends.
- **Files:** it writes only to its own folder in Hermes's home (`~/.hermes/sentrook/`, `/opt/data/sentrook/` in Docker:
  the traffic log, grants, snooze state, held calls, passes and denials, where notices go, the attended platforms
  and the trusted chats and users you added, when each job last had a scan-failure notice, whether the consent-withdrawn notice was sent, the agent's setup proposals and the last `/sentrook setup`
  list with its code, and the conversation logs above), or to the paths you set for them (`state_dir`,
  `traffic_log.path`). Besides that folder it reads Hermes's `config.yaml`, for whether approvals and secret redaction
  are on (and, when you open `/sentrook setup`, your MCP servers), and the cron jobs in `cron/jobs.json` (a running
  job's own prompt, and every job's delivery when you open `/sentrook setup`). It runs no shell commands. The
  programs it starts are Hermes's own `hermes send` command, to send a notice above (the notice text goes to it on
  standard input); `hermes cron run <job>`, when you allow a call held on a cron job, so the job runs again at once;
  `git`, for a folder grant you set (to record what the folder holds, and with `--follow` to ask its remote for the
  branch tip); and, on a system without `/proc` such as macOS, `ps`, to read when a Hermes process started, so
  `verify` and `status` can tell you which processes still run an older build.
- **Credentials:** the scan credentials are stored and handed over by Hermes. `hermes sentrook login` (step 2), which
  you run yourself, contacts the identity service and has Hermes store the two `SENTROOK_SCAN_CLIENT_*` values with
  its own writer; `/sentrook login`, which you send in your direct message with the bot, does the same from the
  running gateway. It also keeps a random id for this machine in `~/.hermes/sentrook/device-id`, so signing in again
  replaces this machine's credentials instead of adding new ones, and the masked FIDU account that approved the
  sign-in, when the identity service gives one, in `~/.hermes/sentrook/account.json`. The plugin never reads `.env`, `auth.json` or any
  other credential file.
- **Turning it down or off:** [observe mode](#observe-mode) scores and logs without ever blocking or asking, and
  `hermes plugins disable sentrook` stops it sending anything.

## Settings

Set with `hermes config set plugins.entries.sentrook.settings.<key> <value>` and restart. Most keys can also come
from a `SENTROOK_*` variable in the environment Hermes starts with; the setting wins. The scan credentials are not
settings (see [step 2](#2-sign-in)).

| Key | Default | Meaning |
| --- | --- | --- |
| `mode` | `enforce` | `observe` or `enforce` |
| `review_at` | `45` | Ask at or above this risk |
| `block_at` | `80` | Block at or above this risk |
| `on_scan_error` | `review` | `allow`, `deny` or `review` when the scan gives no usable answer |
| `attended_platforms` | | Extra session platforms where a person answers approvals, such as `api_server`. `/sentrook attended add` adds more without editing the config (see [Attended platforms](#attended-platforms)) |
| `owner_channel` | | The platform whose home channel gets the notices of held calls, of scan failures on unattended runs, and of background skill and memory saves blocked or let through without asking, such as `telegram`. `/sentrook notify here` sets a chat instead and wins over this (see [Where notices go](#where-notices-go)). With neither set, a held call's notice goes only to its job's delivery chat or your direct message ([With no target set](#with-no-target-set)) |
| `hide_tool_calls` | `false` | Hides the calls (secrets masked) that `/sentrook why`, background-save notices and the dashboard show. Anyone who can read your chat or open the dashboard reads them, so turn this on where others can. `dashboard_show_calls` is replaced by this and does nothing |
| `skill_review` | `allow` | `allow` tells Sentrook which calls are Hermes's own background skill and memory saves and sends the conversation they are judged against; `review` sends them like any other call. Either way they never ask (see [Background skill and memory saves](#background-skill-and-memory-saves)). A YAML `false` (`off`, `no`) reads as `review` and `true` as `allow`; any other value reads as `allow`, and `status` names it |
| `trusted_chats` | | Group chats where you know every member, as `<platform>:<chat id>` (or `discord:server:<server id>` for a whole Discord server) entries, or `{chat, owner_only: true}` to have their reviews held for you (see [Trusted chats and users](#trusted-chats-and-users)). `/sentrook trust-chat add` adds more |
| `trusted_senders` | | People you know, as `<platform>:<user id>` entries. `/sentrook trust-user add` adds more |
| `timeout_ms` | `30000` | How long to wait for a scan |
| `traffic_log.enabled` | `true` | Keep the local traffic log |
| `channel_bindings` | | Channels this deployment normally delivers to |
| `grants` | | Standing grants, as `{kind, pattern, allows?, scope?}` entries |
| `scan_url`, `oidc_issuer`, `rookery_url` | hosted service | Endpoints. Any other value must be https on a `firstdataunion.org` host |

## Updating

```bash
hermes plugins update sentrook && hermes gateway restart
```

A Hermes process keeps the plugin it loaded when it started, so after any install or update of the plugin restart
every Hermes process that was running, not just the gateway: hermes-serve (the desktop app's backend), the dashboard
and any `hermes chat` still open. If you run them as services, restart all of them. Until then, `hermes sentrook
verify` fails its `running build` line and `/sentrook status` says `restart needed`, naming each process still on
the old plugin; such a process also logs a warning on its next scan. `/sentrook status` shows the running process's
`plugin build`, and each scan in the traffic log carries it as `host.plugin_build`.

After a Hermes update, check that `hermes plugins list` still shows `sentrook` as enabled.

## Uninstall

```bash
hermes plugins remove sentrook && hermes gateway restart
```

This removes the plugin and its settings, including grants and bindings kept in `config.yaml`. It leaves the
traffic log, the grants and bindings set by command, and the snooze state in `~/.hermes/sentrook/`, and the
credentials Hermes keeps in its `.env`. To remove those too, delete the folder, delete the two
`SENTROOK_SCAN_CLIENT_*` lines from the file `hermes config env-path` prints, and remove this machine on the identity
service's **Sentrook** tab. To install again later, start from
step 1.

## License

MIT. The Sentrook name and logo are trademarks of First International Data Union Ltd and are not covered by
the licence: see [TRADEMARKS.md](https://github.com/FirstDataUnion/Sentrook/blob/main/TRADEMARKS.md).
