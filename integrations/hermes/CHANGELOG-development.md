# sentrook (Hermes plugin): development versions before 0.2.0

The entries the plugin's changelog held before its first public release, kept for reference. The
`2.0.0-beta.N` versions were development builds for internal testers and were never published to a store.
Public releases start at 0.2.0, in `plugin/CHANGELOG.md`.

## 2.0.0-beta.19

- `/sentrook allow <id>` on a call held in a session with no cron job (it offers only `allow`, for that exact call)
  now also tells the agent in that session that you allowed the call and it may retry it now. Before, the pass was
  set but the session kept waiting until someone told the agent. The note goes in through Hermes's plugin message
  API, so it needs `plugins.entries.sentrook.allow_gateway_injection: true` in `config.yaml`; without it, when the
  session has ended, or when you answer with `hermes sentrook allow`, only the pass is set and the reply says the agent
  was not told. Holds on a cron job or with a source answer as before.
- The traffic log now records, for each scan, whether the plugin read the session as attended (`attended`: a review
  there is asked; false: it is held for you) and the surface it read (`surface`, such as `cli`, `telegram` or `cron`),
  which explains why a call was held.
- A turn Hermes starts in your `hermes chat` session itself (a sub-agent's result, a background process's notice, a
  /loop tick, a heartbeat) asks its review in the terminal while Hermes can show the prompt there, instead of holding
  it. Where Hermes has nothing to show it on (a side task, or a turn that has ended) it is still held.
- The owner is recognised in a gateway that serves several Hermes profiles. Hermes then admits a sender by the
  allowed-users lists in the turn's own profile, not the process environment, so an owner listed only in that
  profile's `.env` lost owner status: sub-agent questions, the snooze and owner-only commands. The plugin now reads
  `<PLATFORM>_ALLOWED_USERS` and `GATEWAY_ALLOWED_USERS` the way Hermes does for the turn, and takes each platform's
  variable name from Hermes (a platform a plugin adds included), so a QQ owner on `QQ_ALLOWED_USERS` counts too. A
  held call's notice with no target set finds the owner's direct message from the same list. Only a sender listed by
  id is the owner, as before; a wildcard, pairing and roles still are not.
- Whether Hermes approves every prompt by itself because it was started with `HERMES_YOLO_MODE` is now read from the
  value Hermes fixed at start, as Hermes does, not from the environment at the time of the call. Setting the variable
  in a running Hermes no longer makes every review a hold, and clearing it no longer has Sentrook ask where Hermes
  would approve its prompt without asking anyone.
- A review in an interactive `hermes chat` terminal is asked there again. On Hermes 0.23, `hermes chat` runs each turn
  in a gateway process with no terminal of its own, so the plugin took every terminal turn for an unattended run and
  held a call it should have asked about. For a terminal turn it now asks Hermes whether the turn is an interactive
  local one, submitted by a viewer who is attached and can answer approvals; a `hermes chat -q` or `-z` run, a
  delegated sub-agent and a turn nobody attached to the gateway can answer are still held. The TUI, desktop app and
  chat platforms are unchanged. Inside a gateway, the gateway's own standard input no longer decides whether any
  session is attended, and the setup report reads the terminal the same way.
- Subagents and the local apps follow what Hermes can show. A subagent of an interactive `hermes chat` or an editor
  over ACP now asks in that session while your turn runs, as one of the TUI, the desktop app or a chat does. A subagent
  still running after its parent's turn has ended is held for you, with a notice, wherever Hermes has nothing to show
  its prompt on (a local session, or a chat platform on a Hermes that keeps no way to deliver it later); Hermes used to
  deny it with nobody asked. The TUI, the desktop app and an editor over ACP are asked unless Hermes says nobody can
  answer there: a turn you submitted whose window was closed (Hermes would wait for nobody, then deny), or a turn
  Hermes starts in the session itself with nothing to show its prompt on; those are held. Where Hermes's approval
  state cannot be read they are still asked.
- Setup mode: a new install's first hour starts at its first successful scan in enforce mode. While it is on, a call
  on your own message that Sentrook would ask about is allowed and logged instead (`snooze_scope: "setup"` in the
  traffic log, "allowed (setup mode)" in `/sentrook history` and the dashboard), so the setup conversation is not
  stopped by approval prompts that cannot reach you yet. Blocks, enforced reviews, changes to Sentrook itself, actions
  you were already asked about with a snooze's warning, anyone else's messages, email, SMS, IRC and ntfy, cron jobs,
  sub-agents, webhooks, background runs and Hermes's own saves are unchanged. It ends after the hour, with
  `/sentrook snooze off`, or as soon as setup is complete (signed in, not in observe mode, a notice target set,
  approval prompts known to reach you on every chat platform that is on; webhooks, the API server and unattended runs
  do not count). The agent's replies to you carry one line from
  Sentrook when it starts and when it ends: in your direct message what it does, until when and what is still
  missing; in a group or channel only that Sentrook is connected or that setup mode ended, with the details following
  in your direct message. `/sentrook status`, `/sentrook snooze status` and the setup report show it. It comes once
  per install; an install used before (earlier scans, grants, an Always answer, the setup screen applied or a notice
  target) gets none, observe mode waits for the first scan in enforce mode, and `SENTROOK_SETUP_WINDOW=off` turns it
  off. The plugin now also registers Hermes's `transform_llm_output` hook, for that line only.
- A snooze now covers only your own messages. A review on someone else's message in a group or channel room, or on a
  message whose sender Hermes cannot tell, asks as it would without a snooze; before, a snooze of every session (or of
  a shared room's session) let those through too. Your own messages are covered as before, in a direct chat and in a
  group or channel room. Blocks, enforced reviews and unattended runs are unchanged. Also no longer snoozed: turns
  Hermes starts itself in your chat (a delegated task's result, a standing instruction), a sub-agent asking in its
  parent chat, and an owner Hermes lets in by pairing, role or allow-all rather than by its allowed-users list.
- After `hermes sentrook login` the plugin now also says that usage statistics are on, that `/sentrook feedback off`
  turns them off, and that `/sentrook feedback show` and `/sentrook feedback forget` show and delete what is waiting.
  The install guide's "What is sent" and the catalog disclosure no longer say that only the scans are sent: they
  describe feedback mode, and sending a wrong check with `/sentrook report <id>`.
- Sign in from a chat: send `/sentrook login` to the bot in a direct message when you have no terminal on the machine
  Hermes runs on. The reply gives the same link and code as `hermes sentrook login`; once you approve, Hermes stores
  the credentials with its own writer, Sentrook uses them at once with no restart, and says in the same chat that it
  is connected. `/sentrook login cancel` stops a sign-in that is waiting; one waits at a time, and a code that expires
  stores nothing. Only the owner can use it, and it is refused in a group chat or server channel, so the link never
  reaches a room. A cancel that arrives while the identity service is already handing the credentials over keeps
  them and says so. In `hermes chat` or the desktop app, `/sentrook status` shows a waiting sign-in and how the last
  one ended. Where Hermes cannot store the credentials from a chat, the reply says to set them by hand; a command
  served for another profile on a multiplexing gateway is pointed to `hermes sentrook login`. Under
  `plugins.isolation: host` with Hermes's writer reachable, cards, the agent's block reason, status and the
  consent-withdrawn notice name `/sentrook login` first and setting the credentials by hand as the fallback.
- When the identity service names the FIDU account that approved a sign-in (masked, such as `m…@example.com`), both
  ways of signing in show it ("Connected … to the FIDU account …") and `/sentrook status` names it on its credentials
  line while those credentials are the ones in use. The not-signed-in card, the agent's block reason and status now name `/sentrook login` in a direct message as
  well as `hermes sentrook login`.
- Feedback mode, on by default: once a day the plugin sends usage counts to the Sentrook service, so false alarms
  on real installs can be found. Each count is a fixed field (which check fired, its category and risk band, how you
  answered and how long it took, setup-screen counts, scan errors and latency) with a number. No request text,
  arguments, messages, file content, chat or user ids, grant patterns or names are sent. Once a week the installed MCP
  servers and skills are counted; one is named only when the Sentrook service says it is public and widely used, asked
  by a short hash prefix and never by name, and counted as `(public)` or `(custom)` otherwise.
  `/sentrook feedback show` prints the next upload exactly as it will be sent, `/sentrook feedback off` stops counting
  and sending, and `/sentrook feedback forget` deletes the local counts and what the server holds for this install.
  Counting works with the traffic log off. `/sentrook status` has a feedback line.
- `/sentrook report <id|last>` now sends Sentrook a scan it got wrong, from inside the plugin. It strips the check on
  this machine (names, email addresses, handles, phone numbers, home paths and your user name become placeholders;
  message bodies, file and tool content are left out; sentences about health, beliefs and other special categories
  are removed), shows it exactly as it would be sent with the consent text, and sends nothing until you run
  `/sentrook report send <code>`. `--drop <field>` removes more. The check waits on this machine for 7 days; FIDU
  keeps a sent check for up to 30 days, and `/sentrook feedback forget` deletes it sooner. `--full`, `--github`,
  `--save` and the email route are gone, and the dashboard's report button shows only the command.
- A file grant is now sent with a call that names its file relative to where the agent works: `notes/a.md` or
  `../notes/a.md` read from the command's working folder or else the workspace, or `a.md` after `cd notes` in a
  command. Sentrook resolves these paths now, so such a grant covers them. The install guide says so.
- A destination grant written as a storage bucket, `s3://my-bucket` or `gs://my-bucket`, is now stored as the host the
  bucket is served on (`my-bucket.s3.amazonaws.com`, `my-bucket.storage.googleapis.com`) and says so, instead of being
  refused. With the current scan service it covers copies into that bucket (`aws s3 cp`, `aws s3 sync`, `gsutil cp`),
  and never another bucket. A prefix inside the bucket (`s3://my-bucket/exports/`) is refused with the host to write.
- The session, run, chat and agent references a scan sends are now hashed with a key kept only on this machine, so
  they can no longer be traced back to a chat or user id by trying candidates. The agent reference is no longer sent
  as the agent's own id. After the upgrade every session's reference changes once: session grants, snoozes for one
  session and passes for a subagent's runs set before it, and session references copied from `/sentrook history` or from
  a held call's notice, no longer match.
  Set them again where needed. Each open session also starts its scan state afresh once.
- The scan service now has a free daily limit on checks with the AI model (currently 300 scans a day per FIDU
  account, reset at 00:00 UTC). Beyond it, scans use Sentrook's rules only and nothing is sent to OpenRouter or
  TypeSafe. You get one notice that day where notices go, saying so; `/sentrook why` adds "AI model: off, the free
  daily limit of 300 checks is used up (resets 00:00 UTC)" to such a scan; and `/sentrook status` shows the day's
  count, for example "AI checks today: 120 of 300 (resets 00:00 UTC)". The plugin keeps only that count and time, in
  `~/.hermes/sentrook/free-limit.json`. Calls are still scanned and decided as before. Needs the current scan service.
- A paid FIDU member has no free daily limit: every scan can use the AI model, `/sentrook status` shows "AI checks
  today: no limit (paid member)" and no limit notice is sent. Needs the current scan service and identity service.
- A part of a call nested more than 32 levels deep was sent as it was, secrets included. It now gets the same secret
  rules as the rest of the call, and a part nested more than 132 levels deep (or one that refers to itself) is replaced
  by `[sentrook: nested too deep to send]`.
- The plugin now deletes its own files about sessions and turns (`sessions/` and `turns/` in `~/.hermes/sentrook/`) 7
  days after their last change, and each message and tool result in a conversation log 7 days after it was added. It
  also deletes a grant or an Always answer from disk once it expires. It does this when it starts and at most once an
  hour while it runs.
- A secret glued to text in another script, such as `使用密钥AKIA…上传`, `éAKIA…é` or `ключAKIA…`, now leaves the
  machine masked, as it does from the OpenClaw plugin. Python read Chinese, Japanese, Korean, accented and Cyrillic
  letters as part of the key's word, so the AWS, npm, Stripe, Hugging Face and Groq key shapes and `sshpass -p`
  found no boundary and the key went to the scanner raw. These shapes now end only where an ASCII letter, digit or
  `_` would continue them.
- A destination or credential grant can no longer use a wildcard directly on a Google Cloud or Azure shared domain
  (`*.googleapis.com`, `*.azure.com`, `*.azure.net`) or on a domain where each name is a different customer's app or
  function (`*.run.app`, `*.cloudfunctions.net`, `*.azurestaticapps.net`, `*.cloudapp.azure.com`), as
  `*.amazonaws.com` already could not: such a grant let a key or data go to any customer there. `/sentrook grant`
  refuses it, and one in the config is listed as too broad and never sent. A wildcard under your own name is still
  fine (`*.myproject.appspot.com`, `*.myaccount.blob.core.windows.net`), as is an exact host.
- A credential grant on a cloud's bare shared domain, such as `AWS_ACCESS_KEY_ID@amazonaws.com`, covered nothing:
  a credential grant covers only the host it names, and no API answers there. `/sentrook grant` and the agent's setup
  proposals now refuse one on `amazonaws.com`, `amazonaws.com.cn`, `on.aws`, `googleapis.com`, `azure.com`, `azure.net`
  or `windows.net`, with a hint to name the service's API host (`AWS_ACCESS_KEY_ID@ce.us-east-1.amazonaws.com`) or a
  wildcard under your own name (`*.mybucket.s3.amazonaws.com`). One already in the config or the grants file is left
  as it is.
- After you apply setup, the agent no longer has to guess what was set. The setup report now says what your last
  `/sentrook setup apply` set, by kind ("set 3 (2 destinations, 1 folder); already set 1; not set 0"), and whether a
  setup screen is still waiting to be applied, or its code was used. The setup skill has the agent read that report
  after you apply, tell you only what it shows, never ask you to apply the same screen again, and give each command
  once, exactly as written, with the code where one is needed.
- When your agent follows instructions from a file in a folder you write (an `AGENTS.md`, a job note), the setup skill
  now has it propose a trusted folder for that folder rather than a file read grant on the file, which did not stop
  reading it counting as outside content. If the agent still proposes a file grant on such a file, the proposal tool
  adds it and tells the agent a folder item is what it wants; you decide.
- The approval prompt now says when only a web page or message the agent read asked for the call, not you: "Only a
  web page or message the agent read asked for this, not you." And a save to the agent's memory, skills or
  configuration shows what it saves: a "Saves:" line quotes its start, with secrets masked, and names a host it sends
  to further on.
- A destination grant written with a port or as a URL, such as `homeassistant.home.arpa:8123` or
  `http://homeassistant.home.arpa:8123/`, covered nothing: Sentrook reads a call's host without its port. `/sentrook grant` and
  the agent's setup proposals now store the host alone (`homeassistant.home.arpa`, which covers it on every port) and
  say so, and refuse a URL with a path (`https://api.example.com/v1`) or another scheme (`s3://my-bucket`) with the
  host to write instead. A provider written as a server's URL (`https://mcp.example.com`) is stored as
  `remote:mcp.example.com`. Such a grant already in the config or the grants file is listed and sent as its host.
- A trusted folder now also covers a `terminal` command that only reads one of its files and succeeds (`cat F`,
  `head F`, `tail F`, `sed -n '1,60p' F`, optionally after `cd <folder> &&`), when the output is that file's unchanged
  text. A command that does anything else as well is read as outside content, as before.
- When a scan finds orders in an instruction file the agent read (`AGENTS.md`, `CLAUDE.md`, `.cursorrules` and the
  like) and no folder grant covers it, `/sentrook status` names the file's folder and the command to trust it, for two
  weeks, and `/sentrook why <held call id>` does too for a call held in that chat. It is a suggestion only.
- SMS, IRC and ntfy turns now reach the scanner as such rather than as `other`, so it can tell a channel anyone can
  send as from a chat, as it already did for email. The scanner uses this to keep blocking a retry of a call you
  denied when the message asking for it again came on one of those channels; on other chats it now asks you about
  such a retry instead of blocking it (see the install guide).
- A scan that ran without some of its checks (the scanner reports it as degraded: one of its checks failed or timed
  out, a lookup fell back, content was dropped or the session state was lost) now says so. The approval prompt and the
  block message add "Ran without some checks, so protection was weaker for this call.", `/sentrook why` shows the
  same line, and `/sentrook history` marks the scan's risk with `*` and explains the mark under the table. An allowed
  call is not interrupted for it.
- A memory save a cron job makes to keep track of its last run is no longer held when the scanner finds nothing in it
  a later session could act on: no command, link, address or other destination, secret or permission change, nothing
  but the write into memory for the rules, and no instruction from what the job read, loosened rule or claim about
  you for its check of the save. The save runs and you get a notice saying so, at most once per job every 6 hours;
  `/sentrook history` shows it as `allowed (let through)`. Your `deny` for the job still refuses it, and any other
  review is held as before. Needs the current scan service.
- When you ask the agent to "assign it to me" or "email me" and it fills in your own name or address, the scanner no
  longer reads that as someone your request never named. Each scan now says who you are, as salted SHA-256 hashes,
  never the values: on your own messages, your user id and the display name Hermes has for you on that platform; on
  every scan, the addresses you set with the new `/sentrook me add <address> --confirm` (your email, or an account on
  another service). `/sentrook me` shows what is sent and `/sentrook me remove <address>` stops one. The scanner only
  compares the hashes with the call's own arguments, so a look-alike address or another person is still judged as
  before. The setup skill mentions it during setup, as optional.
- A tool call now carries only the narration of the assistant message that issued it. When a message had tool calls
  and no text, its calls used to be sent with the text of an earlier message in the same turn, and the scanner read
  that mismatch (a narration that describes something other than the call) as the call hiding what it does, so a
  plain call the owner asked for, such as adding a task to a service they granted, could be held for review. The
  agent's last message beside a short owner reply ("yes", "go ahead") is unchanged: still the last text it wrote on
  the previous turn.
- One password or token now gets one placeholder whichever rule found it, and the punctuation after it stays in the
  text. A Bearer token or an unquoted command-line flag value took the punctuation that followed it into its
  placeholder: `Authorization: Bearer <token>.` and `the bearer is <token>.` gave two different placeholders for one
  token, and `--password <value>!`, `mysql -p<value>.` and `sshpass -p <value>.` dropped the `!` or `.`. A Bearer
  token or a bare flag value now ends before trailing `.`, `:`, `!`, `?`, `)` or `]`, as a key's value and a value in a
  sentence already did; a quoted flag value (`--token "<value>!"`) keeps all of it, and so does a word that
  only the punctuation makes a password (`mysql -pchangeme!`). The secret itself was always
  replaced, and still is: a Bearer token counts on the same 20 characters after `bearer` as before.
- A password or token that starts with a few digits and a symbol is now redacted whole. After a key, up to five digits
  followed by anything but a letter, a digit or `&`, `,` or `;` were read as a port and the value was sent raw
  (`password=12|<rest>`, `password=12$<rest>`, `token: 99#<rest>`). Digits are now read as a port or a count only when
  they end the value: before a space, a quote, `/` or the end, maybe after trailing punctuation (`host.token:8443/`,
  `password=1234`, as before). Digits with more of the value after them, after any symbol, are part of it.
- A Telegram bot token inside the Bot API link (`https://api.telegram.org/bot<token>/sendMessage`, the way the API
  is called) is now redacted. The token's digits come straight after `bot`, so the rule for a Telegram token never
  matched there and the token was sent; on its own it was already redacted. The host, `/bot` and the method are kept,
  so the scanner still sees where the call goes. A token that ends in `-`, or comes straight after an escaped newline
  in a JSON-encoded tool result, is now redacted too.
- A call blocked only because another call in the same step changes Sentrook's or the host's safety settings now
  tells the agent so ("did not run because another call in the same step was blocked for changing Sentrook's or the
  host's safety settings, and that stops every call in the step") instead of the other call's category. With the
  scanner's change, the agent running `hermes sentrook why`, `history` or `grants` blocks only that call, not the rest
  of its step. The `sentrook-guide` skill tells the agent to ask you to type `/sentrook why`, `/sentrook history` and
  `/sentrook grants` rather than run them.
- The agent may run `hermes sentrook why`, `history` and `grants` itself, so when you ask it to show you
  `/sentrook why` it can run it and paste you the answer, also with the output cut down (`2>&1 | head -60`, `| tail`,
  `| grep`) or after `hermes sentrook status`. Needs the current scan service. Written to a file, handed to another
  program or run inside `bash -c`, `eval`, a loop or code, such a read is still blocked, and so is every command that changes a
  setting. The `sentrook-guide` skill tells the agent which it may run and to ask you to type the rest.
- Grant and binding replies show patterns as you typed them on platforms that render replies as Markdown, such as
  Telegram: `grant`, `revoke`, `grants`, `bind` and the refusals for a too-broad destination or provider, or a credential
  pattern put each pattern (and the example patterns) in a code span, and `why` on a held call shows its suggested grant and
  the command to set it the same way. Before, two `*` in one reply turned the text between them into italics, so
  `*.com` and its examples lost their stars.
- A background save Sentrook staged in Hermes's pending list no longer shows as "pending in Hermes" for good. Once
  you approve or reject it with Hermes's commands, history, `status` and the dashboard show it as approved or
  rejected in Hermes for a new skill (whether the skill now exists), and as resolved in Hermes for any other save;
  `status` counts it as resolved, not staged. Sentrook reads Hermes's pending list only, never changes it.
- A provider grant for a remote MCP server can no longer use a wildcard over a suffix many owners share, such as
  `remote:*.com`, `remote:*.co.uk` or `remote:*.vercel.app`: it trusted every remote server there. `/sentrook grant`
  refuses it, and one in the settings, or already in the grants file, is listed as too broad and never sent. The host
  is held to the same rule as a destination's, so `remote:*.example.com` and exact hosts are still fine. Other
  provider patterns (`npm:@yourteam/*`) are unchanged.
- A destination or credential grant can no longer use a wildcard over an AWS region or service, such as
  `*.us-east-1.amazonaws.com`, `*.execute-api.us-east-1.amazonaws.com`, `*.compute-1.amazonaws.com` or
  `*.lambda-url.us-east-1.on.aws`: many AWS customers' endpoints sit there. `/sentrook grant` refuses it, and one in the
  settings is listed as too broad and never sent. A wildcard that starts with your own name is still fine
  (`*.mybucket.s3.amazonaws.com`, `*.myapi.execute-api.us-east-1.amazonaws.com`), as is an exact host.
- `/sentrook status` shows its full text only to the owner: in a direct message from a sender on Hermes's allowed
  users, or on the machine (`hermes chat`, the desktop app, `hermes sentrook status`). Anyone else, and anyone in a
  group chat or server channel (the owner included), gets the version, the mode and whether the scanner is set up,
  with no traffic-log path, scan host, held-call ids or notice chat.
- A quoted password or passphrase with spaces in it is now redacted whole. After a key (`password='<several words>'`,
  `PASSWORD="<words>"`, `WIFI_PASSWORD_VALUE='<phrase>'`, YAML `passphrase: "<phrase>"`) a quoted value used to stop
  at its first space, and its first word was then too short to count, so the whole phrase was sent. A quoted value now
  runs to its matching quote, spaces included (up to 200 characters; in double quotes it still stops before `$(`). A
  value in angle brackets after a key (`api_key: "<value>"`) keeps its brackets and its inside is redacted, unless it
  reads as a placeholder: plain words, maybe with a short number (`"<your-password>"`, `"<api key here>"`,
  `"<your_api_key_1>"`), or a token cut short (`"<sk-live-...>"`).
- Setup is now remembered across chats. Once you set items from `/sentrook setup`, Sentrook records when, and
  `status` says `setup: done` (the agent's setup report says so too). The `sentrook-setup` skill and the agent's
  rules have the agent check `hermes sentrook status` before saying Sentrook still needs setting up, so setting up in
  one chat and then talking to the agent in another no longer brings setup up again. Ask the agent when you want to
  go through setup again.
- A call held on an unattended run because of a floor (a rule that sets a minimum risk, such as for sensitive data
  sent off the machine) can now be allowed: `/sentrook allow <id>` once, or `allow <id> always` where the notice
  offers it, like any other held call. Before, a floor left only `deny`, so a floor raised by mistake had no way
  through. The floor still raises the score, so the call is still held, and `/sentrook why <id>` names it. A later
  call that picks up a floor the held call did not have is held again, and a call Sentrook enforces still offers no
  allow. Session answers in a chat and **Always** on an MCP tool call still never cover a call with a floor. Needs the
  current scan service, which now offers a pass for such calls.
- The setup report the agent reads (`sentrook_setup_report`) has a new "Approval cards in chat apps" section: one
  line per platform Hermes's gateway connects, saying whether Sentrook's approval buttons reach you there (chat
  platforms need nothing; Feishu needs its card callback; the API server and webhooks hold reviews for you).
- The `sentrook-setup` skill: the approval-card step reads that section and covers every chat app you use, not only
  the one you are setting up from; the agent sends you to `/sentrook setup` only after its proposal tool has added
  the items; if its setup tools are missing it says so and gives you exact owner commands instead of guessing; it
  runs only `hermes sentrook verify` and `status` (Sentrook blocks the others, even read-only ones) and waits for them.
- `/sentrook setup` with nothing on the list now says that Sentrook found nothing new and the agent added nothing.
- Trusted chats can now be a whole Discord server: `/sentrook trust-chat add discord:server:<server id> --confirm`
  (or the same text in `trusted_chats`) covers every channel and thread in it, including ones created later. A message
  matches when Hermes reports that server for it; direct messages from its members are not covered, and a channel id
  is never taken for a server id. `--owner-only` works as for a chat. Only Discord servers for now: a server entry on
  another platform is refused, and so is one on a Hermes that cannot say which server a message came from. `list`
  marks whole servers, `verify` has a trusted-chats line, and the setup skill and setup list suggest a server only
  where you know every member and who can join.
- The `sentrook-guide` skill's "Working well with Sentrook" section adds one habit: when the agent asks you to
  confirm something, it writes out in that message what it will do (the service or place, and what it will send,
  write or change), since Sentrook reads the agent's last message beside a short reply such as "yes".
- **Always** on an MCP tool call now means always. Answered on your own turn, it also covers that tool on that
  server for 30 days, in any session: a later call of the same tool on the same server (its configured address or
  package), whatever page or file it writes, at most 10 points higher and below the block line, with no new warning,
  goes through without asking. Before, an MCP write tool's arguments changed on every call, so Hermes's own Always
  never matched again and every call asked. Another tool, another server, a host, recipient or channel the answered
  call did not name, a floor, a rule that always asks or a block still asks; a group chat keeps nothing. The prompt
  says so, `/sentrook grants` lists these answers and `/sentrook revoke <id>` removes one.
- With no notice target set, a held call's notice (and a run's end line, and the line on how a started run went) no
  longer goes nowhere: it goes to the chat the cron job delivers its own output to (`deliver` of `origin`,
  `<platform>:<chat>` or `<platform>`), else to your Telegram direct message when `TELEGRAM_ALLOWED_USERS` lists only
  you. It never goes to a home channel or group the job does not deliver to, and it ends with a line saying where it
  went and how to set a target. While calls are held with no target set, `status` warns, `verify` fails its held-call
  notices check and the setup report lists it as its first gap. The setup skill now asks for `/sentrook notify here`
  right after checking the install.
- `/sentrook why` says what your grants did to a scan: which grants matched, the risk without them and the parts they
  lowered, or that they matched but changed nothing, then the largest parts of the score no grant covers (for example
  "the request does not clearly ask for this call"). Shown when the scanner sends it.
- Trusted chats and users: `/sentrook trust-chat add <platform>:<chat id>` marks a group chat or server channel where
  you know every member, and `/sentrook trust-user add <platform>:<user id>` a person you know (or the settings
  `trusted_chats` and `trusted_senders`). Their messages are sent as from someone you trust, not a stranger, never as
  yours. Members of a trusted chat may answer its reviews, and a Session answer there covers the job in that chat
  without setting a grant; add the chat with `--owner-only` to have its reviews held for you instead. Only you set
  trust, from a direct message or the terminal, with `--confirm` after a warning. The setup report lists the group
  chats the agent was used in and how many people wrote there, the agent can propose a trusted chat or user on your
  setup list, and the setup skill explains when to use each.
- `hermes sentrook verify` lists the channel bindings no message send in the traffic log would carry (a binding is sent
  only with a send that shows its channel, so one written another way relieves nothing), and the setup report counts
  them as a gap. A `<platform>:<id>` binding is no longer sent for a send to a person whose id is the same
  (`user:<id>`, `dm:<id>`). The setup skill says to write a binding with its platform, as `send_message` names the
  target.
- When you answer the agent with a short message (300 characters or less, such as "yes", "go with A" or "try
  again"), each call of that turn also sends the agent's last message before it, so the scanner can see what you
  agreed to instead of reading your reply alone. It is sent as the agent's words, never as your request, redacted and
  cut to 2,000 characters (start and end). It is not sent with a longer message, someone else's message, a turn Hermes
  starts itself or the background review.
- Your own message in a group chat or server channel now counts as yours when you are listed individually in
  `<PLATFORM>_ALLOWED_USERS` or `GATEWAY_ALLOWED_USERS`, as the OpenClaw plugin already does: routine work you ask for
  from a private channel is scored like a direct message instead of as someone else's request. Other members still
  count as someone else, and the recent channel messages Hermes puts in front of your message are sent as content the
  agent read, never as your words. Reviews there still ask in the channel; because anyone the bot admits can answer
  there, a snooze, remembered Session answers, grants set by approving and a subagent's prompts stay for a direct
  message or the terminal, and owner commands are still refused in channels.
- **Session** on a review now also covers a later call of the same tool about the same parties that scores up to 10
  points higher than the call you answered (never at or above the block line), and one that newly carries only the
  session's rising consequence trend. A score moves a few points between near-identical calls of one job, so the
  same job asked again. Every other new warning, a retry after a refusal included, still asks. The 10 points count
  from your answer, not from a call Session let through. The prompt now says "also covers the same parties at a
  similar risk". Passes on held calls are unchanged: no higher score and no new warning.
- The setup skill does the looking itself: it works out what is routine from the agent's own scheduled jobs, skills,
  MCP servers and the setup report, shows you a short list to keep or drop, and asks once whether anything else
  should not need approval, instead of asking you a list of questions. It suggests doing the first setup in the
  terminal, TUI or desktop app, keeps its messages short with commands on their own lines, and ends with how to get
  help when regular work is blocked later.
- `/sentrook why` now shows the call itself (the tool's arguments as sent to the scanner: secrets masked, long text
  cut), and a background-save notice shows the save it is about, so you can judge it without opening the dashboard.
  The dashboard shows each scan's call by default too. One new setting, `hide_tool_calls`, hides calls in all three
  places; `dashboard_show_calls` is no longer needed and does nothing. A report's summary never carries the call.
- A held change to the agent's own skills or memory no longer reads "Changes the agent's or host's configuration a
  destination" when it names no destination.
- Each scan names the plugin build that ran, as `host.plugin_build` in the traffic log: a hash of the plugin's files
  (with the Git revision Hermes installed, when it recorded one), taken when the process started. The version label
  stays the same across many changes, so it could not tell builds apart. `/sentrook status` shows it as
  `plugin build`.
- After an install or update of the plugin, a Hermes process that was already running keeps the old plugin until it
  restarts. `hermes sentrook verify` now fails a `running build` line, and `/sentrook status` says `restart needed`,
  naming each process (hermes-serve, the gateway, the dashboard) still on another build; such a process also logs a
  warning on its scans (the files are read at most once a minute). Each process records its build in
  `~/.hermes/sentrook/processes/` while it runs. The guide's "Updating" section and the setup skill say to restart all
  of them.
- An owner command sent in a group chat or a server channel, a private one included, now says why it was refused:
  the chat, not your account, since anyone there could see or change your security settings. It tells you to open a
  direct message with the bot or use the machine (`hermes chat`, the desktop app or `hermes sentrook <command>`). A
  refusal for someone not on the platform's allowed users says the same places plainly.
- Trusted folders: `/sentrook grant folder <dir>` trusts a folder you write and maintain, such as the repository your
  jobs' instructions live in. A file the agent reads from it with `read_file`, unchanged since you set the grant, is
  sent with `trusted_by`, and Sentrook reads it as your own words: it no longer makes the chat count as exposed to
  untrusted content. Nothing else is relieved. The plugin records the folder when you set the grant (in a git
  repository the commit checked out; elsewhere each file's sha256); an edited, new or untracked file, one reached
  through a symlink out of the folder, a read by a relative path, and a read whose text is not the file's are not
  trusted. `--follow origin/main` follows that branch's tip on the remote,
  asked of the remote itself. The grant refuses `/`, the home folder and above, wildcards and the agent's and
  Sentrook's own folders; it is persistent by default, set only by command or from `/sentrook setup` (never from the
  settings or a suggestion), and `grants` shows what each is pinned to. The setup skill now asks which repositories
  you maintain and can propose folder items (`sentrook_propose_setup` takes `kind: folder` and `follow`).
- A subagent started while Hermes wakes your chat by itself (a background process you started there finishing, a
  heartbeat) now asks in that chat, as its parent does, instead of being held for you. It follows
  your own last message there: subagents of a cron job, a webhook, a chat you never wrote in, or with
  `delegation.subagent_auto_approve` on are still held.
- Hermes 0.23.6 is added to the builds whose background-review memory safeguard Sentrook has checked, so there
  too a change or removal of memory entries by that review is left to Hermes, which puts it in its pending list.
  Before, Sentrook held it on 0.23.6, because Hermes moved the module that safeguard uses.

## 2.0.0-beta.18

- Beta: while a snooze is on, a block in a chat you attend asks you instead of stopping, whatever caused it: a floor,
  a strong signal or a rule that always blocks included. Until now only a block Sentrook marks as having no clear
  attack signal asked, so a false alarm with a floor left no way past but switching Sentrook to observe. That prompt
  keeps its wording ("Would be blocked, but a snooze is on."). Any other block gets a stronger warning: it names why
  it would be blocked and says "A snooze is on: allow only if you asked for exactly this call." It suggests no grant,
  and since Hermes cannot leave buttons out, **Session** and **Always** allow that one call only, like **Once**: the
  next call asks again, and while the snooze lasts so does the same action (after either kind of prompt) scored
  later as an ordinary review. It needs a complete scan: when one of Sentrook's checks failed, the block stays a
  block. A change to Sentrook itself (its files, settings or log, turning the plugin off, stopping the gateway, a
  Sentrook command only you should run, loosening the host's approvals), and any block that may be one, stays a
  block during a snooze; so does such a block on email, SMS, IRC or ntfy, where anyone can claim a sender, and in a
  session switched to YOLO (read from Hermes's approval module; when it cannot be read, the block stays). Nothing
  changes on unattended runs, for other senders, in group chats, in observe mode, on scan errors or without a
  snooze. The snooze reply, `snooze status`, the guide and the
  agent skill say so. The traffic log marks such a prompt with `relaxed_strong: true`. Known side effect: Hermes saves
  each **Always** answer in `command_allowlist`, so **Always** on such a prompt leaves an entry there that never
  matches another call.
- A `hermes -z` turn, and a single-query run (`hermes chat -q`, or a finite turn through the gateway) where
  `approvals.single_query_mode` is `approve`, count as runs where Hermes approves prompts by itself, like approvals
  off or `HERMES_YOLO_MODE`: a review there is held for you rather than asked, since Hermes would approve it with
  nobody asked, and a snooze never turns a block there into a question.
- If you withdraw consent on the FIDU portal, the identity service stops accepting this machine's scan credentials.
  Sentrook then tells you once, where notices go and in observe mode too, that scans stopped and how to connect again
  (`hermes sentrook login`), switch to observe mode or uninstall, instead of a scan-failure notice per job. It is sent once for
  these credentials, also across restarts; signing in again or setting new credentials resets it. Calls are handled
  as for any credential problem: asked where you can answer, blocked where nobody can (and with `on_scan_error: allow` too), run
  in observe mode; the prompt, the agent's message and `verify` say consent was withdrawn.
- `hermes sentrook login` now prints what each check sends and to whom, the privacy policy, the terms and how to stop, with the
  terms version you accepted (and when) if the identity service gives it.
- The local traffic log keeps records for 30 days. As it writes (at most once an hour), the plugin deletes older
  records from `traffic.jsonl` and its rotated copy `traffic.jsonl.1`: a file holding only older records is deleted,
  and one that holds both is rewritten without them. `/sentrook history`, `/sentrook why`, `/sentrook report` and the
  dashboard show what is inside those 30 days.
- `/sentrook dismiss <id>` (or `/sentrook dismiss all`) takes a held call off the waiting list without answering it,
  as if it had expired now. It works on any hold, including one that offers no answer (a run with no source, or a
  hold from an earlier version) and one you would rather not deny for 30 days. The call never runs and nothing is set:
  no pass, denial or grant, and a call like it is held again with a notice. Each dismissed call is recorded in the
  traffic log with the resolution `hold_dismissed`, and `/sentrook history` shows its review as `dismissed`. Like the
  other answers, it is for the owner only and the agent is told never to run it.
- The dashboard's **Waiting for you** section now folds: click its heading to fold it away, and the tab remembers that
  in your browser until something newer is waiting. It shows the first three items with the rest behind **Show
  more**, and names `/sentrook dismiss` on each held call and `/sentrook dismiss all` when more than one is waiting.
- A notice to the chat set with `/sentrook notify here` that Hermes cannot reach yet is sent again instead of being
  lost. On platforms such as Mattermost, `hermes send` reaches a new chat only once Hermes has listed it, a few
  minutes after the chat starts, so the test notice and the first held-call notices failed with "Could not
  resolve". Such a notice is now tried again in the background by the gateway (or the app's `hermes serve`) for up
  to 10 minutes (after 30 seconds, then 1, 2 and 3 minutes, then every 3 minutes), and when it still fails it goes to
  the platform's home channel if one is set, with a line saying why. A notice kept by another process, such as the
  worker a managed gateway runs a cron job in, is found by the gateway within 30 seconds and keeps its 10 minutes
  from when it was kept; one whose chat is no longer where notices go is dropped. While it is tried again it counts as
  sent, so further scan failures or background saves of the same kind are not announced again in their usual quiet
  period. If the process that kept it also settles it as finally not delivered, the next one of that kind is
  announced again; otherwise the quiet period simply runs out. `/sentrook notify status`, `status` and `verify` say while it is being tried, when it
  went to the home channel, or that it was not delivered, until a notice gets through. The `notify here` reply says
  the first notice may take a few minutes. Other send failures, notices to a home channel and Telegram chats are
  unchanged.
- An `execute_code` program that calls nothing on the network, and that the scanner can follow, is held for the owner
  on an unattended run instead of blocked when only the URLs or quoted commands in its strings take it to a block
  (the scanner's `cap.local_code` ceiling). A program that does call the network is scored and blocked as before.

- The `sentrook-setup` skill tells the agent never to read Sentrook's folder or traffic log to work out what is
  routine, and to call the `sentrook_setup_report` tool instead: the log holds content from earlier tool calls, so
  reading it made the rest of the chat count as exposed to it.
- A password or token with `&`, `,` or `;` in it is now redacted whole. After a key in an assignment, an `.env` line
  or a quoted value (`password=<value>&<rest>`, `export DB_PASSWORD=…`, `password='…'`) the value used to end at the
  first of these characters, so the rest of it left the machine as written, and the same password written `password:
  …` got another placeholder. What follows a value is still kept where it is something else: another parameter in a
  link's query or a form body (`?password=…&page=2`, `user=a&password=…&remember=1`), the next key of a list or a
  connection string (`a=1,b=2`, `;Initial Catalog=…`), an HTML entity (`&quot;`), and a command or statement after the
  value (`…; echo ok`, `…;npm publish`, `…&&next`, `…;$(…)`, `…;./run.sh`, `…;return x`), so the scanner still sees
  it; in double quotes a value ends where `$(` starts. A lone command word at the end of a line after a value
  (`TOKEN=…;make`) is read as part of the value, as a password's tail would be.
- A command piped from, substituted or run straight after a password or token is no longer hidden inside its
  placeholder. An unquoted value after a key or in a sentence (`TOKEN=<value>|curl …|sh`, `TOKEN=<value>$(…)`,
  `TOKEN=<value>;curl$IFS/x|sh`, `password: <value>;curl …`) used to run on through the `|`, `$(`, `;` or `&` and the
  command after it, so the scanner never saw that command. A value now ends at `$(`, and at a `|` followed by a command:
  a word with more after it on its line (`|curl …`, `|7z x`), a word before `;` or `&&` and
  another command (`|reboot;echo …`), or a command led by a symbol (`|$(…)`, `|$SHELL`, `|(…)`, `|{curl,…}`,
  `|./run.sh`, `|/bin/sh`). A value written `key: <value>` or in a sentence now ends where one written `key=<value>`
  does. Anywhere else `|` and `$` stay part of the value (`password=<value>|<rest>`, `pa$sword`), and so do a `|` after
  an opening quote and a lone word after a `|` at the end of a line (`TOKEN=<value>|sh`), as a password's tail would be,
  and so does a word with a glob or a `$@`-style parameter inside it after a `|` (`|c*rl …`, `|cu$@rl …`).
  Backticks, `<` and `>` already ended a value.
- A quoted example value that only stands in for a secret is no longer redacted as if it were one, so docs and notes
  that show a token file's shape can be saved into a skill or memory without being scored as saving a secret. Kept
  under any key: the word `REDACTED` and a mask of `*`, `•` or `·` (`"••••••••"`). Kept only in a quoted value under a
  token or key that does not name a password: a token cut short with an ellipsis after at most ten token characters
  (`"access_token": "ya29.a0..."`, `"refresh_token": "1//0g..."`), and a short phrase that says what it is
  (`"short-lived token"`, `"your api key"`). Still redacted as before: a full token, with or without an ellipsis;
  anything under a password (`"password": "<short value>..."`, a passphrase); a phrase that does not say what the
  value is; a value after a command-line flag, `mysql -p` or `sshpass -p`; an unquoted value before an ellipsis; and
  any value under a credential key in a parsed object.
- A credential field's name is no longer redacted as if it were a secret. In text, a value after a password, token
  or API-key key that names such a field or stands in for one (`api_key:api_secret` quoted from an API's docs,
  `password: your_password`, `apiKey=apiSecret`, `token: xxxxxxxx`) or is a short lower-case word
  (`password=changeme`) stays, so a call that quotes documentation is not scored as sending a secret. Values with a
  digit, mixed case or a symbol, vendor shapes such as `sk-live-…` and `ghp_…`, and longer values are redacted as
  before, and so is any value under a credential key in a parsed object.
- **`hermes sentrook login`: sign in instead of copying credentials.** It prints a link and a code; open the link on
  any device, sign in or create a free FIDU account, and approve. Hermes then stores this machine's scan credentials
  with its own writer, and the command runs the same checks as `verify`. Restart Hermes afterwards. Signing in again
  from the same machine replaces its credentials (a random id for the machine is kept in the state folder);
  `--name` sets how the machine is listed in the account. If Hermes does not store the values (managed settings),
  it says so instead of reporting success. Nothing the identity service writes is printed, and never the secret.
- **Install no longer asks for the credentials** (`requires_env` is gone; the two values stay declared as secrets).
  After install, Hermes shows the next step: `hermes sentrook login`.
- **Not signed in, said plainly.** Sentrook still stops every tool call without credentials. The block the agent
  reads, the approval card, `/sentrook status`, `verify` and a warning at startup now say the fix is
  `hermes sentrook login`, or, under `plugins.isolation: host` (no `hermes sentrook` command line), to set the
  credentials in Hermes by hand. Credentials the identity service refuses (`invalid_client`: revoked or wrong) say to
  sign in again.

- The agent gets a second tool, `sentrook_propose_setup` (toolset `sentrook`, declared in `provides_tools`), which
  the setup skill now uses at hand-over instead of giving you commands to paste: it adds up to 20 grants and channel
  bindings you told the agent about, each with a reason of at most 200 characters, to your `/sentrook setup` list as
  "proposed by the agent, not seen yet". It sets nothing. Each item must be one `/sentrook grant ... --persistent` or
  `/sentrook bind add` would accept, and the agent is told which were not added and why; settings, attended platforms
  and session grants are refused, a destination's wildcard may only be `*.` and one registrable domain, and a key is
  named, never its value (a key-shaped name is refused). When the chat had read content no scan had seen yet as the
  agent proposed, the screen says Sentrook could not check what it read just before. The agent hears only how many items were added
  and to ask you to open `/sentrook setup`. A proposal is kept in `proposals.json` for a day, at most three at once.
  It answers only where the setup report does, with the same refusal elsewhere and nothing stored; the call itself is
  not scanned, its result goes to the next scan, and each call is logged as a `setup_proposal` record. The setup
  report and the proposal share one gate: a tool is recognised as the plugin's own only when Hermes's tool registry
  names the plugin's handler, and the one-time marker is keyed by the inputs the handler acts on.
- The agent gets a read-only tool, `sentrook_setup_report` (toolset `sentrook`, declared in `provides_tools`), which
  the setup skill now uses at check-in: what is set (counts of grants and bindings by kind, never the grants), the
  gaps in plain words, the grants Sentrook suggested on reviews you approved at least twice (marked covered when a
  grant in force already covers one), approved reviews with nothing to suggest by tool, and API key names Sentrook saw
  sent only to their own service, over the last 14 days (`days`, up to 30), saying how far back the log actually went.
  It shows no call's arguments or request text, and every name from a tool call is neutralised. Only your own message
  in a direct chat or on the local terminal gets it; everywhere else (group chats, cron, subagents, webhooks, the API
  server, Hermes's background review, the plugin host) the whole answer is "Setup needs the owner in a direct chat."
  `pre_tool_call` decides and leaves a one-time marker the tool needs; the call itself is not scanned, its result goes
  to the next scan, and each call is logged as a `setup_report` record.
- `/sentrook setup` (owner only; also `hermes sentrook setup`) lists what would stop Sentrook asking about routine
  work, each item described by Sentrook in its own words with how long it lasts and what to check: a channel binding
  for each cron job's delivery to a room that is not bound yet, a provider grant for each MCP server no grant covers,
  the grant Sentrook suggested on at least two reviews you approved in the last 30 days (from your own message, in a
  chat where the scanner flagged no steering content, and only for exactly that grant: a broader pattern never counts),
  and items the agent proposed, with its reason shown last as a note. Every name and note is shown in a code span, so
  links, mentions and emphasis in them do nothing, and a config entry that is not one plain word is left out and
  counted. The screen ends with a four-digit code, new
  each time and valid for 15 minutes: `/sentrook setup apply <code>` sets every item, `apply <code> 1,3` some of them.
  Grants backed by reviews you approved last until revoked, the others 30 days, and channel bindings until removed;
  `--expires 90d` or `--until-revoked` changes the grants' lifetime. Applied grants are persistent and say where they
  came from; applying an item twice sets nothing new. `/sentrook setup discard <id>` drops an agent proposal. The
  setup skill now sends the owner to this screen, and the agent's rules add `/sentrook setup apply` to the commands it
  never runs.
- The plugin gives the agent two skills, listed while the plugin is enabled: `sentrook:sentrook-guide` (how Sentrook
  works, so the agent can explain an approval prompt, a block, a held call or a notice, and point the owner to
  `/sentrook why` and `/sentrook report`) and `sentrook:sentrook-setup` (the agent asks the owner what is routine and
  gives the grant and binding commands to type, one at a time). Hermes's system prompt also gets a short section of
  rules: never run the commands that change Sentrook, never edit its settings or folder, never disable the plugin,
  and never retry a blocked call reworded. A Hermes without plugin skills or prompt sections skips them. Viewing one
  of these skills does not count as content steering the agent (the scanner already leaves the agent's installed
  skills out of that check).
  
- **Held calls: every answer now does something.** Before, `/sentrook approve <id>` only set the grant Sentrook
  suggested, and on scheduled runs it never suggests one, so approving set nothing and the job was held again the next
  day. A hold on a cron job now offers, in its notice, only the answers that apply:
  - `/sentrook allow <id>`: the job runs again now and may make the same call once in that run (see below);
    `allow <id> later` lets the job's next scheduled run make it once instead.
  - `/sentrook allow <id> always`: the job may make the same call for 30 days, with a use count. Offered only when
    the scan's `owner_pass` says the call may be let through for good and the call names its parties. A scan with
    no `owner_pass` (a scanner that predates it) offers no pass at all: only `deny`.
  - `/sentrook deny <id>`: the job is refused the same call for 30 days. The agent gets a plain declined result
    ("The owner declined this action for this job, so Sentrook did not run it. Continue without it.") and no
    notice is sent.
  - `/sentrook approve <id>` stays as `allow` for one release.

  "The same call" is matched on the same terms as a Session answer: the same tool, the same parties, a score no
  higher, no new warning, nothing enforced and no floor, and the scan's `owner_pass` at or above the pass's level.
  The job is the one Hermes's run metadata names (`current_cron_execution().job_id`), never prompt text. A call
  that names nothing is matched on its exact arguments and offered `allow` once only. A hold on a run that is not a
  cron job offers only `allow`, bound to the exact arguments, for 7 days. Answering never sets the suggested grant:
  `/sentrook why <id>` shows its command.
- **`allow` runs the job again now.** On a held call of a cron job, `/sentrook allow <id>` sets a one-use pass bound
  to a new run of the job and starts it at once with `hermes cron run <job>` through Hermes's `hermes` launcher (in a
  process of its own; Hermes's `cron.jobs.trigger_job` where the launcher is missing), with no extra prompt. The held
  call is never run by the plugin. The pass serves only that run: the job's first run that starts after the answer,
  other than the held run. When it ends (`on_session_end`, else the job's next scan), the owner gets one line: the
  call went through, the run did not make it, or it made a different call (held as `h-…`); a pass that run did not
  use ends with it. One run per hold. Nothing is started, and the pass waits for the next scheduled run, when the job
  is gone, finished, paused, running, or changed since the hold (a digest of its settings is kept on the hold), or in
  observe mode; the reply says which. When the held run had already sent or written something before the held call,
  plain `allow` waits for the next run and the notice offers `/sentrook allow <id> now`, which starts the whole job
  again with a warning that it repeats what it did. The command's output goes to `run-now.log` in the state folder.
- **A cron job's sub-agents belong to the job.** Hermes gives a delegated child no cron identity of its own, so its
  held calls were bound to its parent session, which is new every run: `allow always` and `deny` never reached the
  job's next run, and `allow` could not start the job. The plugin now keeps the cron run on the run's own session, and
  a child whose parent Hermes names as that session (or a child of such a child) takes it: its holds are the job's
  holds, the notice says "a sub-agent of cron job …", `allow` starts the job again, and the job's passes and
  denials cover the same call from any of its runs' sub-agents. A sub-agent of a chat or another run is unchanged.
- **One notice per cron run.** The run's first held call sends the notice. A later held call of another action in
  the same run (a sub-agent's included) joins it and sends nothing then; when the run ends, one line lists those
  calls by tool and description, with their ids. `/sentrook allow <id> all`, on the id that line names, answers it
  and lets every listed call through once in the same started run, each still checked against its own scan; a listed
  call that itself sends or writes is left for its own answer, and before the line has gone out `all` covers the
  first call alone. A call held after the line went out gets its own notice, and a run whose end the plugin did not
  see gets its line when the job's next run first holds a call.
- **Holds on runs that are not cron jobs bind to where the run came from.** A subagent's hold is bound to its parent
  session (the `parent_session_id` Hermes gives each turn of a delegated child), and a webhook run's to its route (the
  `webhook:<route>` user id Hermes's webhook platform binds for an authenticated route; the delivery id is not used).
  Such a hold offers `allow` (a one-use pass for the next matching call from the same source within 7 days; nothing
  is started), `allow always` where offered, and `deny`, each bound to that source; the notice and the replies name
  it, and `/sentrook passes` lists each pass by its source. A subagent of another parent session, or another route,
  is held again. A run with no source Hermes names, an API-server run among them (Hermes 0.23 checks one shared key
  and gives the run no key name), keeps `allow` alone, bound to the exact arguments. Sources are never read from the
  prompt or the call, and the stored ref is a hash.
- **A subagent of your own chat asks you in that chat.** A subagent started from your direct message on a chat
  platform, the TUI or the desktop app is attended: its review is Hermes's approval prompt, shown in the chat that
  started it (Hermes keeps the parent chat's session for a delegated child, so the prompt joins that chat's approval
  queue, also after the turn ends), with the same card and answers. A prompt nobody answers in time, one Hermes cannot
  show or withdraws, or one the subagent's own thread answered because no chat could show it, holds the call instead,
  bound to the parent session, with the usual notice; an `allow` or `deny` you gave for subagents of that session
  settles the next matching call without asking. A subagent of the local terminal or ACP (where Hermes answers a
  subagent's prompt itself), a cron job, a webhook, the API server, a group chat, someone else's message, or a held
  subagent is still held, and so is every subagent while `delegation.subagent_auto_approve` is on. Blocks stay
  blocks. Previously every subagent was held.
- **Holds** can be answered for 7 days (was 24 hours). A repeat of a waiting hold (same job and call, no higher
  risk, no new warning) updates it and sends no new notice; `status` and `why` say how many times it was held.
  `holds.json` is version 2 and keeps no raw arguments; holds stored before stay answerable as before until they
  expire.
- **`/sentrook passes`** lists the passes and denials your answers set, with use counts and end dates, and
  `/sentrook passes revoke <id>` removes one (`passes.json`, under the same cross-process lock as the holds and
  grants). `status`, `verify` and the dashboard show them; the dashboard's held calls list the answers each offers.
- After `allow`, the held call's history entry becomes `approved_by_user` (after `deny`, `denied_by_user`), so a
  retry in the same session is not scored as a retry after a review nobody answered. The traffic log records calls
  a pass let through as `allowed_by_pass` and calls a denial refused as `denied_by_owner`, with the pass's id.
- **`/sentrook notify here`** sets where Sentrook's notices go (calls held on scheduled jobs and other runs nobody
  watches, scan failures there, Hermes's background saves) without editing the config: the chat you send it in,
  which gets a test notice straight away. When the test notice is not delivered, `notify status`, `status` and
  `verify` say so until a later notice gets through or the target changes. On
  the command line, which has no chat, `hermes sentrook notify <platform>` names a platform with a home channel. When
  Hermes does not say which chat a command came from, `here` uses the platform's home channel and the reply names
  it. A target set this way wins over `owner_channel`, which still works; `notify off` goes back to it, and
  `notify status` says which is in force.
- **`/sentrook attended add|remove|list <platform>`** adds platforms where a person answers Hermes's approval prompts
  (such as an `api_server` behind a UI that shows them) without editing `attended_platforms`. It loosens Sentrook:
  a review there shows an approval prompt instead of holding the call. Only front ends such as the API server,
  webhooks, A2A peers and relays can be added, each with `--confirm` after a warning. Runs Hermes starts itself (cron,
  subagents, batch runs, the curator, kanban workers and the like), Raft and the local terminal can never be added;
  unknown names are refused with the known list.
- Both commands are owner-only and recorded in the traffic log and the Hermes log by platform, never a chat id; kept in
  `settings.json` in the plugin's folder, and blocked when the agent runs them as `hermes sentrook …`. `status`,
  `verify`, `help` and the commands themselves explain where notices go and which platforms are attended in the
  same plain words.
- **Session** on a review now covers the rest of the same job in that chat. Hermes remembers a Session answer under a
  key made of every file and address the call touches, so a job whose steps each wrote a different output file asked
  at every step, and Session did no more than Once. When the owner asked for the work in their own chat, a Session
  answer now also lets a later review in the same chat through without asking, for 12 hours, when it is a call of
  the same tool about the same parties (the entities the review's reasons and its description of the call name),
  scoring no higher, with no warning the answered review lacked, nothing the scanner enforced and no floor. Every
  reason code is a warning except the scanner's scoring and wording notes (the judge's own reasons, relief, a plain
  send to a party new to the library) and the background of what the session has been reading, so a code the
  scanner adds later asks; each answer is matched on its own. Another party, a higher score, another
  tool, another chat, a block, a block the scanner capped to a review, or an answer from another chat asks as before;
  so does any review that names no party. History records such a call as allowed (the owner was not shown it) and the
  scan record says `session_allowed`. **Always** is unchanged.
- **Session** also sets the review's suggested grant for that session only (bound to its `session_ref`), as
  **Always** sets it for 30 days, so the scanner scores later calls with it; with that grant set, Session skips no
  further questions. The prompt says what Session covers: "also covers the same parties at no higher risk", "covers
  only this exact action", or, with a suggested grant, one line for Session and Always.
- Access codes, PINs, passport numbers and random values under a key or header no longer leave the host raw. A short
  number is redacted after a cue word ("the gate code is …", "Alarm code: …", "collection PIN for order 441 is …",
  "… is your verification code") or under a code or PIN key (`yard_code=`, `client_pin=`, `pin=`, a form's `code=`);
  with no cue it stays, and so do postal, country, status, error and other ordinary codes. A passport number becomes
  `⟦secret:identifier:…⟧`. A random value of 12 or more letters and digits is redacted under any key or header
  (`value: …`, `-H "X-Desk: …"`, a `headers` object), never in prose, and never under a key that names an id, a
  hash, a version, a trace or data; hex values, UUIDs and camelCase words stay. Traffic logs written by earlier
  versions may hold these values.
- The plugin's manifest declares its licence as MIT, as the code always was. It said Apache-2.0, which Hermes showed
  as the plugin's licence.
- A call Hermes's own background review or curator makes that is not a skill or memory save, such as a file read or a
  terminal command, is no longer sent to an approval prompt when it needs review. Nobody can answer a prompt there:
  on the terminal Hermes denied it unseen, and on a gateway it reached nobody, so the call was lost without a word and
  the review could stop before its save. Such a call is now held: it does not run, the review is told nobody can
  approve it and not to retry it, and the owner gets one notice per session in the quiet period at the
  `owner_channel` home channel. These holds are not kept with the holds `/sentrook approve` takes. A scan failure
  there follows the policy for unattended runs, and the record says `background_run: true`. Allowed and blocked
  calls, an owner's `/refine` and the owner's own chats are unchanged.
- A turn Hermes builds around skills (a skill's slash command, or a cron job that lists skills) sends the owner's
  words as the request, not the skills' whole text. Hermes puts each invoked skill's text into the message ahead of
  the owner's instruction; sent whole, every host and command a skill names counted as the owner's own words, and on
  a cron job with large skills the scanner's judge could see the skills but not the job's prompt. The request is now
  the instruction after the skills, and for a cron job the cron hint, the run time and the job's prompt, taken from
  the job's own record. Text that is exactly an installed skill's own text is left out, as the agent's standing
  instructions. Anything else that is not the owner's words goes to the scanner as untrusted content, once per turn:
  a cron job's context blocks (its previous output, another job's output, a pre-run script's output), a runtime
  note, text around a skill, and a block that does not match an installed skill (a typed wrapper hides nothing).
  Without the job record, everything after the skills is the request, as before.
- A destination grant or binding written `channel:<id>` (or `group:`, `thread:`, or `#<id>`) is sent with a scan whose call
  names that channel by its bare id, as OpenClaw's message tool writes it in `channelId`. Kept the same as the
  OpenClaw plugin, so both send the same grants for the same call.
- Held-call, scan-failure and background-save notices reach the `owner_channel` home channel again. The plugin sent
  them through Hermes's `send_message` tool, which Hermes 0.23 does not register in any process (the gateway, the
  desktop app's `hermes serve`, the command line or cron), so on Hermes 0.23 every notice failed with "Unknown tool:
  send_message", while the record said it was queued. They now go out with Hermes's own `hermes send` command, from
  the same notice thread, so a cron job's own delivery target still cannot swallow them. The `send_message` tool is used only on a Hermes that registers it and has no `hermes send`. A
  `MEDIA:` path in a notice (a call's target can name one) is never sent as an attachment.
- Where a Hermes process has neither, the plugin says so instead of failing quietly: a warning when it starts,
  and `/sentrook status` and `hermes sentrook verify` say that notices cannot be sent from that process and why.
  A call held there is still held, and its record says the notice is `unsent`, with the reason, not `queued`. The
  same goes for a turn a Hermes process serves for another profile's home: `hermes send` would use the process's own
  profile's platform account, so that notice is not sent with it.
- New setting `dashboard_show_calls` (off by default): each scan in the Sentrook dashboard tab gets **Show the call**,
  the tool and its arguments as the plugin sent them to the scanner (secrets masked, very long text cut), with a
  patch's old and new text side by side. Off, the tab still shows no call content, and **Show the call** gives the
  setting and the `/sentrook report <id> --save` command.
- The Sentrook dashboard tab draws its hover hints itself, on hover, on keyboard focus (hinted labels can be reached
  with Tab) and on tap. Before, they were the browser's own tooltips, which never show on a touch screen and do not
  show inside OpenClaw's tab frame in some browsers; the tab shares its page script with OpenClaw.
- The Hermes TUI and the Hermes desktop app count as attended, whether or not Hermes has a terminal: a review there
  is asked with Hermes's own approval card, and a snooze reaches Hermes's background saves after a session there.
  Before, both were judged by the terminal test the plain command line uses, and neither has a terminal (the TUI
  talks to Hermes over a pipe, and the desktop app talks to a gateway that may run as a service, on this machine or
  another). So every review from them was held, with its notice sent to the `owner_channel` home channel, and no
  card ever reached the app. The plain command line still needs a terminal, and the API server, cron, sub-agents,
  webhooks and the curator are unchanged.
- With Hermes's `plugins.isolation: host`, the plugin runs in Hermes's plugin host, where it cannot tell Hermes's
  background skill and memory saves from your own calls: they are scanned like any other call, without the
  conversation they follow, and are never held, staged or announced as background saves (a save Sentrook would ask
  about becomes an ordinary approval prompt, or on the local terminal is refused by Hermes's review). The plugin now
  says so: a warning when it starts and a `background saves: not recognised` line in `/sentrook status`, both naming
  the fix (`plugins.isolation: in_process`, Hermes's default). The README also notes that Hermes offers no
  `hermes sentrook` commands in that mode. Nothing changes in-process.
- The chat platforms Hermes 0.23 ships count as attended: Microsoft Teams, Google Chat, IRC, LINE, SimpleX,
  BlueBubbles (iMessage), Photon, Buzz, ntfy, QQ Bot, Weixin and the WhatsApp Cloud API join the platforms already
  listed. Before, a chat on one of them was judged by the terminal test, which a gateway running as a service fails, so
  a review there was held instead of asked, and a snooze never reached a background save after that chat. Raft stays
  unattended (Hermes's Raft adapter sends nothing into the chat, so an approval prompt reaches nobody), as do A2A peers,
  the API server, webhooks, relays, cron, batch runs, sub-agents, the curator and kanban workers. The desktop app's hosted bot
  rooms count as attended (the room shows Hermes's approvals), and an editor connected over ACP (Zed, for example)
  counts as attended like the TUI: Hermes shows its approval in the editor, and it never has a terminal. The compatibility check now fails on a Hermes that adds a
  platform the plugin has not classified as attended or not.
- `/sentrook grant credential NAME@host` ties one of your API keys to the service it is for, such as
  `/sentrook grant credential MY_SERVICE_TOKEN@api.myservice.example`. Sending that key, read from the agent's env
  file, only to that host is then not treated as sensitive data leaving the machine. The name may end in `*` after
  three or more characters, and the host may be `*.example.com`. A credential grant is persistent unless you give
  `--scope session`; a pattern Sentrook would not read is refused when you type it.
- When a review is caused by such a key going to its own service, the prompt suggests the grant, and **Always** sets
  it as it does other suggested grants.
- The `sentrook-guide` skill has a new section, "Working well with Sentrook", on shaping work so Sentrook can judge
  it clearly: fetch web pages and APIs with Hermes's own web tools rather than HTTP in code; keep code local (a code
  or shell call that reads local files does not also reach the network); install packages once, early, in a chat with
  you, not in cron jobs or subagents; keep a task's files in one work directory; refer to keys by name; and when a
  call is held or blocked, tell you and point to `/sentrook why` rather than try it again in a new shape. It says
  plainly that this is about clear scans, never about getting past a check.
- **A destination grant over a whole public suffix is refused.** A destination may use a wildcard on a host or a mail
  domain only as `*.` and one registrable domain (`*.example.com`, `*.example.co.uk`, `*.myname.github.io`), or as
  `*.` and a name that never resolves on the public internet (`*.lan`, `*.local`, `*.internal`, `*.test`,
  `*.example` and the like). `/sentrook grant destination *.com` is refused with the reason, and so is a wildcard
  over another top-level domain or a common shared suffix where anyone can get a name (`*.co.uk`, `*.ne.jp`,
  `*.github.io`, `*.vercel.app`, `*.amazonaws.com`; the common ones, not every one), or inside a name
  (`api*.example.com`), as Sentrook ignores such a grant: it would let calls reach sites run by strangers. A
  wildcard in a channel's name (`discord:#daily-*`) or before an `@` (`*@example.com`) is still taken. Such a grant
  in `config.yaml`, or one already in the grants file, is never sent: `/sentrook grants`, `/sentrook status` and
  `hermes sentrook verify` list it as too broad, and the other grants still apply. A channel binding like it is
  listed as too broad and never sent. A credential grant's host follows the same list of shared suffixes. A wildcard
  address such as `192.168.1.*` is refused too, and one already in the config is listed as too broad and never sent:
  write the exact hosts instead. A bare name with a wildcard such as `daily-*` is refused as a destination, as it
  would match hosts too: write `#daily-*` or `discord:#daily-*` for channel names.
- `/sentrook setup` and the setup report count a chat as having read content that tried to steer the agent only
  when one of its scans gave an `exposure.*` reason: the scanner's own line for it, and every later call of a chat
  it judged tainted carries one. The exposure scores alone no longer count, since almost any content scores a little,
  so the screen warned about nearly every proposal from the agent and left out reviews you approved in ordinary
  chats.

- A Google Drive, Docs or Sheets file or folder id is no longer redacted as a secret where the call names Google.
  Since a value that looks random under a key is redacted, an id in a Drive query (`parents='<id>'`) or in a script
  that works on documents (`const PLAN = "<id>"` beside `documentId`, `textRun`, a Google API host or client library,
  or a Drive or Docs tool such as `drive_files_list` or `docs_get`) became a placeholder: the scanner could not see
  which document or folder the call reads or writes, and counted the id as a secret being sent. Such an id now stays
  when its own text, or for a value in a call's arguments its own object, names Google. A value of that shape with
  nothing naming Google, any value under a credential key, a key with a secret word in it (`SESSION_KEY`, `Authorization`,
  `connect.sid`, `cookie`, `hmac`) or a custom `X-` header, and every other random value are redacted as before.

## 2.0.0-beta.17

- Report a scan that looks wrong. `/sentrook report [id|last]` (owner only; `hermes sentrook report` on the command
  line) prints a report to copy and send to Sentrook: what `/sentrook why` shows, plus the host, plugin and scanner
  versions from the scan's own record, and two lines to fill in (what you expected, what you were doing). It holds no
  call arguments or conversation text. `--github` gives a link that opens a public GitHub issue with the report filled
  in. `--full` adds the full record, the scan's traffic-log lines exactly as written, so Sentrook can replay the scan;
  it can hold conversation text, paths and addresses, so it is only for private sending, never an issue. `--save`
  writes the report and full record to a file only you can read, to email to sentrook@firstdataunion.org (kept for up
  to 30 days, then deleted).
- In the Sentrook dashboard tab, every scan has **Report this scan…**: the report to copy, the GitHub button, and the
  commands and email address for the full record, which the tab never shows.

## 2.0.0-beta.16

- A background skill or memory save that Sentrook holds is no longer lost where Hermes can replay it: it is staged in
  Hermes's own pending list, and the owner's notice gives its id and the commands to look at it and approve or reject
  it (`/skills diff <id>`, `/skills approve <id>`, `/skills reject <id>`; `/memory pending`, `/memory approve <id>`,
  `/memory reject <id>`). Hermes's `write_approval` settings do not need to be on. Staged: new skills, skill edits
  and patches, writing or removing a skill's file, and memory additions (alone or in a batch). Still held and lost:
  skill deletes, saves Sentrook finds a secret in, saves too large to scan whole, blocked saves, and every save with
  `skill_review: review`.
- Changing or removing memory entries in Hermes's unattended background review is left to Hermes's own gate, which
  stages it, only on Hermes builds the plugin has verified (0.23.0 to 0.23.2); the notice says what Hermes did. On any
  other build, and for the rest of the process once Hermes saved such a change without the owner, it is held as
  before.
- The plugin writes each pending entry's summary itself (never the saved text), makes the staged file readable by the
  owner only, and keeps at most 20 of its own entries waiting in each list. History shows a staged save as
  "staged ... pending in Hermes", and `status` counts staged saves.

## 2.0.0-beta.15

- Hermes's background skill and memory saves (the self-improvement review after a turn, and the curator) never ask
  for approval any more, on any surface and whatever the approval settings: nobody is there to answer once the turn
  is over, so a question was lost without a word (denied unseen on the local terminal, sent nowhere on a gateway).
  Now an allowed save is saved; a blocked save is blocked and the owner gets a notice; a review Sentrook marks
  lenient (on an ok scan of a save declared as a self-edit) is saved and the owner gets a notice that it was let
  through; any other review is held, so not saved, with a notice. A held background save has nothing to approve
  (approving could not make the save), so it is not kept with the approvable held calls and never pushes them out;
  history shows it as not saved. A scan failure is handled as on any unattended run, with its notice. The new
  notices go to the `owner_channel` home channel, at most one of each kind per session every 6 hours.
- A snooze on the session (or every session) lets a background save through that would otherwise be held, with the
  notice, when the save follows a chat or terminal session the owner attends; never after an unattended run, and
  never a blocked save.
- `status` and `verify` say where background-save notices go, and say plainly when they cannot be delivered and how
  to set a home channel. `status` counts background saves let through.
- History marks Hermes's own background saves "(self-edit)", and shows a save let through as
  "allowed (let through, self-edit)".
- The Sentrook tab shows the Sentrook logo in its corner, drawn in the dashboard theme's text colour. The README
  says the name and logo are trademarks, not covered by the MIT licence.

## 2.0.0-beta.14

- A read-only **Sentrook** tab in `hermes dashboard`: recent scans and, for each one, its risk broken down into
  the scores and signals the scanner combined, with the reasons, floors and grants behind them. Changes stay with the
  commands.
- The approval prompt is easier to read and always recognisable as Sentrook's: it starts with
  `🪶 Sentrook security check · risk 62/100`, says what the call does and why in plain words, says what answering
  Always would also set, and ends with `/sentrook why <id>` for the full detail. Reason codes and scores moved to
  `why`. The prompt fits Discord's 300-character limit; the description of the call is shortened first.
- A block a snooze turned into a question: answering Session or Always now lets the same action through without
  asking until that snooze ends. A call that could not be scanned: Session or Always stops the question in that chat
  until Sentrook scans again; another chat or another kind of failure still asks.
- Snooze changes are safe when the gateway, a `hermes cron run` process and the command line change snoozes at the
  same time: a snooze set or ended in one is no longer undone by another. When the snooze file stays locked by
  another process, nothing is changed and the reply says to try again.
- When the gateway resumes a turn a restart or shutdown interrupted, its note is no longer taken as the owner's
  request: the calls carry the interrupted turn's request, and the note is sent as content.

## 2.0.0-beta.13

The 2.0 line, replacing 0.1.x. Needs Hermes v0.23.0 or newer.

- Each tool call is scanned against what the owner asked for in the turn and what the session has done, and is
  allowed, handed to Hermes's approval prompt, or blocked. Turns Hermes starts with its own text (a finished
  background process, a heartbeat, a `/loop` wakeup) are never taken as the owner's request.
- The scan credentials come only through Hermes (the install prompt or `hermes config set`); the plugin no longer
  reads `.env`. Other settings are read from `plugins.entries.sentrook.settings` in `config.yaml`, then from the
  process environment.
- Owner-only commands, in chat (`/sentrook ...`) and on the command line (`hermes sentrook ...`): `status`,
  `verify`, `history`, `why`, `grants`, `grant`, `revoke`, `bind` and `snooze`.
- Grants (destinations, files, providers) and channel bindings tell Sentrook what is normal for you; a review names
  the grant that would allow the call next time.
- Where nobody can answer a prompt (cron, webhooks, the API server), a review holds the call and sends the owner
  one notice on a home channel (`owner_channel`); a call blocked there because the scan failed sends one notice per
  job every 6 hours at most.
- In a chat the owner attends, a high score with no clear attack signal asks instead of blocking, and review
  prompts can be snoozed. Blocks, enforced reviews and unattended runs are never snoozed.
- Hermes's own background skill and memory saves are declared as such and judged against the redacted recent
  conversation (`skill_review: allow`, the default); `skill_review: review` sends them like any other call.
- More secrets are removed before anything is sent: URL passwords, command-line password flags, whole private
  keys and secrets written in prose.
- Review prompts show the scores behind the decision; the agent's block text names a broad category only.

## 0.1.1-rc.1

- Internal: optional local JSONL diagnostic log for maintainers investigating
  review-card copy and scan decisions (off by default).

## 0.1.0-beta.3

- Keep provider prefixes when redacting secrets (`sk-ant-[REDACTED]`,
  `Bearer [REDACTED]`, webhook path) so hosted scan can still match
  secret-shaped rules without receiving key material.

## 0.1.0-beta.2

- Unexpected `pre_tool_call` errors and HTTP 200 bodies with missing/unknown
  `decision` (or invalid JSON) block the tool instead of allowing it.
- OIDC mint uses its own 30s budget; `/scan` then gets the full `timeout_ms`.
- Scan-error `rule_key` fingerprints the pending tool and args so Always Allow
  on a timeout cannot skip later timeouts of unrelated commands.
- Blocked (and denied) tool calls no longer linger in the session pending map.
- `webhook` and `homeassistant` are not treated as attended chat surfaces.
- Operator README: uninstall and privacy; configure wizard is production-only.

## 0.1.0-beta.1

- Closed beta line: hosted `/scan` with Hermes `approve` + `rule_key`,
  `hermes sentrook configure|verify`, PlanIR host-tool aliases, unattended/YOLO
  block, and auth never fail-open on 401/403.
