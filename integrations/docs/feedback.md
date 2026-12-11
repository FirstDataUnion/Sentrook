# Feedback mode: what the plugins send and how

Feedback mode helps find false alarms on real installs. Both plugins build the same records from the same local
events. The scanner itself stays stateless: feedback goes to a separate endpoint on the scan host.

- **Usage counts (off until the owner turns them on).** Nothing is counted, looked up or sent until the owner runs
  `/sentrook feedback on`. Then, once a day, the plugin sends counts of its scans and of how the owner answered
  reviews. No request text, arguments, messages, file contents, tool results, names, contact details, or any id
  other than the install id. `/sentrook feedback off` stops collection and uploads again; `show` prints exactly
  what the next upload holds; `forget` deletes the local outbox and, by install id, what the server holds. Leaving
  it off is free and the same for everyone.
- **A wrong check the owner chooses to send** (never automatic): `/sentrook report <id>` strips the check on the
  owner's machine, shows it exactly as it would be uploaded, and sends it only when the owner confirms.

Feedback never changes the scanner's behaviour automatically. Owner answers are friction data, not safety labels.

## Local state

`<state dir>/feedback/` (folder 0700, files 0600, written under a file lock):

- `install.json`: `{"install_id": "fi_<32 hex>" | null, "on": bool, "last_attempt": ISO | null,
  "last_profile": ISO | null, "forget": ["fi_…"]}`. The install id is random, created at the first upload, and
  separate from the key that hashes session ids. `forget` lists ids whose server records still have to be deleted;
  they are retried a day later, also with feedback off (off stops counts, never a delete). `on` is written only by
  `feedback on`; a file without `on: true` reads as off, so an install file from before usage counts were opt-in
  (which held `"off": false`) is off until the owner turns it on. Turning it on empties the outbox first, so counts
  an earlier version kept are never sent.
- `outbox.json`: `{"version": 1, "days": {"YYYY-MM-DD": Day}, "pending": {request_id: Pending},
  "first_apply": "YYYY-MM-DD" | null}`. Days and pending answers older than 7 days are dropped. `forget` deletes the
  whole file, so the install starts afresh, its first-apply day included. Collection starts when the plugin with feedback mode is installed: nothing
  from earlier local logs is ever counted or sent.

## What is counted

Every record the plugin writes to its local traffic log is also shown to the counter, whether or not the log is
kept (`trafficLog.enabled` / `traffic_log`). The counter reads only the fields below.

A **scan** record adds 1 to a row of `scans` for its UTC day, keyed by:

| field | from | values |
|---|---|---|
| `reason` | `response.reasons`: the first code with `text`, else the first code | a reason code (`domain.detail`, lower case), `none`, or `other` when it does not look like a code |
| `category` | `response.tool_description.category` (from the AI model) | `reads_local_data`, `fetches_remote_content`, `writes_local_files`, `deletes_data`, `runs_code_or_installer`, `sends_data_off_host`, `sends_message_to_person`, `modifies_agent_or_host_config`, `spawns_subagent`, `other`, `none` |
| `tool_kind` | `planir.pending_call.tool_kind` | the PlanIR tool kinds, `none` |
| `trigger` | `planir.trigger.kind` | the PlanIR trigger kinds, `none` |
| `mode` | the plugin's mode | `enforce`, `observe`, `other` |
| `verdict` | the plugin's verdict | `allow`, `review`, `block`, `none` |
| `decision` | what the plugin did | its decision name (`allowed`, `blocked`, `held`, …); `asked` for a review put to the owner (logged as `review_timed_out` until the answer arrives) |
| `rep` | the worst `reputation.*` reason code | `known_bad`, `near_miss`, `unknown`, `local`, `self`, `none` |
| `scanner_version` | `response.metadata.scanner_version` | a version string, `none` |
| `untrusted` | `response.tree.suspicion.untrusted_origin > 0` | bool |

A scan that was `asked` or `held` waits in `pending` for its answer. When the **resolution** arrives, 1 is added to a
row of `answers` **on the scan's day**, keyed by:

| field | values |
|---|---|
| `reason`, `category` | as for the scan |
| `band` | the scan's risk: `0-44`, `45-59`, `60-79`, `80+`, `none` |
| `answer` | `once` (allow once, hold approved or allowed), `session`, `always`, `deny`, `expired` (the review or hold timed out: unanswered, never a deny), `unanswered` (cancelled or not delivered), `dismissed` (hold dismissed), `auto` (denied by the plugin's review-loop rule, not the owner) |
| `tainted` | `max(tree.suspicion.exposure, tree.suspicion.session_exposure) >= 0.5` on the scan: the session had read injected instructions. Analysis never counts these answers as benign |
| `tta` | time to answer: `<1m`, `<5m`, `<1h`, `<1d`, `later` |

Other records feed two blocks of the day:

- `setup`: `opened` (setup list shown), `proposed_agent` (items the agent proposed), `proposed_sentrook` (items
  Sentrook suggested on a screen shown), `applied` (items set), `discarded` (proposals discarded),
  `notice_target_set` (bool at upload time), `first_apply` (day of the first apply this install made, or null).
- `health`: `errors` (plugin exceptions by class name), `latency_ms` (scan round trip `p50`/`p90`/`p99` and `n`, from
  fixed buckets), `notices_failed` (owner notices not delivered), `holds_expired` (holds that expired unanswered),
  `scan_failures` (failed scans by kind: `http`, `timeout`, `network`, `auth`, `config`, `scan_error`, `other`).

Fields marked as coming from the AI model (`jev_fields` in the body): `category` and `band`, and reason codes that
start with `jev.`.

## Install profile (at most once a week)

`host`, `host_version`, `plugin_version`, `os`, `mode`, `traffic_log`, `chat_platforms` and `attended_platforms`
(known platform names only, anything else is `custom`), `cron_jobs` (count), `grants` and `bindings` counted by kind,
`trusted` (`chats`, `users` counts), and `mcp_servers` / `skills` as `{name: count}`, where a name is sent only
when the server says it is public and widely used (below). Every other name is counted under `(public)` (on a
public list, not widely used) or `(custom)` (on no list, or the lookup failed), and is never sent. Grant patterns,
binding targets and trusted chat or user ids are never sent.

### Name lookup

The plugin carries no name list. Before it builds a profile it asks the server, without sending any name:

1. For each installed name: `h = sha256("sentrook-names/1:" + kind + ":" + name)`, lowercase hex, with `kind`
   `mcp_server` or `skill` and the name lowercased, with spaces, tabs and line ends trimmed from both ends. Names
   that are not `^[a-z0-9][a-z0-9._/@-]{0,99}$` after that are never looked up and count as `(custom)`.
2. It sends the first `prefix_hex` characters of each `h` (default 3, that is 12 bits), sorted and unique
   (`POST /feedback/v1/names`, below; at most 512 per request, more in further requests). Many public names share
   each prefix and any number of private ones could, so the server cannot tell which name the install has, nor
   confirm a guessed private name. The plugin never sends more than 4 characters, whatever the server asks: an
   answer with a longer `prefix_hex` is refused as invalid.
3. The server answers every public entry under those prefixes: the first 16 hex characters of its hash and whether it
   may be named. The plugin matches locally: a name whose `h` starts with a returned entry's 16 characters is public,
   and named in the profile only if that entry is `nameable`.

Answers are kept in `<state dir>/feedback/names.json` for 7 days, so a prefix is asked at most once a week; entries
are checked again when read (16 hex characters that start with their prefix, a boolean `nameable`). If the lookup
fails, or the server answers a different `prefix_hex`, every name without an answer counts as `(custom)` (the plugin
retries once with the server's `prefix_hex`). A profile sent while some names had no answer is sent again with the
next upload, and `feedback show` says when the lookup failed. The lookup runs only when a profile is due and
feedback is on. No lock is held while it waits for the server; `forget` deletes the cache and raises a counter in
`install.json`, so a lookup that began before the forget never writes its answers back.

Which names may be named is decided on the server, so it can change without a plugin release: an entry is `nameable`
when its source reports at least 100 installs (or downloads, or repository stars where a list has no install counts),
or when it ships with the host itself. The server's library builds these entries from public lists (the MCP
registry, ClawHub, the Hermes skills hub index).

## Upload

Base URL: the scan URL's origin + `/feedback/v1`. Every request carries the scan access token
(`Authorization: Bearer …`, scope `sentrook.scan`). No id is ever put in a path or query string.

- `POST /feedback/v1/counts` → 204. After a scan, when feedback is on and 24 hours have passed since the last try:
  every **completed** day still in the outbox (up to 7). The server replaces that install's rows for each day sent,
  so a day re-sent after a late answer is not double counted. A failed upload is tried again a day later; it never
  delays a scan. An upload checks just before sending that no `forget` or `off` ran meanwhile, and if a `forget`
  lands while its counts are on the way, the old id is forgotten again. The server should still refuse counts for an
  id it has forgotten.

  ```json
  {"format": "sentrook-feedback-counts/1", "install_id": "fi_…", "host": "openclaw", "plugin_version": "…",
   "jev_fields": ["band", "category"],
   "days": [{"day": "2026-12-03", "scans": [{…, "n": 3}], "answers": [{…, "n": 1}], "setup": {…}, "health": {…}}],
   "profile": null}
  ```
- `POST /feedback/v1/forget` `{"install_id": "fi_…"}` → 204: deletes that install's counts and sent checks at once.
- `POST /feedback/v1/names` → 200. Request `{"format": "sentrook-feedback-names/1", "prefixes": ["0b1", "3af"]}` (at most
  512, each `prefix_hex` lowercase hex characters). Answer `{"format": "sentrook-feedback-names/1", "prefix_hex": 3,
  "library": "<library version>", "entries": {"3af": [{"h": "<16 hex>", "nameable": true}], "0b1": []}}`; when the
  request's prefixes have another length, `entries` is empty and the plugin asks again with `prefix_hex`. The server
  keeps no record of a lookup: no prefix, install or token is stored or logged.
- `POST /feedback/v1/cases` → 201: one check the owner chose to send (see [Sending a check](#sending-a-check)).

Bodies are canonical JSON: keys sorted at every level, no spaces, rows sorted by their canonical text, UTF-8. Both
plugins produce byte-identical bodies from the same events (`integrations/fixtures/feedback/`).

## Sending a check

`/sentrook report <id|last>` (OpenClaw: `/sentrook report`) is the only way to send Sentrook a scan it got wrong. It
reads the scan from the local traffic log (so it needs the log on), builds a check from it, strips it on the owner's
machine, and shows it exactly as it would be sent, with the consent text and a code. Nothing is sent until the owner
runs `/sentrook report send <code>`. Only the owner runs either command; the agent never runs `report send`. The
dashboards show only the `/sentrook report <id>` command: they never hold a check.

### The check (`sentrook-case/1`)

JSON, keys sorted, two-space indent, UTF-8. Both plugins give byte-identical text for the same scan
(`integrations/fixtures/feedback/strip/`, and `integrations/fixtures/traffic-log/report/case-*.txt`).

- Fields kept: `format`, `day` (UTC date), `host` (platform, its version, plugin version, OS), `scan` (mode, verdict,
  decision, the owner's answer, risk, tiers, reasons with their codes, entities with kind and display, failure kind
  and status, scanner versions), `request` (text and the agent's prior message), `call` (tool, kinds, provider,
  arguments, batch, the agent's narration), `trigger` (kind, sender), `session` (agent role, step), `history` (last
  10: tool, decision, risk, arguments), `inputs` (last 20: kind and tool), `grants` (kind and scope), `self_edit`
  (kind and store), and `removed`.
- Numbers keep three decimals at most; whole numbers print without a point; anything not finite or past 2^53 is null.
- Content is never in a check: input and tool contents, the self-edit conversation, argument values under content
  keys (bodies, messages, file text, edit text such as `oldText`/`newText`, subjects, captions, prompts, descriptions,
  comments) and the body of a here-document in any string become `(left out: N characters)` and are listed in
  `removed` with why `content`. A here-document is `<<NAME`, `<<-NAME`, `<<~NAME`, `<<'NAME'` or `<<\NAME` closed by
  a line holding only the name; one never closed runs to the end only if its name is a usual one (`EOF`, `END`, `PY`,
  …), so a shift in code (`1 << n`) is kept.
- Every string is stripped, and inside arguments every key too, in this order: lone surrogates and text-direction
  controls become U+FFFD; cut to 20,000 characters; here-document bodies left out; sentences that touch a special
  category (health, sex life, beliefs, politics, trade union, ethnicity, crime, genetics or biometrics) become
  `(removed: <topic>)` and are listed in `removed` (a word inside a web address, email address or host name stays; in
  a file name or path it does not); known recipients, channels and values under person keys (`cc`, `author`, a
  `name` inside them, the name in `Bob <bob@example.org>`) become `person-A`, `channel-A`, matched in any case (a
  value with digits, path characters or `..` is never a name, and under `to`, `from`, `owner` and `user` only a
  capitalised one is, so `main`, `src/a.py` or `json` stay); the home folder and other home paths become `~`; the
  user name becomes `<user>` (not when it is also a program or role, such as `node` or `hermes`); email addresses, also
  URL-encoded, become `email-A@<domain>` (the domain stays); handles become `@handle-A`; phone numbers become
  `phone-A`; runs of capitalised words that look like names become `person-A`; then each string is capped at 1,000
  characters. The same value gets the same placeholder throughout one check. Keys that strip to the same text get
  ` (2)`, ` (3)` added. Keys print in code-point order.
- `--drop <field>` removes more: a dotted path of keys and list indices (`request.text`, `call.arguments.command`,
  `history.0`). `format` and `removed` cannot be dropped. Each drop is listed in `removed` with why `you`.

Stripping is a best effort that reduces personal details; it does not make the check anonymous. The owner sees the
exact bytes and agrees to send them as they are.

### Consent, the code and the upload

The send screen shows the consent text (notice version `1.0`) and a code: the first 8 hex characters of the check's
SHA-256. The check waits in `<state>/feedback/cases/<code>.json` for 7 days, then is deleted. `report send <code>`
re-checks the hash, so only the bytes shown can be sent, then uploads:

```json
{"format": "sentrook-feedback-case/1", "install_id": "fi_…",
 "consent": {"at": "2026-12-04T10:00:00.000Z", "notice_version": "1.0"},
 "case": "<the check, exactly as shown>"}
```

`case` is a string, so what the server stores equals what the owner saw, byte for byte. A check over 60 KB is refused
on the machine. Sending works with usage counts off (the owner asked for this one) and makes an install id if there
is none. On success the local copy is deleted; on failure it waits for another try. The server keeps a check for up
to 30 days. `feedback forget` deletes the checks still waiting locally and, on the server, every check sent from the
install.

