# Feedback mode: what the plugins send and how

Feedback mode helps find false alarms on real installs. Both plugins build the same records from the same local
events. The scanner itself stays stateless: feedback goes to a separate endpoint on the scan host.

- **Usage counts (on by default).** Once a day the plugin sends counts of its scans and of how the owner answered
  reviews. No request text, arguments, messages, file contents, tool results, names, contact details, or any id
  other than the install id. `/sentrook feedback off` stops collection and uploads; `on` starts them again;
  `show` prints exactly what the next upload holds; `forget` deletes the local outbox and, by install id, what the
  server holds. Turning it off is free and the same for everyone.
- **A wrong check the owner chooses to send** (never automatic): `/sentrook report <id>` strips the check on the
  owner's machine, shows it exactly as it would be uploaded, and sends it only when the owner confirms.

Feedback never changes the scanner's behaviour automatically. Owner answers are friction data, not safety labels.

## Local state

`<state dir>/feedback/` (folder 0700, files 0600, written under a file lock):

- `install.json`: `{"install_id": "fi_<32 hex>" | null, "off": bool, "last_attempt": ISO | null,
  "last_profile": ISO | null, "forget": ["fi_…"]}`. The install id is random, created at the first upload, and
  separate from the key that hashes session ids. `forget` lists ids whose server records still have to be deleted;
  they are retried a day later, also with feedback off (off stops counts, never a delete).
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

- `setup`: `opened` (setup screen shown), `proposed_agent` (items the agent proposed), `proposed_sentrook` (items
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
`trusted` (`chats`, `users` counts), and `mcp_servers` / `skills` as `{name: count}` **only for names in the bundled
public catalog** (`feedback-catalog.json`: the MCP registry, the Hermes skills hub, ClawHub); every other name is
counted under `custom` and never sent. Grant patterns, binding targets and trusted chat or user ids are never sent.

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
- `POST /feedback/v1/cases` → 201: one check the owner chose to send (see `/sentrook report`).

Bodies are canonical JSON: keys sorted at every level, no spaces, rows sorted by their canonical text, UTF-8. Both
plugins produce byte-identical bodies from the same events (`integrations/fixtures/feedback/`).
