# Privacy and data

To check an action, Sentrook has to see it. This page says what leaves your machine, who handles it, what is kept,
and how to turn each part down or off.

Sentrook is run by First International Data Union Ltd (FIDU), a UK not-for-profit. The
[privacy policy](https://firstdataunion.org/sentrook/privacy/) is the legal document; this page is the practical
summary. Commands are shown as `/sentrook …`; on OpenClaw they are written `/sentrook-…`.

## At a glance

| What | Where it goes | How long it is kept |
| --- | --- | --- |
| Each check: the action and its context, with recognised secrets replaced | FIDU's scan service. Most checks also go to an AI model through OpenRouter and TypeSafe | Not stored by the scan service |
| Metadata about each request: time, kind, result, a shortened IP address | FIDU's server logs | Up to 60 days |
| A redacted copy of each check and its verdict | A file on your machine | 30 days |
| Daily usage statistics, without message or file content, only if you turn them on | FIDU's feedback store | 13 months. You can turn them off again |
| A check you report as wrong | FIDU's review queue, only when you confirm | Up to 30 days |

## What is sent with each check

- **Your request and the action.** Your request to the agent, the action about to run with its details, any other
  actions in the same batch, and what the agent wrote just before. When your message is short, such as "yes", the
  agent's last message goes too (up to 2,000 characters), so the check can see what you agreed to.
- **What the agent has read.** New tool results and file contents since the last check, up to 256 KB each.
- **Recent history.** Your session's last 20 actions, with each one's score and how it was decided.
- **How the run started.** The kind of trigger (your message, a scheduled job, a sub-agent), the chat app, and
  whether the sender is you, someone you trust or someone else. No names or IDs.
- **Where the tool comes from.** For an MCP tool: the server's name and its remote host or package, or a hash of
  the local command.
- **Facts about your machine.** Operating system, home and workspace folder paths, and the versions and approval
  settings of the plugin and your agent host. Folder paths can identify you.
- **References.** Session, run and agent IDs, each hashed with a key that never leaves your machine, and a signed
  token the scan service uses to carry its own state from one check to the next.
- **Your grants.** Only the grants and bindings that could apply to this action.
- **Who "me" is.** So that "email me" is not read as naming a stranger, your ID and names on that chat app
  go with your own messages, and any addresses you add with `/sentrook me add` go with every check. Each is sent as a
  salted hash, never the value itself.
- **Background saves.** When your agent saves skills or memory in the background: recent messages, the agent's
  replies and excerpts of tool results.
- **On Hermes, in a group chat:** recent messages from other people there, with their display names and quoted
  replies.

The size limits and the history length are settings. The settings page for [Hermes](hermes/settings.md) or
[OpenClaw](openclaw/settings.md) lists them, and its "A scan, end to end" section gives every field.

On OpenClaw, your request and the agent's last message are sent only if you turned on `allowConversationAccess`,
as the quick start asks.

## What is removed first, and what is not

Before anything leaves your machine, the plugin replaces the secrets it recognises with placeholders: API keys,
tokens, passwords, private keys, one-time codes, PINs, passport numbers and webhook addresses. It looks through
every part of the action, however deeply nested.

- **It can miss some.** It works by recognising patterns, so a secret in an unusual format can get through.
- **Recipients, hosts and email addresses are kept.** They are what the check judges.
- **Other personal data is sent as it is,** including other people's. The plugin does not look for or filter
  sensitive information such as health details.

So do not use Sentrook with information you are not allowed to share with FIDU and the companies below.

## Who handles it

| Who | What they do | Where |
| --- | --- | --- |
| FIDU's scan service | Receives each check, applies the rules, calls the AI model and returns the verdict | Hetzner, Helsinki, Finland |
| OpenRouter | Passes the check to the AI model. FIDU's account allows only zero-data-retention routes | United States |
| TypeSafe | Runs the AI model that judges the action. Its terms say it does not train on what it receives | United States |
| FIDU's reputation service | Looks up public hosts and mail domains named in the action. It never receives a full email address and keeps no record of lookups | Hetzner, Helsinki, Finland |

OpenRouter screens requests for child sexual abuse material and may keep content it flags, so "zero retention" is
not absolute. The [full list of companies](https://firstdataunion.org/sentrook/subprocessors/) has the detail.

**The free daily limit changes this.** Each FIDU account has 300 checks a day with the AI model. Beyond that, until
midnight UTC, checks use Sentrook's rules only and nothing is sent to OpenRouter or TypeSafe. FIDU's scan service
still receives each check.

## Other connections

- **Signing in.** The plugin signs in at FIDU's identity service (`identity.firstdataunion.org`) and exchanges its
  scan credentials there for short-lived tokens. Signing in sends a device name, by default your host name, and a
  random device ID.
- **A health check.** `verify` asks the scan service whether it is up. This carries nothing about you.
- **A folder you follow.** A folder grant set with `--follow` asks that repository's own Git server for its latest
  revision, at most every 5 minutes.

The plugin makes no other connections.

## What is kept

**On FIDU's servers**

- The scan service does not store the content of checks.
- Its logs hold metadata only: the time, the kind of request, its result and your IP address with the last part
  removed. They are deleted after 60 days, and server backups can hold them for 7 days more.
- Your FIDU account, including the record that you accepted the terms, is covered by the privacy policy.

**On your machine**, in the plugin's own folder:

| What | Kept for |
| --- | --- |
| The traffic log: each check and its verdict, with secrets replaced. Readable only by your user, never uploaded | 30 days |
| Copies of recent conversations (for background saves) and session state | 7 days |
| Grants | Until you revoke them, or until their end date if they have one, then deleted |
| "Always" answers on tools from an MCP server | 30 days, then deleted |
| A report you have prepared but not sent | 7 days |

## Usage statistics

Usage statistics are off until you turn them on with `/sentrook feedback on`. Nothing is counted or sent before
that. Once they are on, the plugin sends counts once a day:

- checks and reviews, by reason, kind of action and decision;
- how you answered reviews and how long you took;
- setup steps, errors and timings.

Once a week it adds a profile of the install: versions, operating system, mode, the chat apps connected, and how
many jobs, grants and trusted contacts you have.

The statistics hold **no** request text, action details, messages, file contents, names or contact details. Each
upload carries a random install ID and is sent with your sign-in, so it is linked to your FIDU account.

**Skill and MCP server names.** A name is sent only if it is public and widely used. To find out, the plugin sends
the first few characters of a hash of each name, which many public names share, and FIDU's server keeps no record
of the question. Every other name is counted as "(public)" or "(custom)".

People at FIDU read these statistics to find where Sentrook asks or blocks wrongly. They do not change how
Sentrook treats your agent, and they are not used to train AI models.

| To | Send |
| --- | --- |
| Start counting and sending | `/sentrook feedback on` |
| See the next upload, exactly as it will be sent | `/sentrook feedback show` |
| Stop counting and sending | `/sentrook feedback off` |
| Delete the counts on your machine and everything FIDU holds for this install | `/sentrook feedback forget` |

## A check you report

When a check got it wrong, `/sentrook report` lets you send it to FIDU. Nothing is sent until you confirm.

1. The plugin strips the check on your machine. People's names and the first part of each email address become
   placeholders, and your home folder and user name are replaced in paths. Tool results, file contents and
   messages the agent received are left out. Your request and the agent's own words stay, without sentences that
   look sensitive. Domains and hosts are kept, because the verdict depends on them. This is best effort.
2. It shows you the result exactly as it will be sent. You can remove more.
3. You confirm with the code on the screen. Until then the report waits on your machine, for up to 7 days.

The report is sent with your install ID and the time you agreed.

A person at FIDU reads it, deletes anything personal that was missed, and fixes the problem. The report is deleted
within 30 days. It may become a test case, but only once nothing in it identifies a person.

When reports from at least five installs point to the same harmful host, and a person at FIDU has reviewed it, the
host may be added to the reputation library every install uses. Only domains and public hosts are shared, never who
reported them.

## Other people's data

Your agent's traffic can hold other people's names, addresses and messages, for example in an email it reads.
Sentrook uses them only to check the action and does not keep them. If you are one of those people, the privacy
policy explains your rights and how to reach FIDU.

## Turning things down or off

| To | Do this |
| --- | --- |
| Stop usage statistics | `/sentrook feedback off` |
| Stop sending an address as "me" | `/sentrook me remove <address>` |
| Send less history or smaller inputs | Lower `history_limit` or `input_cap_bytes` (`historyLimit`, `inputCapBytes` on OpenClaw) |
| Stop sending conversation with background saves, and delete the kept copies | Set `skill_review` (`skillReview`) to `review` |
| Keep no traffic log | Set `traffic_log.enabled` (`trafficLog.enabled`) to `false`. History, the dashboard and reports then have nothing to show |
| Stop sending anything | Disable or uninstall the plugin |
| Withdraw consent | In your FIDU account settings, under Sentrook. Checks stop, so in enforce mode actions wait for your answer, or are blocked where nobody can answer, until you sign in again, switch to observe mode or uninstall |

Observe mode does not reduce what is sent: every action is still checked, and Sentrook just never asks or blocks.

Uninstalling leaves the plugin's folder and your scan credentials on your machine. The settings page says how to
remove them.

## Questions and requests

Email [privacy@firstdataunion.org](mailto:privacy@firstdataunion.org) to see, correct or delete what FIDU holds
about you, or to complain. The [privacy policy](https://firstdataunion.org/sentrook/privacy/) lists your rights and
every retention period, and the [terms](https://firstdataunion.org/sentrook/terms/) cover use of the service.
