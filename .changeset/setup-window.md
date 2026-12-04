---
"@firstdataunion/sentrook-openclaw": minor
---

Setup mode: a new install's first hour starts at its first successful scan. While it is on, a call on your own message
that Sentrook would ask about is allowed and logged instead (`snooze_scope: "setup"` in the traffic log), so the setup
conversation is not stopped by approval cards that cannot reach you yet. Blocks, enforced reviews, anyone else's
messages, cron jobs, subagents, webhooks and background saves are unchanged. It ends after the hour, with
`/sentrook-snooze off`, or as soon as setup is complete (signed in, not in observe mode, a notice target set, approval
cards reaching you). The agent's first reply to you after it starts and after it ends carries one line from Sentrook:
in your direct message what it does, until when and what is still missing; in a room only that Sentrook is connected
or that setup mode ended. `/sentrook status`, `/sentrook-snooze status` and the setup report show it. It comes once
per install; an install that has scanned before gets none, and `SENTROOK_SETUP_WINDOW=off` turns it off. The install
guide and setup skill now say that in a server channel or group your messages count as yours only when
`commands.ownerAllowFrom` names you.
