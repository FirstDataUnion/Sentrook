---
"@firstdataunion/sentrook-openclaw": minor
---

Setup mode: a new install's first hour starts at its first successful scan in enforce mode. While it is on, a call on
your own message that Sentrook would ask about is allowed and logged instead (`snooze_scope: "setup"` in the traffic
log, "allowed (setup mode)" in `/sentrook-history` and the dashboard), so the setup conversation is not stopped by
approval cards that cannot reach you yet. Blocks, enforced reviews, changes to Sentrook itself, actions you were already
asked about with a snooze's warning, anyone else's messages, email, SMS, IRC and ntfy, cron jobs, subagents,
heartbeats, webhooks and background saves are unchanged. It ends after the hour, with `/sentrook-snooze off`, or as
soon as setup is complete (signed in, not in observe mode, a notice target set, approval cards known to reach you in
every chat app that is on). The agent's replies to you carry one line from Sentrook when it starts and when it ends:
in your direct message what it does, until when and what is still missing; in a room only that Sentrook is connected
or that setup mode ended, with the details following in your direct message. `/sentrook status`,
`/sentrook-snooze status` and the setup report show it. It comes once per install; an install used before (earlier
scans, grants, an Always answer, the setup screen applied or a notice target) gets none, observe mode waits for the
first scan in enforce mode, and `SENTROOK_SETUP_WINDOW=off` turns it off. The install guide and setup skill now say
that in a server channel or group your messages count as yours only when `commands.ownerAllowFrom` names you.
