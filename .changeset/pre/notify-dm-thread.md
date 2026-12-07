---
"@firstdataunion/sentrook-openclaw": patch
---

`/sentrook-notify here` now works from a thread or topic inside your direct chat with the agent (a Telegram DM topic,
a Slack DM thread). It used to refuse with "not in a group or channel", because any thread counted as a group. Notices
then go to that thread, as they already did when OpenClaw passed the thread only with the message. A thread in a group
or channel is still refused.
