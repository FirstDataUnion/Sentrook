---
"@firstdataunion/sentrook-openclaw": patch
---

Sentrook now says when OpenClaw does not let it read the conversation
(`plugins.entries.sentrook.hooks.allowConversationAccess`). Without that setting Sentrook cannot see what you asked your
agent for, and flags more of your routine work. The gateway log at start, `openclaw sentrook status`,
`openclaw sentrook verify` (a failed `conversation access` check) and the agent's setup report give the line to run. If you
set it to `false` yourself, status and verify only report that it is off.
