---
"@firstdataunion/sentrook-openclaw": patch
---

The session, run, chat and agent references a scan sends are now hashed with a key kept only on this machine, so
they can no longer be traced back to a chat or user id by trying candidates. The agent reference is no longer sent
as the agent's own id. After the upgrade every session's reference changes once: session grants, snoozes for one
session and passes for a subagent's runs set before it, and session references copied from `/sentrook-history` or from
a held call's notice, no longer match.
Set them again where needed. Each open session also starts its scan state afresh once.
