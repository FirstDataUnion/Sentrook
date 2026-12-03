---
"@firstdataunion/sentrook-openclaw": patch
---

A run's calls now keep the run's own turn number when another run (a heartbeat, a cron job, a subagent's announce)
starts in the same session meanwhile; before, every later call took the latest run count. The scanner reads turns to
tell a retry the owner asked for again in a later message from a retry in the same turn, which it still blocks. SMS,
IRC and ntfy turns now reach the scanner as such rather than as `other`, so it can tell a channel anyone can send as
from a chat, as it already did for email.
