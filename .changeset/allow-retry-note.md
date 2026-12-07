---
"@firstdataunion/sentrook-openclaw": minor
---

`/sentrook-allow <id>` on a call held with no cron job or other source (it offers only `allow`, for that exact call),
such as one from a webhook or event run or a chat added with `--owner-only`, now also tells the agent in the session
the call was held in that you allowed it and it may retry it now. Before, the pass was set but the session kept
waiting until someone told the agent. On OpenClaw 2026.11.5 and newer the note starts a turn in that session; on older
OpenClaw Sentrook queues the note for the session and asks OpenClaw to wake it. When the session has ended, OpenClaw
does not take the note, the chat has started a new conversation since, or you answer with `openclaw sentrook allow`,
only the pass is set and the reply says the agent was not told. The pass itself is unchanged: the next identical call
from an unattended run with no job or source goes through once. The note names the tool and the target as the notice
did.
