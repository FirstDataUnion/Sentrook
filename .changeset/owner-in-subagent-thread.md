---
"@firstdataunion/sentrook-openclaw": patch
---

A message in a conversation bound to a subagent is asked about again. `sessions_spawn` with `thread: true` can bind
the chat it was called from to the subagent's session, and later messages there run under the subagent's session key,
so the plugin took them for the subagent's own run and held their reviews. A turn in a subagent's session that carries
a person's sender id, and no sign that another session or the host wrote it, is now a chat message: the owner is asked
as in any other chat, and someone else's message follows the usual sender rules. The turn is read as being in the chat
whose session started the subagent (as OpenClaw reported the spawn), so group-room and trusted-chat rules apply there.
The subagent's own run, which carries no sender id, is still held.
