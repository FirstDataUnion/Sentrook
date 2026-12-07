---
"@firstdataunion/sentrook-openclaw": patch
---

A review OpenClaw cannot ask about is held for you, not lost. OpenClaw refuses a plugin's approval prompt, before
asking anyone, in a run whose trigger is not `user` (a Control UI system agent turn, the side chat, active-memory
recall, as well as cron, heartbeat and event runs) and in a `user` run with no chat channel, provider or reviewer
device (such as `openclaw agent --local`); it then cancels the prompt, and the call was stopped with no hold and no
notice. The plugin now applies the same rule first and holds such a review, with the usual notice, whatever
`approval.scheduledIntentKinds` says. A prompt OpenClaw cancels anyway (`cancelled`, not a scan failure, a deny or a
timeout) becomes a hold with a notice too, and allowing that hold lets the same call through once without asking
again. Blocks stay blocks, and a snooze still lets the owner's own reviews through. A turn of the Control UI's system
agent was treated as one the operator could answer; it is held now as well.
