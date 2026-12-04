---
"@firstdataunion/sentrook-openclaw": minor
---

Sign in from a chat: send `/sentrook-login` to the agent in a direct message (or in the Control UI) when you have no
terminal on the gateway machine. The reply gives the same link and code as `openclaw sentrook login`; once you approve,
Sentrook saves the credentials to `~/.openclaw/.env` and uses them at once, with no gateway restart, and says in the
same chat that it is connected. `/sentrook-login cancel` stops a sign-in that is waiting; one waits at a time, and a
code that expires saves nothing. Only the owner can use it, and it is refused in a group or channel room, so the link
never reaches a room. It is a chat command only: the command line keeps `openclaw sentrook login`. A cancel that arrives while the identity service is
already handing the credentials over keeps them (the earlier ones are replaced by then) and says so. `/sentrook status`
shows a sign-in that is waiting and, for a day, how the last one ended when it did not connect.

When the identity service names the FIDU account that approved a sign-in (masked, such as `m…@example.com`), both ways
of signing in show it ("Connected … to the FIDU account …") and `/sentrook status` names it on its credentials line
while those credentials are the ones in use.
The not-signed-in card, the agent's block reason and status now name `/sentrook-login` in a direct message as well as
`openclaw sentrook login`.
