---
"@firstdataunion/sentrook-openclaw": patch
---

Setup is now remembered across chats. Once you set items from `/sentrook-setup`, Sentrook records when, and
`/sentrook status` and `openclaw sentrook status` say `setup: done` (the agent's setup report says so too). The
`sentrook-setup` skill and the agent's rules have the agent check `openclaw sentrook status` before saying Sentrook
still needs setting up, so setting up in a direct message and then talking to the agent in another channel no longer
brings setup up again. Ask the agent when you want to go through setup again.
