---
"@firstdataunion/sentrook-openclaw": minor
---

Every Sentrook command is now typed as `/sentrook <command>`, the same on every channel and on Hermes:
`/sentrook notify here`, `/sentrook setup apply <code>`, `/sentrook trust-chat add <chat>`. The separate
`/sentrook-<command>` commands are gone. Telegram ends a command at its first `-`, so `/sentrook-notify here` never
reached the plugin there; `/sentrook notify here` works on Telegram and everywhere else, and a Telegram
`/sentrook-notify here` or `/sentrook_notify here` still reaches `notify`.

`/sentrook` is now owner only, `status` and `help` included: OpenClaw tells a plugin's command who the owner is only
when the command requires the owner's gateway scope. Anyone else gets OpenClaw's own refusal. In a group or channel,
the owner's `/sentrook status` still gives the short form and the other commands are still refused there.

`/sentrook help` is rewritten in plain words and grouped by task (getting set up, held calls, what Sentrook did,
allowing routine work, people and chats you know), with a link to the page that lists every option. A word
`/sentrook` does not know now answers "Command not recognised. Please try /sentrook help for a list of commands."
instead of the whole list.

`/sentrook setup apply` now starts its reply with a plain line saying whether it worked, such as "✅ Done: Sentrook
set 3 items from your setup list and will stop asking you about the work they cover.", or what was only partly done
or not set.

When OpenClaw has a chat app on but `commands.ownerAllowFrom` names no owner there, OpenClaw refuses every
`/sentrook` command in that app. The plugin now says so, with the line to run: in the gateway log at start,
`openclaw sentrook verify` (a failed `chat owner` check), `openclaw sentrook status`, the agent's setup report and the
agent's rules. The quick start has a new "Set yourself as the owner" section.
