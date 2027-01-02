---
"@firstdataunion/sentrook-openclaw": minor
---

Every grant now lasts until you revoke it and covers every chat, cron job and subagent. Before, `/sentrook grant`
covered only the chat it was typed in unless you added `--persistent`, and a grant set by **Allow always**, a suggested
command or `/sentrook setup` ended after 30 days. `--expires` still sets an end date, and an end date your agent proposes
in setup still applies. `--session` and `--scope session` on a grant are now refused, and nothing is set;
`--persistent` still works and changes nothing. Grants you already set keep their scope and end date: run
`/sentrook grants` to see which cover one session only or are about to end, and set those again to make them last.
`/sentrook setup` now lists an item whose only grant has an end date, and applying it moves that end date.
**Allow always** on an MCP tool with no grant to set still lasts 30 days.
