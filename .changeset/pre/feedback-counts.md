---
"@firstdataunion/sentrook-openclaw": minor
---

Feedback mode, on by default: once a day the plugin sends usage counts to the Sentrook service, so false alarms on
real installs can be found. Each count is a fixed field (which check fired, its category and risk band, how you
answered and how long it took, setup-screen counts, scan errors and latency) with a number. No request text,
arguments, messages, file content, chat or user ids, grant patterns or names are sent. Once a week the installed MCP
servers and skills are counted; one is named only when the Sentrook service says it is public and widely used, asked by a
short hash prefix and never by name, and counted as `(public)` or `(custom)` otherwise.
`/sentrook-feedback show` prints the next upload exactly as it will be sent, `/sentrook-feedback off` stops counting
and sending, and `/sentrook-feedback forget` deletes the local counts and what the server holds for this install.
Counting works with the traffic log off. `/sentrook status` has a feedback line.
