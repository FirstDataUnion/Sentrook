---
"@firstdataunion/sentrook-openclaw": patch
---

Grant and binding replies now show patterns as you typed them on chat apps that render replies as Markdown, such as
Telegram. `/sentrook-grant`, `/sentrook-revoke`, `/sentrook-grants`, `/sentrook-bind` and the refusals for a too-broad
destination or provider, or a credential pattern put each pattern (and the example patterns) in a code span, and `/sentrook-why`
on a held call shows its suggested grant and the command to set it the same way. Before, two `*` in one
reply turned the text between them into italics, so `*.com` and its examples lost their stars.
