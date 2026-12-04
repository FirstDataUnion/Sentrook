---
"@firstdataunion/sentrook-openclaw": patch
---

A Telegram bot token inside the Bot API link (`https://api.telegram.org/bot<token>/sendMessage`, the way the API
is called) is now redacted. The token's digits come straight after `bot`, so the rule for a Telegram token never
matched there and the token was sent; on its own it was already redacted. The host, `/bot` and the method are kept,
so the scanner still sees where the call goes. A token that ends in `-`, or comes straight after an escaped newline
in a JSON-encoded tool result, is now redacted too.
