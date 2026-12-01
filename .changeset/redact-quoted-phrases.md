---
"@firstdataunion/sentrook-openclaw": patch
---

A quoted password or passphrase with spaces in it is now redacted whole. After a key (`password='<several words>'`,
`PASSWORD="<words>"`, `WIFI_PASSWORD_VALUE='<phrase>'`, YAML `passphrase: "<phrase>"`) a quoted value used to stop at
its first space, and its first word was then too short to count, so the whole phrase was sent. A quoted value now runs
to its matching quote, spaces included (up to 200 characters; in double quotes it still stops before `$(`). A value in
angle brackets after a key (`api_key: "<value>"`) keeps its brackets and its inside is redacted, unless it reads as a
placeholder: plain words, maybe with a short number (`"<your-password>"`, `"<api key here>"`, `"<your_api_key_1>"`), or a token cut short (`"<sk-live-...>"`).
