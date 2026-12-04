---
"@firstdataunion/sentrook-openclaw": patch
---

A password or token that starts with a few digits and a symbol is now redacted whole. After a key, up to five digits
followed by anything but a letter, a digit or `&`, `,` or `;` were read as a port and the value was sent raw
(`password=12|<rest>`, `password=12$<rest>`, `token: 99#<rest>`). Digits are now read as a port or a count only when
they end the value: before a space, a quote, `/` or the end, maybe after trailing punctuation (`host.token:8443/`,
`password=1234`, as before). Digits with more of the value after them, after any symbol, are part of it.
