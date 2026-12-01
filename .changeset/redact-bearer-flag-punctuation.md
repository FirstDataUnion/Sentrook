---
"@firstdataunion/sentrook-openclaw": patch
---

One password or token now gets one placeholder whichever rule found it, and the punctuation after it stays in the
text. A Bearer token or an unquoted command-line flag value took the punctuation that followed it into its
placeholder: `Authorization: Bearer <token>.` and `the bearer is <token>.` gave two different placeholders for one
token, and `--password <value>!`, `mysql -p<value>.` and `sshpass -p <value>.` dropped the `!` or `.`. A Bearer
token or a bare flag value now ends before trailing `.`, `:`, `!`, `?`, `)` or `]`, as a key's value and a value in a
sentence already did; a quoted flag value (`--token "<value>!"`) keeps all of it, and so does a word that
only the punctuation makes a password (`mysql -pchangeme!`). The secret itself was always
replaced, and still is: a Bearer token counts on the same 20 characters after `bearer` as before.
