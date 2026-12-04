---
"@firstdataunion/sentrook-openclaw": patch
---

When you ask the agent to "assign it to me" or "email me" and it fills in your own name or address, the scanner no
longer reads that as someone your request never named. Each scan now says who you are, as salted SHA-256 hashes, never
the values: on your own messages, your id on that channel and the display name and username OpenClaw has for you; on
every scan, the addresses you set with the new `/sentrook-me add <address> --confirm` (your email, or an account on
another service). `/sentrook-me` shows what is sent and `/sentrook-me remove <address>` stops one. The scanner only
compares the hashes with the call's own arguments, so a look-alike address or another person is still judged as
before. The setup skill mentions it during setup, as optional.
