---
"@firstdataunion/sentrook-openclaw": patch
---

A part of a call nested more than 32 levels deep was sent as it was, secrets included. It now gets the same secret
rules as the rest of the call, and a part nested more than 132 levels deep (or one that refers to itself) is replaced
by `[sentrook: nested too deep to send]`.
