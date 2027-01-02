---
"@firstdataunion/sentrook-openclaw": patch
---

A held call scanned without some checks can now be let through once with `/sentrook allow <id>`. Before, such a hold
offered only `deny`, and every run of a script already on disk was one, so a scheduled job that runs a script could not
be let through. `allow <id> always` is still not offered for these calls.
