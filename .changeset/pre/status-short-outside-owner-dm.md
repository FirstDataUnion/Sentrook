---
"@firstdataunion/sentrook-openclaw": patch
---

`/sentrook status` shows its full text only to the owner outside a room: in their own direct message (a sender in
`commands.ownerAllowFrom`), in the Control UI, or as `openclaw sentrook status` on the machine. Anyone else, and anyone
in a group or channel room (the owner included), gets the version, the mode and whether the scanner is set up, with no
traffic-log path, scan host, held-call ids or notice chat.
