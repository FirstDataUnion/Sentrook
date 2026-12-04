---
"@firstdataunion/sentrook-openclaw": patch
---

Reading a call no longer slows down on long runs of one character. The patterns that took time growing with the
square of such a run now take linear time: trailing slashes, dots, `=` and `*`, blanks around a stored time, blank
lines before a patch's file headers, a session key with a line break after its thread or room, a number given as
text, a key name ending in `_span…`-style parts, backslash runs in a private key, and blanks after the connector word
in a code or PIN phrase ("my pin for the door: …"). The results are the same, with two exceptions. A thread or room in
a session key is now read even when a line break follows it. A connector word followed by blanks alone ("my pin to   :
4821") is no longer read as a phrase.
