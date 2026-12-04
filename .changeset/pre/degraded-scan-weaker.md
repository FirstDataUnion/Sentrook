---
"@firstdataunion/sentrook-openclaw": patch
---

A scan that ran without some of its checks (the scanner reports it as degraded: one of its checks failed or timed
out, a lookup fell back, content was dropped or the session state was lost) now says so. The approval prompt and the
block message add "Ran without some checks, so protection was weaker for this call.", `/sentrook-why` shows the same
line, and `/sentrook-history` marks the scan's risk with `*` and explains the mark under the table. An allowed call is
not interrupted for it.
