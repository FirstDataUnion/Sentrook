---
"@firstdataunion/sentrook-openclaw": minor
---

The scan service now has a free daily limit on checks with the AI model (currently 300 scans a day per FIDU account,
reset at 00:00 UTC). Beyond it, scans use Sentrook's rules only and nothing is sent to OpenRouter or TypeSafe. You get
one notice that day where notices go, saying so; `/sentrook-why` adds "AI model: off, the free daily limit of 300
checks is used up (resets 00:00 UTC)" to such a scan; and `/sentrook status` shows the day's count, for example
"AI checks today: 120 of 300 (resets 00:00 UTC)". The plugin keeps only that count and time, in
`~/.openclaw/sentrook/free-limit.json`. Calls are still scanned and decided as before. Needs the current scan service.
