---
"@firstdataunion/sentrook-openclaw": minor
---

A memory save a cron job makes to keep track of its last run is no longer held when the scanner finds nothing in it a
later session could act on: no command, link, address or other destination, secret or permission change, nothing but
the write into memory for the rules, and no instruction from what the job read, loosened rule or claim about you for
its check of the save. The save runs and you get a notice saying so, at most once per job every 6 hours;
`/sentrook-history` shows it as `allowed (let through)`. Your `/sentrook-deny` for the job still refuses it, and any
other review is held as before. Needs the current scan service.
