---
"@firstdataunion/sentrook-openclaw": patch
---

The notice for a scan failure on an unattended run now names the run as a held-call notice does, as on Hermes: a
heartbeat by its agent, a subagent by its parent session, and a subagent of a cron run as that cron job. A subagent of
a cron run is now also quieted with its job, so an outage sends one notice per job, its subagents included.
