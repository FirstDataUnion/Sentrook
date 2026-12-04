---
"@firstdataunion/sentrook-openclaw": minor
---

A call held on an unattended run because of a floor (a rule that sets a minimum risk, such as for sensitive data sent
off the machine) can now be allowed: `/sentrook-allow <id>` once, or `/sentrook-allow <id> always` where the notice
offers it, like any other held call. Before, a floor left only `/sentrook-deny`, so a floor raised by mistake had no
way through. The floor still raises the score, so the call is still held, and `/sentrook-why <id>` names it. A later
call that picks up a floor the held call did not have is held again, and a call Sentrook enforces still offers no
allow. **Always** on an MCP tool call still never covers a call with a floor. Needs the current scan service, which
now offers a pass for such calls.
