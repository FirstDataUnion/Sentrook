---
"@firstdataunion/sentrook-openclaw": patch
---

A file grant is now sent with a call that names its file relative to where the agent works: `notes/a.md` or
`../notes/a.md` read from the command's working folder or else the workspace, or `a.md` after `cd notes` in a
command. Sentrook resolves these paths now, so such a grant covers them. The install guide says so.
