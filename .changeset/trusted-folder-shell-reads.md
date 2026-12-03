---
"@firstdataunion/sentrook-openclaw": minor
---

A trusted folder now also covers an `exec` command that only reads one of its files and succeeds (`cat F`, `head F`,
`tail F`, `sed -n '1,60p' F`, optionally after `cd <folder> &&`), when the output is that file's unchanged text. A
command that does anything else as well is read as outside content, as before. And when a scan finds orders in an
instruction file the agent read (`AGENTS.md`, `CLAUDE.md`, `.cursorrules` and the like) and no folder grant covers it,
`/sentrook-status` names the file's folder and the command to trust it, for two weeks, and `/sentrook-why <held call
id>` does too for a call held in that chat. It is a suggestion only: nothing is set until you run the command.
