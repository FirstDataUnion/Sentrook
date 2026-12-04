---
"@firstdataunion/sentrook-openclaw": patch
---

When your agent follows instructions from a file in a folder you write (an `AGENTS.md`, a job note), the setup skill
now has it propose a trusted folder for that folder rather than a file read grant on the file, which did not stop
reading it counting as outside content. If the agent still proposes a file grant on such a file, the proposal tool
adds it and tells the agent a folder item is what it wants; you decide.
