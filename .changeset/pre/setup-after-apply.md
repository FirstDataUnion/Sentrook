---
"@firstdataunion/sentrook-openclaw": patch
---

After you apply setup, the agent no longer has to guess what was set. The setup report now says what your last
`/sentrook-setup apply` set, by kind ("set 3 (2 destinations, 1 folder); already set 1; not set 0"), and whether a
setup screen is still waiting to be applied, or its code was used. The setup skill has the agent read that report
after you apply, tell you only what it shows, never ask you to apply the same screen again, and give each command
once, exactly as written, with the code where one is needed.
