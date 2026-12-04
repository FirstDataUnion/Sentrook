---
"@firstdataunion/sentrook-openclaw": patch
---

After `openclaw sentrook login` the plugin now also says that usage statistics are on, that `/sentrook-feedback off`
turns them off, and that `/sentrook-feedback show` and `/sentrook-feedback forget` show and delete what is waiting. The
README's disclosure and the install guide's "What is sent" no longer say that only the scans are sent: they describe
feedback mode, and sending a wrong check with `/sentrook-report <id>`.
