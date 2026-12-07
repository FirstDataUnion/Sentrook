---
"@firstdataunion/sentrook-openclaw": minor
---

`/sentrook-report <id|last>` now sends Sentrook a scan it got wrong, from inside the plugin. It strips the check on
this machine (names, email addresses, handles, phone numbers, home paths and your user name become placeholders;
message bodies, file and tool content are left out; sentences about health, beliefs and other special categories are
removed), shows it exactly as it would be sent with the consent text, and sends nothing until you run
`/sentrook-report send <code>`. `--drop <field>` removes more. The check waits on this machine for 7 days; FIDU keeps
a sent check for up to 30 days, and `/sentrook-feedback forget` deletes it sooner. `--full`, `--github`, `--save` and
the email route are gone, and the dashboard's report button shows only the command.
