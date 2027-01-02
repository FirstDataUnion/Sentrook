# sentrook (Hermes plugin)

Each release has an entry here, newest first, under a `## <version>` heading that matches `version` in
`plugin.yaml`. The release workflow refuses to run without one, and the catalog pull request quotes the entries
since the version the catalog pins.

## Unreleased

- New `script` grant: trust one script of yours and the arguments it runs with, so a scheduled job that runs it is not
  held each time: `/sentrook grant script ~/tools/report.py --args "--check"`. A `*` stands for any arguments and has to
  be confirmed. The grant stops when a file in the script's folder changes, or the shell or the `python` that runs it
  does, and `/sentrook why` says so. It needs a scanner that knows it: the hosted one does, and with an older one of
  your own such a call is judged as before.
- Every grant now lasts until you revoke it and covers every chat, cron job and subagent. Before, `/sentrook grant`
  covered only the chat it was typed in unless you added `--persistent`, and a grant set by **Always**, a suggested
  command or `/sentrook setup` ended after 30 days. `--expires` still sets an end date, and an end date your agent
  proposes in setup still applies. `--session` and `--scope session` on a grant are now refused, and nothing is set;
  `--persistent` still works and changes nothing. Grants you already set keep their scope and end date: run
  `/sentrook grants` to see which cover one session only or are about to end, and set those again to make them last.
  `/sentrook setup` now lists an item whose only grant has an end date, and applying it moves that end date.
  **Session** on an approval prompt still covers that chat only, and **Always** on an MCP tool with no grant to set
  still lasts 30 days.

## 0.3.0

- Usage statistics are now off until you turn them on with `/sentrook feedback on`. Nothing is counted, looked up or
  sent before that, the weekly install profile included. This applies to existing installs too: if you had them on,
  run `/sentrook feedback on` again to keep sending them. After `hermes sentrook login` or `/sentrook login`, a line
  asks whether you would turn them on and gives the command; it is not shown once they are on.
- Each Hermes profile keeps its own Sentrook files. When one Hermes serves several profiles, a profile's grants, held
  calls, logs and keys now live in that profile's home, and a grant made in one profile no longer applies in another.
- A background save Sentrook holds is now held and not saved. Sentrook no longer puts it in Hermes's pending list,
  and never changes or deletes anything there. To keep a held save, ask the agent for it in a chat. A change to memory
  entries on a verified Hermes is still left to Hermes's own approval list, as before.

## 0.2.1

- `/sentrook help` is rewritten in plain words and grouped by task: getting set up, calls held while nobody was
  watching, what Sentrook did, allowing routine work, and people and chats you know. It ends with a link to the
  commands page, which lists every option.
- A word `/sentrook` does not know now answers "Command not recognised. Please try /sentrook help for a list of
  commands." instead of the whole list.
- `/sentrook setup apply` now starts its reply with a plain line saying whether it worked, such as "✅ Done: Sentrook
  set 3 items from your setup list and will stop asking you about the work they cover.", or what was only partly
  done or not set.

## 0.2.0

- The first public release of the Sentrook plugin for Hermes. Sentrook checks each action the bot is about to
  take with the hosted Sentrook scan service, lets it run, asks you first, or blocks it, and holds a review from
  an unattended run until you answer. It needs a free FIDU account.
- Versions start again at 0.2.0, and from here each release has a plain version number with no pre-release
  tag. Sentrook is still a public beta; a 0.x version says the same. Earlier development builds were numbered
  `2.0.0-beta.N` and were not published to the catalog.
  If you have an earlier build installed, uninstall it and install this one: https://firstdataunion.org/sentrook/docs/hermes/quick-start/

