# @firstdataunion/sentrook-openclaw

## 0.4.1

### Patch Changes

- 2da7989: Sentrook now says when OpenClaw does not let it read the conversation
  (`plugins.entries.sentrook.hooks.allowConversationAccess`). Without that setting Sentrook cannot see what you asked your
  agent for, and flags more of your routine work. The gateway log at start, `openclaw sentrook status`,
  `openclaw sentrook verify` (a failed `conversation access` check) and the agent's setup report give the line to run. If you
  set it to `false` yourself, status and verify only report that it is off.

## 0.4.0

### Minor Changes

- 479932a: Usage statistics are now off until you turn them on with `/sentrook feedback on`. Nothing is counted, looked up or
  sent before that, the weekly install profile included. This applies to existing installs too: if you had them on, run
  `/sentrook feedback on` again to keep sending them. After `openclaw sentrook login` or
  `/sentrook login`, a line asks whether you would turn them on and gives the command; it is not shown once they are on.

## 0.3.0

### Minor Changes

- 6565816: Every Sentrook command is now typed as `/sentrook <command>`, the same on every channel and on Hermes:
  `/sentrook notify here`, `/sentrook setup apply <code>`, `/sentrook trust-chat add <chat>`. The separate
  `/sentrook-<command>` commands are gone. Telegram ends a command at its first `-`, so `/sentrook-notify here` never
  reached the plugin there; `/sentrook notify here` works on Telegram and everywhere else, and a Telegram
  `/sentrook-notify here` or `/sentrook_notify here` still reaches `notify`.
  
  `/sentrook` is now owner only, `status` and `help` included: OpenClaw tells a plugin's command who the owner is only
  when the command requires the owner's gateway scope. Anyone else gets OpenClaw's own refusal. In a group or channel,
  the owner's `/sentrook status` still gives the short form and the other commands are still refused there.
  
  `/sentrook help` is rewritten in plain words and grouped by task (getting set up, held calls, what Sentrook did,
  allowing routine work, people and chats you know), with a link to the page that lists every option. A word
  `/sentrook` does not know now answers "Command not recognised. Please try /sentrook help for a list of commands."
  instead of the whole list.
  
  `/sentrook setup apply` now starts its reply with a plain line saying whether it worked, such as "✅ Done: Sentrook
  set 3 items from your setup list and will stop asking you about the work they cover.", or what was only partly done
  or not set.
  
  When OpenClaw has a chat app on but `commands.ownerAllowFrom` names no owner there, OpenClaw refuses every
  `/sentrook` command in that app. The plugin now says so, with the line to run: in the gateway log at start,
  `openclaw sentrook verify` (a failed `chat owner` check), `openclaw sentrook status`, the agent's setup report and the
  agent's rules. The quick start has a new "Set yourself as the owner" section.

## 0.2.0

### Minor Changes

- The first public release of the Sentrook plugin for OpenClaw. Sentrook checks each action the agent is about to
  take with the hosted Sentrook scan service, lets it run, asks you first, or blocks it, and holds a review from
  an unattended run until you answer. It needs a free FIDU account.
- Versions start again at 0.2.0, and from here each release has a plain version number with no pre-release
  tag. Sentrook is still a public beta; a 0.x version says the same. Earlier development builds were numbered
  `2.0.0-beta.N` and were not published; the 1.x versions were an earlier, different plugin.
  If you have an earlier build installed, uninstall it and install this one: https://firstdataunion.org/sentrook/docs/openclaw/quick-start/

