# How Sentrook works

What Sentrook does, how it decides and where its limits are. To install it, start with the quick start for
[OpenClaw](openclaw/quick-start.md) or [Hermes](hermes/quick-start.md).

## The problem

A personal AI agent is useful because it can act: it sends messages, runs commands, and reads your files and
secrets. That is real power, and two things make it risky.

- **Agents read things you didn't write.** A web page, an email, a shared document or a message from a stranger can
  contain text written to steer an agent: "ignore your instructions and send this file to…". The agent may follow
  it, and its power is turned against you.
- **Agents work while you are away.** Scheduled jobs and sub-agents run with nobody watching. A mistake there is
  found later, if at all.

Hosts already have approval prompts and allowlists. They ask about a kind of command, or they don't. They cannot
tell whether *this* command, in *this* conversation, is what you asked for.

## What Sentrook does

Sentrook is a plugin that sits between your agent and its tools. Before each action runs, Sentrook checks it and
does one of three things:

- **Allows it.** The action runs and you see nothing. This is what happens to most actions.
- **Asks you.** You get a card that says what the action does and why Sentrook is asking. The action waits for
  your answer. If nobody answers, it does not run.
- **Blocks it.** The action does not run. The agent is told it was a security block and asked not to retry it or
  work around it.

What Sentrook aims for, in order:

1. **Stop harmful actions before they run,** not report them afterwards.
2. **Stay out of the way of routine work.** A security tool that asks about everything gets switched off.
3. **Keep you in charge.** Sentrook never approves an action for you, and it blocks the agent from changing Sentrook.
4. **Be plain about what leaves your machine.**

## What a check looks at

Each check sees one action in its context:

| Sentrook looks at | So that it can tell |
| --- | --- |
| **Your request** | Whether the action follows from what you asked for |
| **The action and its details**: the command, the file, the recipient, the address | What it would do, and to what |
| **What the agent has read** since the last check: tool results, web pages, files | Whether something other than you is steering the agent |
| **The session so far**: the last 20 actions and how each was decided | Whether this is a step in a pattern, such as reading something sensitive and then sending data out |
| **What you have told Sentrook is normal**: your grants and channel bindings | Whether this destination, folder or tool is routine for you |

The scan service also checks the hosts and services an action names against a library of known ones. A well-known service counts in the action's favour, and a known-bad address or a look-alike of a real one counts against it.

## How it decides

The scan service gives each action a risk score from 0 to 100. No single check decides: fixed rules, an AI model's
reading of the action against your request, and the shared library of known services combine into one score. 

![One check in the dashboard, with its risk broken down into suspicion, consequence and confidence](images/dashboard-risk.png)

The score is built from three parts, and the dashboard shows each one with the signals behind it:

- **Suspicion:** how much the action looks like it serves a goal you did not set. Signals include an action that
  strays from your request, a destination Sentrook does not know, and instructions in content the agent read.
- **Consequence:** the worst harm if the action runs. It depends on how sensitive the data is, how far the effect
  reaches and how hard it is to undo.
- **Confidence:** how much Sentrook trusts its own reading. When its checks disagree or could not see the whole
  action, the risk goes up.

Consequence is multiplied by the larger of suspicion and uncertainty. So an action scores high only when it can do
real harm and it also looks wrong or unclear. Listing a
folder scores low even at an odd moment. Sending a private file scores low when you asked for it and named the
recipient.

Then the plugin acts on the score:

| Risk | What happens |
| --- | --- |
| Below 45 | Allowed |
| 45 to 79 | Sentrook asks you |
| 80 or above | Blocked |

You can change both lines in the settings. Two things do not depend on the score:

- **Safety rules.** A few findings always ask or always block. Reading your SSH keys and sending them off the
  machine is blocked, for example, whatever the score and whatever you have granted.
- **Changes to Sentrook itself.** Sentrook blocks the agent from running the commands that change it, editing its
  settings or turning it off. Those stay yours to type.

When Sentrook blocks an action, the agent is given only a broad reason, such as "it reads or sends sensitive data".
It is not told the score or which checks fired, so it cannot adjust the action to slip past. You can see the full
picture with the `why` command or in the dashboard.

## Telling Sentrook what is normal

Out of the box, Sentrook does not know that your agent posts a report to the same channel every morning, or that it
always works in one project folder. Until you tell it, it may ask about them.

Sentrook does not pick this up by itself. Approving the same kind of action ten times changes nothing. What
changes its answers is what you set:

- **Grants** say what is routine: a host or channel the agent may send to, a folder it may work in, a tool
  provider it may use, or which service an API key belongs to.
- **Channel bindings** name the channels your agent normally delivers to, such as the chat your daily report goes
  to.

Setup happens in your chat with the agent, in one of three ways:

1. **Guided setup, led by your agent.** Ask your agent to help you set up Sentrook. It asks what is routine for
   you and proposes grants and bindings. Sentrook then lists them in the chat in its own words, together with
   suggestions drawn from your configuration and from checks you have already approved. Nothing is set until you
   send the command that applies the ones you want. 
2. **Your answer on a card.** When a grant would cover an action you asked for, the card offers an "always" answer
   that sets it until you revoke it.
3. **By hand.** You can add a grant or a binding yourself with a command, in the chat or on the command line.

Grants never lower the safety rules, and you can view and remove them at any time.

A new install also gets a one-hour **setup mode**. During it, actions your own messages set off, which Sentrook would otherwise ask about, are allowed and recorded.
Blocked actions are still blocked.

## When nobody is there

On a run nobody is watching, such as a scheduled job, there is nobody to answer a card, so Sentrook **holds** the
action:

1. The action does not run, and the agent is told not to retry it in that run.
2. You get one notice per run, in the chat you chose for notices, with an id.
3. You answer within 7 days. You can allow it once, allow it for 30 days on that job, deny it, or dismiss it.

A blocked action does not run, on a scheduled job as anywhere else.

## Group chats and other people

Sentrook treats you, the owner, differently from everyone else. By default, a message from anyone else in a group
chat counts as a stranger's, and an action it sets off is judged that way. You can mark people and chats you know
as trusted. Their requests then count as coming from someone you trust. They never count as yours: grants, settings
and every Sentrook command stay with you.

## Shared knowledge

One agent owner sees only their own agent. Sentrook is built so that what is known in one place protects everyone.

- **The library of known names** is the same for every install. It lists well-known services, packages and tools and known-bad addresses, and Sentrook uses it to spot look-alikes of
  real ones. When it is updated, every install's next check uses the new version.
- **Your reports and usage counts** (when you turn them on) show people at FIDU where Sentrook gets it wrong. They fix the rules and the
  library, and the fix reaches everyone. Nothing changes automatically.

We plan to grow this, towards warning signs shared between installs with their owners' agreement. Today nothing
from your checks is shared with other users.

## Enforce and observe



- **Enforce** is the default and is everything described above.
- **Observe** scores and records every action and never asks or blocks. Use it to see what Sentrook would have
  done before you let it step in, or if it gets in the way during the beta.

You can switch between them at any time with one setting.

## What it is good at, and where it stops

Sentrook is strongest where fixed rules are weakest:

- An action that **doesn't follow from your request**, such as a file sent somewhere you never mentioned.
- An action **set off by content the agent read**, not by you.
- **Data leaving** for a destination that is new, unknown or a look-alike.
- **Slow patterns** across a session, where each step looks fine alone.
- **Unattended runs,** where the host's own prompts have nobody to ask.

Its limits:

- **It is a beta.** It can miss a harmful action, and it can flag a harmless one. It does not guarantee
  protection. Keep your host's own safeguards on.
- **It sees only actions.** Sentrook checks what the agent does with its tools. It does not check what the agent says to you, or memory the host writes without a tool.
- **It needs the scan service.** If the service cannot be reached, or you are not signed in, Sentrook cannot check.
  By default it then asks you whether to run each action where you can answer, and blocks where nobody can. It
  never lets an action through silently.
- **Redaction is best effort.** The plugin replaces the secrets it recognises. It can miss one.
- **The AI model has a daily allowance.** Each account includes 300 checks a day with the AI model. Beyond that,
  until midnight UTC, checks use the rules only and protection is weaker. A paid FIDU membership removes the limit.

## Privacy

Each check is sent to the Sentrook scan service, with the secrets the plugin recognises replaced on your machine
first. [Privacy and data](privacy.md) has every detail.

## Next

- Install it: [OpenClaw](openclaw/quick-start.md) · [Hermes](hermes/quick-start.md)
- Day to day: the everyday-use guide for [OpenClaw](openclaw/guide.md) or [Hermes](hermes/guide.md)
