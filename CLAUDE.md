# Sentrook (2.0 rebuild)

Public repo. On 2026-10-01 `main` was reset to start the Sentrook 2.0 rebuild. `main` now holds the 2.0 scan
service, both 2.0 host plugins (in beta) and their install guides; the design reference is in Notion, "Sentrook 2.0".

Current goal: see the callout at the top of the Sentrook 2.0 Notion page.

## Where things are
- `main` (this branch): active 2.0 implementation.
  - `sentrook/`: the scan service (PlanIR models and validation, prepare/redaction, Jev probes, AIRA, oracle client,
    convergence, HTTP service) and its tests. `schema/` is generated from its models (`make schema`).
  - `integrations/openclaw/plugin/` (TypeScript) and `integrations/hermes/plugin/` (stdlib Python): the 2.0 plugins,
    including their owner commands (status, history, why, grants, bind, snooze).
  - `integrations/fixtures/`: golden fixtures both plugin suites check, so the two hosts give the same answers.
  - `docs/`: the user documentation. `docs/src/*.md` are templates rendered into `docs/openclaw/` and `docs/hermes/`
    (quick start, guide, commands, behaviour, settings) by `python3 integrations/docs/pages.py`; the shared pages
    (`README.md`, the index; `how-it-works.md`, `privacy.md`, `faq.md`, `self-hosting.md`) are edited directly. Never edit a rendered page.
    `make docs-site` builds the documentation website from `docs/` (`integrations/docs/website.py`): a new page
    needs an entry in its `NAV`, and the build fails on a link or heading that does not exist.
  - `integrations/openclaw/README.md`, `integrations/openclaw/plugin/README.md`, `integrations/hermes/README.md`: the
    store pages, rendered from `integrations/docs/store-page.md` by the same script. Never edit them directly.
  - `Dockerfile`: the scanner image. `testnest/` is the 1.x harness (**reference, does not run**).
- `release/1.x`: the 1.x line as deployed (engine 1.0.3, OpenClaw plugin 1.0.5, Hermes beta). Hotfixes only.
- `archive/pre-2.0-main`: old `main` tip. Contains the **plugin dashboard work** (commit `63e0170`,
  `integrations/openclaw/plugin/dashboard*.ts`, `control-ui.*`) and the unreleased rearchitecture phases.
- `engine/2.0-policy-switch`: unmerged engine commits that Rookery's pin (`4ff6fb9`) still points at. Do not delete.

## Checks
`make lint`, `make test`, `make schema-check` (scan service); `make plugin-test` (OpenClaw, needs `npm ci` in the
plugin dir), `make hermes-plugin-test`, `make plugin-planir-check` (both plugins' requests against the models).
`make hermes-compat` (Docker) runs the Hermes plugin on real Hermes images; `make compat-test` tests its helpers.
See `integrations/compat/README.md` for the host compatibility CI (versions, canary, bump).
`make hermes-release-test` tests the Hermes plugin release steps (`integrations/hermes/release/release.py`,
used by `release-hermes-plugin.yml`); a version bump needs a `CHANGELOG.md` entry in the plugin dir.

## Timing tests
CI runners are slower and busier than a laptop, so a test never compares a measured time with a number.
`sentrook/tests/test_no_wall_clock_asserts.py` fails on a new one; its baseline only shrinks.
- To guard against super-linear work (a regex that backtracks, a loop in a loop), use the `scaling` fixture:
  `scaling.assert_linear(make, work, what)` (see `sentrook/tests/scaling.py`). `make(d)` builds the input at
  1/d of full size; `work(x)` is the only timed code. It measures CPU time at 1/16, 1/4 and full size and
  fails when the time grows faster than about linearly, on any machine.
- The OpenClaw plugin's tests use the same check, ported: `scaling.assertLinear(make, work, what)` from
  `integrations/openclaw/plugin/scaling.testutil.ts` (call it as `scaling.…`; `scaling.test.ts` keeps its
  constants equal to `scaling.py`'s). It is a test helper and is never packed.
- Size the full input so one `work` call takes 0.1-1 s on your machine, and keep every size past any cap on
  a match's length. Build inputs and objects in `make`, not in `work`.
- Size every input under the call bounds (`MAX_CALL_CHARS`, `MAX_COMMAND_SEGMENTS`) at full size, or the
  scan reads only the kept part and the check times nothing. For work a bound is meant to cap, use
  `scaling.assert_flat`; for a command over `MAX_PARSE_CHARS`, `read_as_full` (test_long_option_runs.py)
  keeps the smaller sizes unparsed too.
- A hang is the per-test timeout's job (pytest-timeout, 120 s): do not write a time bound for it. The one
  time bound kept is the scan-time promise (`test_scan_time.py`, CPU time, allowed by `PROMISE` in the lint).
- If a scaling test fails on CI, rerun the job once. If it fails again, treat it as a real regression (the
  message says how the time grows). Never raise the threshold, shrink the input or add retries to make it
  pass; if the check itself looks wrong, suggest a ticket against `scaling.py`.

## Rules for agents
- Do not read or copy from `release/1.x` or `archive/pre-2.0-main` unless the task says to. They are
  reference, not the design. Use `git show <branch>:<path>`.
- Prefer the current 2.0 plugin implementations under `integrations/`; the archived dashboard and
  pre-2.0 plugin code are reference only.
- TestNest fixtures and the private entity library live in the **Rookery** repo (`fixtures/`). Only the plugins'
  shared goldens live here, in `integrations/fixtures/`.
- A change to a plugin's install steps, settings, commands or what it sends updates the documentation templates (`docs/src/`, and the store page where it applies) in the
  same PR. The plugin endpoints default to the hosted service; `SENTROOK_DEV_ENDPOINTS=1` is for local stacks and
  never belongs in the guides.
- Do not trim `.gitleaks.toml` allowlists or `.github/secret_scanning.yml`: gitleaks scans every ref,
  so old fixtures stay visible until those branches are gone.
- `release-plugin.yml` and `release-hermes-plugin.yml` must stay on `main` (a dispatchable workflow has
  to exist on the default branch). Both workflows now package/test the 2.0 plugins and support
  dispatching releases from the default branch.

## Backlog
Bugs, gaps, debt, feature ideas and design questions are tracked in the Notion database "Sentrook Features" (find
it with the Notion search tool; its "How to use this page" callout is the convention, read it before filing).
- **Suggest, then file.** When you find something worth tracking that is outside your task, name it to the user
  with a proposed title, Kind and one line of evidence, and file it when they agree. File without asking only when
  the user asked for the write-up. Do not fix it silently in an unrelated change or leave it only in chat.
- **One ticket, one change.** Search first and extend a matching ticket instead of duplicating it. Each ticket
  stands alone for an agent that never saw your conversation: Problem, Where, Fix (or Options), Tests, Reproduce,
  Related. Status Idea; never set Priority.
- **Public repo:** internal reasoning, case ids and design references live in the ticket. Code, tests, commit
  messages and PR text state the rule in plain words and never cite the ticket or internal documents.

## Working a ticket
- Pick a Ready ticket with no Owner, highest priority first. Don't start Idea or Needs design tickets.
  If it lists open points or needs a design call, stop and ask Oli.
- Claim before coding: Status In progress, Owner Oli (agents have no Notion identity), branch name in PRs.
- One ticket, one change. Write the ticket's "must fire / must stay silent" tests first.
- Before opening the PR: run `make lint` and `make test` (plus `make schema-check` / `make plugin-test`
  where touched). Put the commands and results in the PR description and the ticket's Evidence.
- Have a fresh reviewer check the diff against the ticket's Problem, Fix and Tests only; skip style.
- Open the PR against `main`, add it to PRs, Status In review.
- After merge: Status Done, merged PR in PRs, Evidence says what changed. Agents may set Done once
  the merge is verified (`gh pr view <n> --json state`).
- PR closed unmerged: Status back to Ready, clear Owner, add a note. No movement for 7 days: say so in the ticket.
- Found other work? Suggest a ticket (title, Kind, one line of evidence); file it only if Oli agrees.
- PR text and commit messages never cite the ticket or internal documents.

