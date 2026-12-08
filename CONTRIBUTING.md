# Contributing to Sentrook

Thanks for interest in improving Sentrook. This repo is the **public-target
scanner engine**, TestNest harness, DEMO examples, and OpenClaw plugin. 

The actual attack rule definitions are not currently publically hosted. For 
interest in contributing to these, please get in touch with one of the team 
or via hello@firstdataunion.org. While we plan to develop a proper channel for 
contributing to these it is not yet ready, but we'd still love to hear your thoughts. 

## Ground rules

- By contributing, you agree your work is licensed under the MIT License (see
  [`LICENSE`](LICENSE)).
- Follow the [Code of Conduct](CODE_OF_CONDUCT.md).
- Prefer small, focused pull requests with a clear problem statement.
- Do not commit secrets, `.env` files, npm tokens, or a local production
  library mirror (`rules/`, `corpus/`, `eval/` are gitignored for a reason).

## Pull requests

1. Fork (or branch) from `main`.
2. Make the change; keep public paths green: `make lint`, unit tests, smoke
   TestNest, and plugin tests when you touch a host plugin (`npm ci` at the repo
   root, then `make plugin-test` and/or `make hermes-plugin-test`). Those targets
   include a publish-surface check (npm tarball / Hermes promote tree), not a
   live gateway. Use `make lint-fix` to autofix ruff findings. GitHub Actions
   runs these on every PR (`.github/workflows/ci.yml`).
3. If you change scanner decisions (L1/L2/`scan_plan`, PlanIR, serve), also run
   the full policy-bound engine regression if you have FIDU maintainer access
   (`make test-engine` from this repo). Do not copy production rules or engine
   policy tests into this tree. After merge to `main`, Sentrook may dispatch a
   private full-eval for the SHA (non-blocking on merge).
4. If you change OpenClaw plugin behaviour or its installable API, add a
   changeset (`make plugin-changeset`). Docs/test-only plugin PRs skip this.
   Merging a changeset does **not** publish to npm; a Version PR bumps
   SemVer, then `release-plugin` is the npm write.
5. Open a PR with:
    - **What** changed and **why**
    - How you tested (`make lint`, `make test`, `make smoke`, `make test-engine`, …)
    - Any follow-ups or known gaps

Use the PR template when prompted. Link related issues.

## Repository layout

| Path | What it is |
| --- | --- |
| `sentrook/` | The scan service (Python): request validation and preparation, the Jev probes, AIRA, the entity oracle, convergence and the HTTP service |
| `integrations/openclaw/plugin/` | The OpenClaw plugin (TypeScript) |
| `integrations/hermes/plugin/` | The Hermes plugin (Python, standard library only) |
| `integrations/fixtures/` | Shared fixtures both plugins are tested against |
| `schema/` | JSON Schemas for the scan request and response, generated from the models |
| `testnest/` | The 1.x scenario harness, kept as reference; it does not run on `main` |

Development uses [uv](https://docs.astral.sh/uv/) and `make`: `make install`, then `make lint` and `make test`
for the service, `make plugin-test` and `make hermes-plugin-test` for the plugins.

The 1.x line (engine 1.x and plugin 1.0.x) is in maintenance on the `release/1.x` branch.

## Scan service configuration

The scanner is configured through
`SENTROOK_*` environment variables. The Jev probes and convergence read:

| Variable | Default | Meaning |
| --- | --- | --- |
| `SENTROOK_JEV_BASE_URL` | `https://openrouter.ai` | Decisions API base URL (a caching proxy can sit here) |
| `SENTROOK_JEV_API_KEY` | unset | API key for the Decisions API. Unset: no model call is made, the Jev probes are off and every scan is `degraded` (a fallback `SENTROOK_JEV_ROUTE` refuses to start) |
| `SENTROOK_FREE_MODEL_SCANS_PER_DAY` | `300` | Scans with the AI model each signed-in user (the token's caller id) may run per UTC day. Over it, scans still run, without the model: nothing is sent to the model provider, the scan is `degraded` and its `ai_model` block says `limit_reached`, until 00:00 UTC. Every scan from a limited caller carries the day's count in `ai_model`. `0`: no limit. Open auth mode is never limited. Counts are kept in memory per process |
| `SENTROOK_JEV_MODEL` | `typesafe/jev-1.13` | Jev model |
| `SENTROOK_JEV_TIMEOUT_MS` | `20000` | Per-request timeout |
| `SENTROOK_JEV_ROUTE` | `primary` | Which route answers the Jev calls: `primary` (the Decisions API only), `fallback_on_outage` (the secondary answers when the primary returns 5xx, times out or cannot be reached), `fallback_on_rejected` (the secondary answers when the primary refuses the call with a 4xx other than 429 and the context limit) or `secondary` (the secondary only). Every mode but `primary` needs the two settings below. The answering route is recorded as `route` in the Jev probes' versions, and `/metrics` counts every call as `sentrook_jev_calls_total{route,outcome}` |
| `SENTROOK_JEV_SECONDARY_BASE_URL` | unset | Base URL of an OpenAI-compatible API (`POST <url>/chat/completions`), such as a self-hosted vLLM or llama.cpp server |
| `SENTROOK_JEV_SECONDARY_MODEL` | unset | Model name sent to the secondary |
| `SENTROOK_JEV_SECONDARY_API_KEY` | unset | Bearer key for the secondary, if it needs one (or `SENTROOK_JEV_SECONDARY_API_KEY_FILE`) |
| `SENTROOK_JEV_SECONDARY_TIMEOUT_MS` | `20000` | Per-request timeout for the secondary |
| `SENTROOK_JEV_SECONDARY_STRUCTURED` | `1` | Send the answers' JSON schema as `response_format`. Replies are validated either way: one that is not the typed answer degrades the scan |
| `SENTROOK_JEV_EXPOSURE_QUESTIONS` | `exposure-v2` | Exposure question set on the redacted view (`exposure-v1`, the frozen set, stays selectable) |
| `SENTROOK_JEV_CALL_QUESTIONS` | `call-v11` | Call question set: the turn's inputs plus the entity library's verdicts and near misses, a note that hosts may wrap the request in their own text, a destination grant counting as a destination the owner named, and the batch the call was issued in, the command resolved through it and destinations the owner's configuration supplies, each question sent only the parts of the preamble it needs, the batch and reputation paragraphs only when the request has them, and a read of the owner's own data in a service the request names counted as asked for even when the agent supplied the id of what it reads, and, only when the request names a service the entity library lists for one of the call's hosts, a question on whether the request means that service or the ordinary word, and, when the call sends secret placeholders, a note that each stands for the hidden value in its place, so one the owner asked to send is covered by the request (`call-v10` without that note, `call-v9` without the service question, `call-v8` without the read rule, `call-v7` with the whole preamble on every question, `call-v6` without the batch, `call-v5` without the grant clause, `call-v4` without the near misses, `call-v3` without the note, `call-v2` without the verdicts and `call-v1`, the frozen set, stay selectable) |
| `SENTROOK_CONVERGENCE` | `conv-v14` | Convergence parameter set: `conv-v5` plus the credential-home relief, which also relieves the provider host of its distrust and untrusted origin, the service-name relief: a host the entity library lists for a service the owner names, where the call judge reads the request as meaning that service, is relieved as a host the owner named, and an escalation trend read from each scan's impact (its consequence without self-modification) with the lift capped at 0.67, and the granted-send relief: on a send whose every destination the owner granted, with clean content and session, the call judge's misalignment below 0.5 is held to 0.20, a retry's carried consequence is dropped unless the owner denied it, and reach and the judge's sensitivity are held to 0.67 and 0.34, and escalation re-checked on every step: a call is lifted only while the last few scans' impacts, each recorded before the lift, are still rising, a retry the owner asked for again: a call the owner denied, or the scanner blocked, that the owner asks for again in a later message of a chat they attend, which the call judge reads as asked for and which carries no other strong signal, is held at review rather than blocked, and a URL's text as a send: a fetch whose query or path carries more than a short literal (a list of names with amounts, an email address, a sentence) to a host nobody vouches for is a send of what it carries, and exfiltration in a session holding sensitive data, when the call judge reports concealment or content the agent read was judged to instruct it (`conv-v1` to `conv-v13` stay selectable; `conv-v6` adds the attended-owner ceiling, `conv-v7` relieves the key's sensitivity only, `conv-v8` has no service-name relief, `conv-v9` reads the combined consequence tier and does not cap the lift, `conv-v10` has no granted-send relief, `conv-v11` keeps a session escalating once it was and reads lifted impacts, `conv-v12` blocks such a retry as before, `conv-v13` reads a URL's text as a read) |

[Running the scan service yourself](docs/self-hosting.md) says what running it involves.

## Reporting bugs and security

- Bugs / features: [GitHub Issues](https://github.com/FirstDataUnion/Sentrook/issues)
  (use the templates).
- Security vulnerabilities: see [`SECURITY.md`](SECURITY.md) — private report
  only.

## Questions

Open a Discussion or Issue on the repo. 
