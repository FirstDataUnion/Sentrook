---
"@firstdataunion/sentrook-openclaw": patch
---

The `sentrook-setup` skill now tells the agent how to reach its setup tools when OpenClaw (from 2026.11) keeps them in
its tool catalog rather than listing them among the agent's tools, where a call by the tool's bare name says it is not
found: the agent finds it with `tool_search` and calls it through `dispatch_action` (`tool_call` on older OpenClaw).
It falls back to giving you owner commands only when the catalog does not have the tool either, and no longer says a
tool profile can hide the tools (the plugin offers them under every profile).
