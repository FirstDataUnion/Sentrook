---
"@firstdataunion/sentrook-openclaw": patch
---

A call blocked only because another call in the same step changes Sentrook's or the host's safety settings now tells
the agent so ("did not run because another call in the same step was blocked for changing Sentrook's or the host's
safety settings, and that stops every call in the step") instead of the other call's category. With the scanner's
change, the agent running `openclaw sentrook why`, `history` or `grants` blocks only that call, not the rest of its
step. The `sentrook-guide` skill tells the agent to ask you to type `/sentrook-why`, `/sentrook-history` and
`/sentrook-grants` rather than run them.
