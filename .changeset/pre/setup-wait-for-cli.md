---
"@firstdataunion/sentrook-openclaw": patch
---

`openclaw sentrook verify`, `status` and the other `openclaw sentrook` commands start faster: the plugin manifest now
names its `sentrook` command, so OpenClaw loads only Sentrook to run it instead of loading every installed plugin
first (on a small machine with the Discord plugin, about 10 seconds instead of 26 to 36).

The `sentrook-setup` skill now has the agent wait for `openclaw sentrook verify` and `openclaw sentrook status`
instead of treating them as timed out. OpenClaw's exec tool hands back a "still running" handle after 10 seconds; the
agent now asks exec to wait up to a minute and, if the command is still running, polls it until it exits. It asks
you to run the command in a terminal only if it has not finished after two minutes.
