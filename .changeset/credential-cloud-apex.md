---
"@firstdataunion/sentrook-openclaw": patch
---

A credential grant on a cloud's bare shared domain, such as `AWS_ACCESS_KEY_ID@amazonaws.com`, covered nothing:
a credential grant covers only the host it names, and no API answers there. `/sentrook-grant` and the agent's setup
proposals now refuse one on `amazonaws.com`, `amazonaws.com.cn`, `on.aws`, `googleapis.com`, `azure.com`, `azure.net`
or `windows.net`, with a hint to name the service's API host (`AWS_ACCESS_KEY_ID@ce.us-east-1.amazonaws.com`) or a
wildcard under your own name (`*.mybucket.s3.amazonaws.com`). One already in the config or the grants file is left
as it is.
