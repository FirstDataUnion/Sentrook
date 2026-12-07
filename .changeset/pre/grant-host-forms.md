---
"@firstdataunion/sentrook-openclaw": patch
---

A destination grant written with a port or as a URL, such as `homeassistant.home.arpa:8123` or
`http://homeassistant.home.arpa:8123/`, covered nothing: Sentrook reads a call's host without its port. `/sentrook-grant` and
the agent's setup proposals now store the host alone (`homeassistant.home.arpa`, which covers it on every port) and
say so, and refuse a URL with a path (`https://api.example.com/v1`) or another scheme (`s3://my-bucket`) with the
host to write instead. A provider written as a server's URL (`https://mcp.example.com`) is stored as
`remote:mcp.example.com`. Such a grant already in the config or the grants file is listed and sent as its host.
