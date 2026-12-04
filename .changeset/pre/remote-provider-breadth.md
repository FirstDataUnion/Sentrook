---
"@firstdataunion/sentrook-openclaw": patch
---

A provider grant for a remote MCP server can no longer use a wildcard over a suffix many owners share, such as
`remote:*.com`, `remote:*.co.uk` or `remote:*.vercel.app`: it trusted every remote server there. `/sentrook-grant`
refuses it, and one in the config, or already in the grants file, is listed as too broad and never sent. The host is
held to the same rule as a destination's, so `remote:*.example.com` and exact hosts are still fine. Other provider
patterns (`npm:@yourteam/*`) are unchanged.
