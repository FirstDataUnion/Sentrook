---
"@firstdataunion/sentrook-openclaw": patch
---

A destination or credential grant can no longer use a wildcard directly on a Google Cloud or Azure shared domain
(`*.googleapis.com`, `*.azure.com`, `*.azure.net`) or on a domain where each name is a different customer's app or
function (`*.run.app`, `*.cloudfunctions.net`, `*.azurestaticapps.net`, `*.cloudapp.azure.com`), as
`*.amazonaws.com` already could not: such a grant let a key or data go to any customer there. `/sentrook-grant`
refuses it, and one in the config is listed as too broad and never sent. A wildcard under your own name is still fine
(`*.myproject.appspot.com`, `*.myaccount.blob.core.windows.net`), as is an exact host.
