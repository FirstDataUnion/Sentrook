---
"@firstdataunion/sentrook-openclaw": patch
---

A destination or credential grant can no longer use a wildcard over an AWS region or service, such as
`*.us-east-1.amazonaws.com`, `*.execute-api.us-east-1.amazonaws.com`, `*.compute-1.amazonaws.com` or
`*.lambda-url.us-east-1.on.aws`: many AWS customers' endpoints sit there. `/sentrook-grant` refuses it, and one in the
config is listed as too broad and never sent. A wildcard that starts with your own name is still fine
(`*.mybucket.s3.amazonaws.com`, `*.myapi.execute-api.us-east-1.amazonaws.com`), as is an exact host.
