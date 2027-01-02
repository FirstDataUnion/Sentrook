---
"@firstdataunion/sentrook-openclaw": patch
---

Code that reads a token from a file (`token = json.load(open(os.path.expanduser('…')))`, `json.loads(p.read_text())['…']`)
is no longer replaced as if it were a secret, so Sentrook sees what the program does.
