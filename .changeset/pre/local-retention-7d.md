---
"@firstdataunion/sentrook-openclaw": patch
---

The plugin now deletes its own files about sessions and runs (`sessions/`, `runs/`, `assistant/` and `selfedit/` in
`~/.openclaw/sentrook/`) 7 days after their last change. It also deletes a grant or an Always answer from disk once it
expires. It does this when it starts and at most once an hour while it runs.
