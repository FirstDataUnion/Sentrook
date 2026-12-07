---
"@firstdataunion/sentrook-openclaw": patch
---

A command that ran and exited with a non-zero code (for example `ls` on a missing path, or `false`) now reaches the
scanner as a failed result, as on Hermes. OpenClaw reports such a command without an error, so Sentrook used to send it
as a success. The plugin reads the exit code OpenClaw records for the command, or, when there is none, a trailing
"(Command exited with code N)" line; the command's output is still sent as before.
