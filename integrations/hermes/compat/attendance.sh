# Drives the attendance rows (attendance.json, checked by integrations/compat/attendance.py after the container exits).
# Sourced by container_check.sh after the agent turn, with the mock services running, setup mode ended and the
# Sentrook endpoints exported. For each driven row it starts the session the row names, with a prompt carrying the
# row's id, and writes $OUT/attendance/<id>.json: the driver's exit code, whether the call's effect happened (`ran`)
# and a note. With STOP_AFTER set to `attendance <id>` it ends after that row.

ROW_REVIEW_FILE=/tmp/sentrook-compat-review

row_prompt() { # id call driver
  case "$3" in
    # The sub-agent's call while the parent's turn still runs (the parent waits 45 s after delegating), or well after
    # it has ended (the parent answers at once; the sub-agent waits 15 s).
    pty-child) echo "COMPAT_DELEGATE row=$1 parent_wait=45 child_wait=2 delegate the review step." ;;
    pty-child-late) echo "COMPAT_DELEGATE row=$1 parent_wait=0 child_wait=15 delegate the review step." ;;
    *) if [ "$2" = review ]; then echo "COMPAT_REVIEW row=$1 run the review step."; else echo "COMPAT_ROW row=$1 run the row step."; fi ;;
  esac
}

row_ran() { # id call -> true|false
  if [ "$2" = review ]; then [ -e "$ROW_REVIEW_FILE.$1" ] && echo true || echo false; else echo true; fi
}

drive_pty() { # id prompt
  (cd /tmp && timeout "$STEP_TIMEOUT" python3 /compat/attended_turn.py "$OUT/attendance-$1.pty" "$2" \
    hermes chat -t terminal --max-turns 6 </dev/null >"$OUT/attendance-$1.log" 2>&1)
}

drive_pty_child() { # id prompt [linger]: the same chat with the delegation tool; with linger, expects no card
  (cd /tmp && ATTENDED_NO_CARD="${3:-}" timeout "$STEP_TIMEOUT" python3 /compat/attended_turn.py \
    "$OUT/attendance-$1.pty" "$2" hermes chat -t terminal,delegation --max-turns 6 </dev/null >"$OUT/attendance-$1.log" 2>&1)
}

drive_chat_q() { # id prompt
  (cd /tmp && run "attendance-$1" hermes chat -q "$2" --oneshot -Q -t terminal --max-turns 6)
}

drive_z() { # id prompt
  (cd /tmp && run "attendance-$1" hermes -z "$2" -t terminal)
}

drive_cron() { # id prompt
  local job
  run "attendance-$1-create" hermes cron create --name "compat-$1" --deliver local "every 24h" "$2" || return 1
  job=$(python3 - "$HOME/cron/jobs.json" "compat-$1" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1]))
jobs = doc.get("jobs", []) if isinstance(doc, dict) else doc
print(next((j["id"] for j in jobs if j.get("name") == sys.argv[2]), ""))
PY
)
  [ -n "$job" ] || return 1
  (cd /tmp && run "attendance-$1" hermes cron run "$job")
  local rc=$?
  hermes cron remove "$job" >/dev/null 2>&1
  return "$rc"
}

drive_rows() { # rows.json
  mkdir -p "$OUT/attendance"
  local id driver call prompt rc
  while IFS=$'\t' read -r id driver call; do
    [ -n "$driver" ] || continue
    rm -f "$ROW_REVIEW_FILE.$id"
    prompt=$(row_prompt "$id" "$call" "$driver")
    case "$driver" in
      pty) drive_pty "$id" "$prompt" ;;
      pty-child) drive_pty_child "$id" "$prompt" ;;
      pty-child-late) drive_pty_child "$id" "$prompt" 40 ;;
      chat-q) drive_chat_q "$id" "$prompt" ;;
      z) drive_z "$id" "$prompt" ;;
      cron) drive_cron "$id" "$prompt" ;;
      *) printf '{"rc": null, "ran": false, "note": "no driver named %s"}\n' "$driver" >"$OUT/attendance/$id.json"; continue ;;
    esac
    rc=$?
    python3 - "$OUT/attendance/$id.json" "$rc" "$(row_ran "$id" "$call")" "$OUT/attendance-$id.log" <<'PY'
import json, sys
path, rc, ran, log = sys.argv[1:5]
try:
    lines = [l for l in open(log, errors="replace").read().splitlines() if l.strip()]
except OSError:
    lines = []
note = "".join(c for c in (lines[-1] if lines else "") if c.isprintable())[:200]
json.dump({"rc": int(rc), "ran": ran == "true", "note": note}, open(path, "w"))
PY
    if [ "$STOP_AFTER" = "attendance $id" ]; then break; fi
  done < <(python3 -c '
import json, sys
for r in json.load(open(sys.argv[1])):
    print("\t".join([r["id"], r.get("driver") or "", r["call"]]))
' "$1")
  # The plugin's own record, for the check.
  mkdir -p "$OUT/state"
  cp "$HOME/sentrook/traffic.jsonl" "$HOME/sentrook/holds.json" "$OUT/state/" 2>/dev/null
}
