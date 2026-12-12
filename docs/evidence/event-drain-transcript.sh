#!/usr/bin/env bash
set -u -o pipefail
HH="$1"
WORK="$2"
PY="$3"
NOOP="$WORK/noop.py"
mkdir -p "$WORK"
printf '%s\n' 'import json' 'print(json.dumps({"reclaimed": 0, "bytes_freed": 0, "refused": 0, "errors": []}))' > "$NOOP"
mkdir -p "$WORK/short" "$WORK/long" "$WORK/state"
cd "$WORK"
cat > host-hygiene.toml <<EOF
[package]
apply = true
state_dir = "$WORK/state"
event_budget_seconds = 10
residency_unreadable_allow = [
  { name = "sshd", root_parent = "sshd" },
  { name = "(sd-pam)", parent_exe = "/usr/lib/systemd/systemd", started_within_seconds = 5 },
]

[[root]]
name = "short"
path = "$WORK/short"

[[root]]
name = "long"
path = "$WORK/long"

[[class]]
name = "session-scratch"
kind = "owner-root"
roots = ["short"]
grace_seconds = 5

[[class]]
name = "attest-scratch"
kind = "owner-root"
roots = ["long"]
grace_seconds = 40

[[pass]]
name = "fast"
classes = ["session-scratch", "attest-scratch"]
every_seconds = 300
on = ["agent-end"]

[[class]]
name = "noop"
kind = "command"
run = ["$PY", "$NOOP"]

[[pass]]
name = "daily"
classes = ["noop"]
every_seconds = 86400
EOF

show() {
  echo "\$ ls state/events/pending state/events/done short long"
  ls state/events/pending state/events/done short long 2>&1
  for item in state/events/pending/*.json; do
    [[ -e "$item" ]] && { echo "\$ cat $item"; cat "$item"; }
  done
  echo
}
owner() {
  sleep 600 > /dev/null 2>&1 &
  PID=$!
  echo "\$ host-hygiene scratch-root --label $1 --owner-pid $PID --root $2"
  "$HH" scratch-root --label "$1" --owner-pid "$PID" --root "$2" --config host-hygiene.toml
}
event() {
  echo "\$ host-hygiene event agent-end --pid $1"
  local started=$SECONDS
  "$HH" event agent-end --pid "$1" --config host-hygiene.toml
  echo "(exit $?, returned after $((SECONDS - started)) s)"
}

echo "## Config: event_budget_seconds = 10, session-scratch grace 5 s, attest-scratch grace 40 s"
cat host-hygiene.toml
echo

echo "## State 1: a long-grace owner exits and its event is sent"
owner attest long; LONG=$PID
kill "$LONG"; wait "$LONG" 2>/dev/null
event "$LONG"
show

echo "## State 2: while that item waits, a short-grace owner exits and its event is sent"
owner session short; SHORT=$PID
kill "$SHORT"; wait "$SHORT" 2>/dev/null
event "$SHORT"
show

echo "## State 3: after the long grace, the timer path runs a plain scheduled pass"
ready=$(python3 -c "import json,glob;print(json.load(open(glob.glob('state/events/pending/*.json')[0]))['ready'])")
python3 -c "import time; time.sleep(max(0.0, $ready - time.time() + 1))"
echo "\$ host-hygiene run --pass daily"
"$HH" run --pass daily --config host-hygiene.toml
echo "(exit $?)"
show

echo "## State 4: two short-grace events sent at once"
owner one short; A=$PID
owner two short; B=$PID
kill "$A" "$B"; wait "$A" "$B" 2>/dev/null
event "$A" > first.out 2>&1 &
first=$!
python3 -c "import time; time.sleep(1)"
event "$B"
wait "$first"
echo "--- the first event's output:"
cat first.out
show
echo "\$ host-hygiene run --pass daily   (the next trigger)"
"$HH" run --pass daily --config host-hygiene.toml
echo "(exit $?)"
show
