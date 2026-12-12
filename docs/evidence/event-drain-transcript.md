# Event drain and worker lock: CLI transcript

This is the real `host-hygiene` CLI from this branch, run against a throwaway config and state
directory (`$WORK`, a fresh temporary directory). The graces are shortened so the run takes about
a minute and a half: `event_budget_seconds = 10`, a `session-scratch` owner-root class at a 5 s
grace and an `attest-scratch` owner-root class at a 40 s grace, both in the `fast` pass on
`agent-end`. The `daily` pass holds only a no-op command class, so a root removed during it can
only have been removed by the events it drained. Each owner is a `sleep` process that is killed
before its event is sent.

What each state shows:

1. The long-grace owner's event returns in about a second with no passes run. Its item stays in
   `events/pending` with `ready` 40 s after the owner's death, and the long root is kept.
2. While that item waits, the short-grace owner's event returns `drained`, not `worker-busy`. It
   waits out the 5 s grace and the `fast` pass reclaims the short root in that call. The long
   item is still pending.
3. After the long grace, `host-hygiene run --pass daily`, the command a timer runs, reports
   `events.status = "drained"` with one `fast` pass. `pending` is empty and the long root is gone.
4. Two short-grace events are sent a second apart. The second returns `worker-busy` at once
   while the first waits out its grace. Before the first releases the lock it claims the queued
   item too: its output lists two `fast` passes and both roots are gone. The next scheduled pass
   then finds nothing left in `pending`.

The volume rows are empty because the config names no `[[volume]]`.

```text
## Config: event_budget_seconds = 10, session-scratch grace 5 s, attest-scratch grace 40 s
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
run = ["python", "$WORK/noop.py"]

[[pass]]
name = "daily"
classes = ["noop"]
every_seconds = 86400

## State 1: a long-grace owner exits and its event is sent
$ host-hygiene scratch-root --label attest --owner-pid 3245870 --root long
$WORK/long/hh-attest-zcecaivd
$ host-hygiene event agent-end --pid 3245870
{
  "count": 1,
  "key": "agent-end.pid-3245870.8cade3f6.json",
  "kind": "agent-end",
  "passes": [],
  "reason": "drained",
  "status": "queued"
}
(exit 0, returned after 1 s)
$ ls state/events/pending state/events/done short long
long:
hh-attest-zcecaivd

short:

state/events/done:

state/events/pending:
agent-end.pid-3245870.8cade3f6.json
$ cat state/events/pending/agent-end.pid-3245870.8cade3f6.json
{"count": 1, "first": 1797077918.991509, "kind": "agent-end", "last": 1797077918.991509, "ready": 1797077958.991509, "schema": 1, "source": "pid:3245870"}

## State 2: while that item waits, a short-grace owner exits and its event is sent
$ host-hygiene scratch-root --label session --owner-pid 3246033 --root short
$WORK/short/hh-session-a2t700er
$ host-hygiene event agent-end --pid 3246033
{
  "count": 1,
  "key": "agent-end.pid-3246033.e15accb0.json",
  "kind": "agent-end",
  "passes": [
    {
      "outcome": "completed",
      "pass": "fast",
      "trigger": "agent-end"
    }
  ],
  "reason": "drained",
  "status": "queued"
}
(exit 0, returned after 6 s)
$ ls state/events/pending state/events/done short long
long:
hh-attest-zcecaivd

short:

state/events/done:
agent-end.json

state/events/pending:
agent-end.pid-3245870.8cade3f6.json
$ cat state/events/pending/agent-end.pid-3245870.8cade3f6.json
{"count": 1, "first": 1797077918.991509, "kind": "agent-end", "last": 1797077918.991509, "ready": 1797077958.991509, "schema": 1, "source": "pid:3245870"}

## State 3: after the long grace, the timer path runs a plain scheduled pass
$ host-hygiene run --pass daily
{
  "classes": [
    {
      "bytes_freed": 0,
      "class": "noop",
      "command": {
        "argv": [
          "python",
          "$WORK/noop.py"
        ],
        "exit": 0,
        "reason": "",
        "result": {
          "bytes_freed": 0,
          "errors": [],
          "reclaimed": 0,
          "refused": 0
        }
      },
      "deferred": 0,
      "details": [],
      "kind": "command",
      "plan": [],
      "reason": "",
      "reclaimed": 0,
      "refused": {
        "command/refused": 0
      },
      "status": "completed",
      "would_remove": 0
    }
  ],
  "deferred_ran": [],
  "dry_run": false,
  "ended": 1797077960.4378152,
  "event_deadline": false,
  "events": {
    "passes": [
      {
        "outcome": "completed",
        "pass": "fast",
        "trigger": "agent-end"
      }
    ],
    "reason": "",
    "status": "drained"
  },
  "memory": null,
  "outcome": "completed",
  "over_budget_notice": null,
  "pass": "daily",
  "pressure": false,
  "reason": "",
  "residency_unknown": null,
  "started": 1797077960.3922818,
  "trigger": "manual",
  "visibility": {
    "blind": 0,
    "readable": 248,
    "reason": "",
    "state": "visible"
  },
  "volumes": []
}
(exit 0)
$ ls state/events/pending state/events/done short long
long:

short:

state/events/done:
agent-end.json

state/events/pending:

## State 4: two short-grace events sent at once
$ host-hygiene scratch-root --label one --owner-pid 3263891 --root short
$WORK/short/hh-one-u9sjrcgi
$ host-hygiene scratch-root --label two --owner-pid 3263955 --root short
$WORK/short/hh-two-0mjwdzmo
$ host-hygiene event agent-end --pid 3263955
{
  "count": 1,
  "key": "agent-end.pid-3263955.46d07515.json",
  "kind": "agent-end",
  "passes": [],
  "reason": "worker-busy",
  "status": "queued"
}
(exit 0, returned after 1 s)
--- the first event's output:
$ host-hygiene event agent-end --pid 3263891
{
  "count": 1,
  "key": "agent-end.pid-3263891.ae18bd18.json",
  "kind": "agent-end",
  "passes": [
    {
      "outcome": "completed",
      "pass": "fast",
      "trigger": "agent-end"
    },
    {
      "outcome": "completed",
      "pass": "fast",
      "trigger": "agent-end"
    }
  ],
  "reason": "drained",
  "status": "queued"
}
(exit 0, returned after 7 s)
$ ls state/events/pending state/events/done short long
long:

short:

state/events/done:
agent-end.json

state/events/pending:

$ host-hygiene run --pass daily   (the next trigger)
{
  "classes": [
    {
      "bytes_freed": 0,
      "class": "noop",
      "command": {
        "argv": [
          "python",
          "$WORK/noop.py"
        ],
        "exit": 0,
        "reason": "",
        "result": {
          "bytes_freed": 0,
          "errors": [],
          "reclaimed": 0,
          "refused": 0
        }
      },
      "deferred": 0,
      "details": [],
      "kind": "command",
      "plan": [],
      "reason": "",
      "reclaimed": 0,
      "refused": {
        "command/refused": 0
      },
      "status": "completed",
      "would_remove": 0
    }
  ],
  "deferred_ran": [],
  "dry_run": false,
  "ended": 1797077967.566013,
  "event_deadline": false,
  "events": {
    "passes": [],
    "reason": "",
    "status": "drained"
  },
  "memory": null,
  "outcome": "completed",
  "over_budget_notice": null,
  "pass": "daily",
  "pressure": false,
  "reason": "",
  "residency_unknown": null,
  "started": 1797077967.5066788,
  "trigger": "manual",
  "visibility": {
    "blind": 0,
    "readable": 246,
    "reason": "",
    "state": "visible"
  },
  "volumes": []
}
(exit 0)
$ ls state/events/pending state/events/done short long
long:

short:

state/events/done:
agent-end.json

state/events/pending:

```
