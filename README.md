# host-hygiene

Cross-platform host hygiene: proof-gated cleanup of temp, scratch, test and cache residue,
scheduled and event-triggered on Linux, macOS and Windows.

host-hygiene removes a path only after proving nothing still owns it, and ends a process only
after proving it is a leftover of an owner that has exited. When a proof cannot be read, the
answer is "unknown" and the path or process is kept.

## Install

host-hygiene needs Python 3.11 or newer and is installed with [uv](https://docs.astral.sh/uv/):

From a checkout, as a tool on your PATH:

```sh
uv tool install .
host-hygiene --version
```

Or inside the project environment:

```sh
uv sync
uv run host-hygiene --version
```

Its only runtime dependencies are `psutil` and `platformdirs`.

Or from a tagged release, without a checkout. Each `vX.Y.Z` tag has a GitHub Release carrying the wheel and the sdist:

```sh
uv tool install "git+https://github.com/sergeiwallace/host-hygiene@v0.2.9"
```

## Releasing

Bump `version` in `pyproject.toml`, merge it, then push a tag `v` plus that version. The release
workflow checks that the tag matches the version, runs the whole ci workflow on the tagged
commit, builds the wheel and sdist with `uv build`, and attaches both to a GitHub Release.
Nothing is published to a package registry.

## First run

```sh
host-hygiene config check --config examples/host-hygiene.toml
host-hygiene run --pass fast --dry-run --config examples/host-hygiene.toml
```

`config check` prints the effective config and exits 0, or lists every problem and exits 2.
A dry run prints the plan (`would_remove`, and the reason each kept path was kept) and deletes
nothing: it fires no `pressure` event, and its `pressure` field shows whether a real run would
have fired one. The template ships with `apply = false`, so even a real run only plans until
you turn `apply` on. It also ships the 0.2.0 proactive settings enabled: the trim tier from 70
percent (`trim_pct`), a 20 GiB budget and a 2 hour trim floor on `tmp-residue`, an hourly
`uv-cache-trim` pass, and a `[memory]` table whose `memory-pressure` event runs the fast pass.

Without `--config`, the config is read from `HOST_HYGIENE_CONFIG`, else from the platform's
user config directory (`host-hygiene.toml` under `platformdirs.user_config_dir`).

## Commands

| Command | What it does |
|---|---|
| `run --pass NAME [--dry-run]` | Run one pass now. |
| `event KIND [--pid N] [--path P]` | Record an event and run the passes whose `on` lists it. An unknown kind, or a malformed pid or path, exits 2 and runs nothing. |
| `scratch-root --label L [--owner-pid N] [--root DIR] [--broker-ref-file F]` | Create an owner root (a scratch dir tagged with its owner's pid and start token) and print its path. |
| `schedule render\|install\|remove\|status\|kick [--pass P] [--platform OS] [--fallback cron,hook]` | Manage the scheduled passes. |
| `status [--json]` | Report each pass as fresh, stale, never, failing or unknown; exits 1 when any pass is unhealthy. |
| `measure PATH [--json]` | Print the disk reading the policy uses for a path. |
| `config check` | Validate a config and print its effective form. |

Every command takes `--config PATH` and `--profile NAME`.

## Config schema

The config is TOML. Paths may use `{tmp}` (the platform temp dir), `{home}`, `{state}` (the
state dir) and any name defined in a `[vars]` table. `{tmp}` is the temp dir from `TMPDIR`
(`TEMP` or `TMP` on Windows) unless that dir is an owner root or inside one, as a session's
own temp dir is. Then (changed in 0.1.7) it is the OS's own temp dir, read without the
environment: `/tmp` on Linux, the per-user `DARWIN_USER_TEMP_DIR` on macOS, and the user's
`TEMP` from the registry on Windows. A pass run inside a session, by hand or from that
session's events, so scans the same host temp dir as the scheduled pass.

```toml
[package]
apply = false               # false: plan only, never delete or signal
state_dir = "auto"          # history, cursors, the event queue, the scheduler record
event_budget_seconds = 120  # time for an event's passes after its grace wait; >= term_seconds + 30
delete_veto = []            # argv run with candidate paths on stdin; a printed path is kept
veto_batch = 200            # paths per veto call, an integer >= 1; each batch is reclaimed first
veto_timeout_seconds = 60   # a veto call past this keeps its batch as veto/unjudged; > 0
scheduler = "native"        # native; hook only inside a profile, with a reason
pre_run = []                # argv run before each pass: 0 runs, 75 holds, other codes fail;
                            # a held pass still measures, see Pressure and pre_run
signal_broker = []          # macOS: argv that receives one signal request as JSON on stdin
signal_keep_exe = []        # executables that are never signalled
manifest_limit = 50000      # descendants bound at proof time; over it: manifest/over-limit
quarantine_grace_seconds = 86400  # quarantine leftovers older than this are purged
residency_unreadable_allow = []  # declared trusts for unreadable processes, see below
over_budget_notify = []     # argv sent the pass's over-budget live roots as JSON on stdin
unit_timeout_margin_seconds = 60  # a native unit stops a pass at time_budget_seconds + this

[[volume]]                  # a filesystem to measure for pressure
name = "tmp"
path = "{tmp}"

[pressure]                  # percent used, per volume
trim_pct = 70               # optional, below warn_pct: the trim tier, see The trim tier
warn_pct = 80
act_pct = 90
critical_pct = 95
exit_margin_pct = 5
time_to_full_minutes = 120

[memory]                    # optional: the memory dimension, see Memory and swap
available_min_pct = 15
swap_max_pct = 50
top_processes = 5

[[root]]                    # a directory classes may clean inside
name = "tmp"
path = "{tmp}"

[[class]]                   # what to clean, and the proofs that must hold
name = "session-scratch"
kind = "owner-root"         # owner-root | owner-process | age-residue | tool-command | command
roots = ["tmp"]
grace_seconds = 60
yields = false              # skipped while a pass in yield_to runs; default true, owner-root false
nested_depth = 0            # owner-root only: also take owner roots up to this many levels down
nested_scan_max_entries = 200000  # owner-root only: entries one nested walk may read
nested_scan_seconds = 30    # owner-root only: walk time per pass for finding nested roots
live_budget_bytes = 2147483648  # owner-root only, optional: report a live root above this size
live_budget_scan_seconds = 20   # owner-root only: walk time for all of the class's live roots

[[pass]]                    # when to run a list of classes
name = "fast"
classes = ["session-scratch"]
every_seconds = 300
on = ["session-end", "pressure"]
time_budget_seconds = 300   # when it runs out the rest is deferred and resumed next run
yield_to = []               # skip the yielding classes while any of these passes runs
start_when_fresh = true     # false: install and deferred starts wait out every_seconds;
                            # the default is false for a pass another pass yields to

[profile.example-host]      # an overlay selected with --profile
platform = "linux"          # linux | macos | windows
remove_classes = []
remove_passes = []

[profile.example-host.pressure]
trim_pct = 60               # an overlay may set trim_pct, and no other [pressure] key

[profile.example-host.memory]
swap_max_pct = 30           # an overlay may set any [memory] key
```

Class kinds:

- `owner-root` removes a root created by `scratch-root` (or the pytest plugin) once its owner is
  dead for `grace_seconds`, nothing is resident in it, no file in it is locked, and every
  process was visible. The grace clock starts at the first DEAD reading, taken either by a pass
  or by an exit event that names the owner with `--pid` or `--path`. An exit event records that
  reading at the event's time and waits until it is as old as the largest `grace_seconds` of the
  `owner-root` and `owner-process` classes in the passes it runs, then runs them within
  `event_budget_seconds`, so the wait never uses up the budget. When those passes finish inside
  the budget, the exit itself reaps the root. The whole drain keeps one deadline, the grace wait
  it actually took plus the budget (never more than the largest grace plus the budget), counted
  from when it starts, including the rounds for events that arrive while it waits. Those events
  return at once, and the drain waits out each one's grace inside that limit. An event that
  names no owner still in its grace (`install`, `pressure`, `manual`) gets the budget alone.
  When the deadline passes, events still queued stay queued and the passes not yet run are
  recorded `deferred`, for the next event or fast pass. When a pass in the drain raises an
  I/O error (since 0.2.3), the event keeps the outcome of every pass that finished, records the
  pass that raised as `error` with the errno name, defers the passes it had not reached, and
  returns `status = "partial"` with `reason = "drain-<errno>"`, exiting 1. A process that dies with no event (a
  crash, a kill) is reaped by a later fast pass once `grace_seconds` have passed since the pass
  that first read it DEAD. `config check` refuses an `event_budget_seconds` below the largest
  `term_seconds` of the evented `owner-process` classes plus 30 seconds. With `nested_depth`
  above 0 (new in 0.1.12; it replaces 0.1.6's `nested = true`, which `config check` now
  refuses, and `nested_depth = 1` takes the same candidates) the class also takes every owner root up to that many
  directory levels below each top-level owner root, whatever lies between, for example a
  tool's scratch root made inside a session's root, and an exit event matches them the same
  way. The walk follows no link, stays on the root's device and skips reparse points. Each
  nested root needs the same owner, grace, residency, flock and visibility proofs. The
  containing root is a candidate of its own and is kept while its owner lives, so a dead
  nested root is removed from inside a live one. A dead root also needs the nested-owner
  proof: every owner record beneath it, down to the same depth below its top-level root, must
  read dead past `grace_seconds`. A record that does not is kept as `owner/nested-owner`, a
  record that cannot be read as `owner/nested-unproven`, and a walk that reads more than
  `nested_scan_max_entries` entries, meets an unreadable directory or finds a directory below
  the depth limit as `owner/nested-unscanned`; each names the path. Since 0.2.4 the
  nested-owner proof fails closed on an unreadable owner record as `owner/nested-unscanned`
  (#26); since 0.2.5 a nested walk the pass deadline stops leaves the root deferred, see The
  pass deadline. Since 0.2.6 the walk that finds nested roots stops after
  `nested_scan_seconds` (default 30) in each pass, or at the pass deadline if that comes
  first, and the classes after it run in the same pass. It goes through the top-level roots
  in path order and each directory's entries in name order, and saves where it stopped in
  `cursors/nested/<class>.json` under `state_dir`; the next pass starts there, so a tree too
  large for one pass is covered over several. The class report's `nested_scan` reads
  `complete` when the walk reached the last top-level root, else `partial` with the `next`
  root and path. Top-level roots are candidates on every pass. A cursor file that cannot be
  read is left as it is, named in `nested_scan.cursor`, and the walk starts from the first
  root. The proof runs again on
  the quarantined tree before removal. With no `delete_veto` a dead chain goes in one pass.
  When a `delete_veto` command keeps a root while it sees deeper owner records, a dead chain
  clears one level per pass, deepest first, so a chain d levels deep is gone within d + 1
  passes once its grace has run. With `nested_depth = 0`, the default, only top-level entries
  are candidates and no nested proof runs.
  With `live_budget_bytes` (new in 0.1.10) the class also measures each top-level root whose
  owner is alive and reports the ones above the budget in the class's `over_budget` list:
  the path, the owner record (pid, start token, label, producer), the bytes measured, the
  budget, and the five largest top-level children with their bytes (the root's own owner
  record counts toward the bytes but is never listed, since 0.2.1). The walk counts
  allocated bytes, stays on the root's device and follows no link. All the class's live
  roots share one `live_budget_scan_seconds` walk per pass, inside the pass deadline; a walk
  cut short sets `measured_partial` and reports the root only when the bytes counted so far
  are already over. A live root is never removed for its size: the budget only reports, and
  only the dead nested roots inside it are reclaimed, by the proofs above. A pass that is not
  a dry run sends its `over_budget` rows to `[package] over_budget_notify` as one JSON object,
  `{"pass": NAME, "over_budget": [...]}`, on stdin. The pass result records the send as
  `over_budget_notice`; a notifier that cannot start, times out or exits non-zero makes the
  pass `failing`. A profile overlay may retune `live_budget_bytes` per host.
- `owner-process` ends a leftover process of a dead owner. A process is a candidate only when it
  runs as the same user, started after the owner (compared by start token), is still in the
  owner's session, and its `TMPDIR` (`TEMP` or `TMP` on Windows) equals the owner root. A
  process without that marker is never signalled, and while it is resident in the root,
  residency alone keeps the root. One pid is signalled at a time; there is no group signal.
- `age-residue` removes entries matching `match` (and not `exclude`) older than
  `min_age_seconds` (at least 600). It must list its proofs in `require`, from `not-resident`,
  `no-flock`, `visible`, `not-tmpdir` and `not-argv`. `not-tmpdir` (new in 0.2.0) keeps a candidate while
  any same-user process has `TMPDIR`, `TEMP` or `TMP` equal to the candidate or inside it
  (`tmpdir/in-use`), so the idle temp dir of a running session is never removed for its age.
  A same-user process whose environment cannot be read keeps every candidate as
  `tmpdir/unknown`, unless `[package] residency_unreadable_allow` trusts it; the proof runs
  again after the move into quarantine. `not-argv` (new in 0.2.4) keeps a candidate while any
  same-user process, the running pass included, has a command-line element, or the value of
  an `--opt=value` element, equal to the candidate or inside it (`argv/named`, with the pid),
  so a live `pytest --basetemp=<dir>` run that holds no open file between tests keeps its
  tree. A relative element is resolved against that process's working directory, and both
  sides are compared after realpath and normcase, so a symlink alias or a Windows case variant
  names the candidate too. A process whose owner or command line cannot be read, or whose
  working directory cannot be read while it has a relative argument after `argv[0]` or a
  relative `--opt=value` value, keeps every candidate as `argv/unknown`, with the pid and the
  field in the detail. `residency_unreadable_allow` does not exempt this proof, since it
  certifies only that a process holds no file; a zombie counts as gone. The proof runs again
  after the move into quarantine, against the candidate's original path. A long-lived process
  that only names a path, such as `tail -f`, keeps that tree while it runs. `no-flock` probes every file in a directory candidate, and a
  regular-file candidate itself, for a lock. Any other candidate type (a socket, a FIFO, a
  device, a symlink to a directory or a dangling one, a reparse-point file on Windows) reads
  `flock/unknown` and is kept, and a directory with more than 10000 files reads
  `flock/over-limit` and is kept. The age is the newest mtime the manifest walk read (see
  Safety contract), so the age proof has the manifest's entry limit (since 0.2.7; before, a
  second walk stopped at 10000 entries and read `age/unknown`). With `trim_min_age_seconds` (new in 0.2.0, at least 600) the
  class takes part in the trim tier, see The trim tier. With `max_bytes` (new in 0.2.0) it
  also holds its entries under a byte budget, see Class budgets.
- `tool-command` runs a tool's own cleanup command. `run` may use `{volume}` (the path of the
  `[[volume]]` named by `volume`) and `{shortfall_bytes}` (the bytes needed to fall back below
  `act_pct - exit_margin_pct`). With no shortfall the class records `skipped-not-needed`; with
  an unknown reading it records `skipped-unknown-reading` and why. `config check` refuses
  `{shortfall_bytes}` without a `volume` key. `busy_output` lists regular expressions for the
  tool's own report that another process holds what it needs: when the command exits non-zero
  and its stderr matches one, the class records `skipped-busy` instead of `failing`, the pass
  goes on to its next class and ends `partial-deferred`, and the next scheduled pass tries
  again. Any other non-zero exit, a timeout or a command that cannot start is still `failing`.
  `target` (new in 0.2.0) is `act`, the default and the behaviour above, or `trim`: the class
  then runs while its volume is at or above `trim_pct`, with `{shortfall_bytes}` measured down
  to the trim exit, and records `skipped-not-needed` below `trim_pct`. `config check` refuses
  `target = "trim"` without a `volume` key or without `[pressure] trim_pct`.
- `command` runs an external cleaner that prints a JSON result:
  `{"reclaimed": N, "bytes_freed": N, "refused": N, "errors": []}`.

A profile overlay may add or retune classes and passes, but may not change a class's `kind` or
`require`.

### The trim tier

`[pressure] trim_pct` (new in 0.2.0) adds a tier below `warn_pct`, so a host is tidied well
before it nears its alert line. A volume reading at or above `trim_pct` and below `warn_pct` is
in the `trim` tier; the pass record names it and its trim exit as `trim_exit_pct`, which is
`trim_pct` minus `exit_margin_pct`. Without `trim_pct` there is no trim tier. `config check`
refuses a `trim_pct` at or above `warn_pct`.

A root belongs to the first `[[volume]]` whose reading is on the root's device (`st_dev`).
When a pass starts with that volume at or above `trim_pct` (any tier from `trim` up), an
`age-residue` class with `trim_min_age_seconds`:

- takes candidates at least `trim_min_age_seconds` old in that root, instead of
  `min_age_seconds`;
- removes its proved candidates oldest first, by the newest mtime in each tree;
- re-reads the volume after each removal, and keeps every candidate that only the trim floor
  made eligible once the volume reads below the trim exit (`trim/below-exit`). A candidate
  older than `min_age_seconds` is removed whatever the volume reads, as before.

The class report carries `trim`: `active`, the age floor it used, and each root's volume and
state, `active`, `trim/below-trim`, `trim/no-volume` (no volume on the root's device, so no
trim effect) or `trim/unknown-reading` (no trim effect either). Every candidate still passes
the class's `require` proofs and the bound delete. A dry run or `apply = false` removes
nothing, so the volume never falls and the plan lists every candidate the trim floor makes
eligible. Because the order is by age, a trim class cut short by its deadline starts again
next pass rather than resuming from a cursor.

### Class budgets

An `age-residue` class with `max_bytes` (new in 0.2.0, a positive integer) keeps its selected
entries under that many bytes whatever the disk reads:

```toml
max_bytes = 21474836480       # the class's byte budget
budget_min_age_seconds = 3600 # at least 600; default trim_min_age_seconds, else min_age_seconds
budget_scan_seconds = 30      # walk time per pass for the budget
```

After the age pass (and the trim pass, if any), the class sizes the selected entries still
present oldest first, by each entry's own mtime, with the same walk as `live_budget_bytes`
(allocated bytes, one device, no links), for at most `budget_scan_seconds` inside the pass
deadline. While the bytes counted exceed `max_bytes`, it takes the oldest entry at least
`budget_min_age_seconds` old that passes the class's `require` proofs and the bound delete;
an entry held open, locked or younger than the budget floor is kept and still counts. The
class report carries `budget`: `max_bytes`, `measured_bytes`, `measured_partial`, `state`,
`evicted` and, for a plan, `would_evict`. `state` is `under_budget` or `over_budget` after a
complete walk. A walk cut short by its time, or one that meets an entry it cannot read in
full, sets `measured_partial` and `state = "unknown"`, never `under_budget`. The entries it
counted are the oldest, so taking the oldest counted entries while the counted bytes alone
exceed `max_bytes` removes a subset of what a complete walk would, and that is all it takes;
the next pass walks again. An entry whose age cannot be read, for any reason but that it is
gone, leaves no true oldest prefix, so that walk counts and evicts nothing. A dry run or `apply = false` lists budget evictions in `plan` as
`would_remove` and removes nothing.

### Memory and swap

A `[memory]` table (new in 0.2.0) adds a memory dimension. Every pass that measures its
volumes also reads available memory and used swap, in percent of their totals (a host with
no swap reads 0), and records them in the pass record as `memory`, with `pressure` and the
`top_processes` same-user processes (never the pass itself) with the most resident plus
swapped bytes: pid, name, `rss` and `swap` (swap is read on Linux and is 0 elsewhere). `status
--json` shows each pass's last reading. When available memory is below `available_min_pct`, or
used swap above `swap_max_pct`, a pass that is not a dry run fires the `memory-pressure` event
once, so the passes whose `on` lists it run, for example the `owner-process` leftovers of dead
owners and the host's own `command` classes. A pass that the `memory-pressure` event started
records its reading but never fires the event again, and queued events coalesce as usual. A
reading that fails is `unknown`, is never pressure and fires nothing.

Nothing is signalled for its size. The listed processes are a report so their owners can act;
ending a process still needs every `owner-process` proof. `config check` refuses a percentage
outside 0 to 100 or a negative `top_processes`. Without `[memory]` there is no memory dimension
and the pass record's `memory` is null.

### Pressure and pre_run

A pass that runs or is held measures every `[[volume]]` and records the readings with each
volume's tier and time-to-full. A volume is under pressure when its tier is `act` or
`critical`, or when it would fill within `time_to_full_minutes`. A volume that cannot be read is `unknown`. When a pass that was not
started by pressure finishes with a volume under pressure or `unknown`, it fires the `pressure`
event in its own process, as `host-hygiene event pressure` would, so the passes whose `on` lists
`pressure` run at the priority of the unit or command that started the pass. A dry run never
fires it.

`pre_run` runs before each pass that was not started by pressure:

- Exit 0 runs the pass.
- Exit 75 holds it. A held pass still measures its volumes and records them, runs no class and
  deletes nothing. It fires the `pressure` event only when a volume is `act` or `critical` by
  a reading taken in this pass, or filling by time-to-full. An `unknown` volume does not
  override the hold, and neither does a dimension that is unreadable now and keeps its earlier
  tier.
- Any other exit records the pass `failing` before it measures anything, and fires no
  `pressure` event.

A pass started by pressure skips `pre_run`, so it is never held.

### The pass deadline

Every pass has a deadline, `time_budget_seconds` after it starts (or the event deadline below,
when that is earlier). Since 0.2.5 each walk a path class runs stops when the deadline passes:
the candidate scan (the nested owner-root scan included), the manifest bound at proof time,
the newest-mtime walk of an age proof, the flock walk, the nested-owner walk and the
quarantine purge walk. Each walk checks the deadline before every entry, and reads a large
directory listing in pieces so one listing cannot hold it past the deadline. A candidate whose
proof is refused once the deadline has passed is deferred, not kept: it is not counted under
`refused`, the class is `deferred`, and the next pass proves it again. A re-proof inside a
delete that the deadline stops reads `flock/unknown`, so the candidate is moved back and kept.
Before 0.2.5 a walk ran to
its entry bound however long that took; on a Linux host under heavy I/O one nested owner-root
scan took 106 s and one manifest walk 239 s, and the pass overran its 240 s budget by 108 s.

### Passes that yield

`yield_to` (new in 0.2.5) lists other passes of the same config. A pass that starts while one
of them holds its lock skips each class whose `yields` is true: that class reads
`skipped-busy`, as a tool-command class whose tool is busy does, and the pass record is
`partial-deferred` with reason `yield-to-<pass>`. `yields` defaults to true for every kind
but `owner-root` (since 0.2.7). An owner-root class runs, from the first class of the pass
and with the quarantine purge limited to its roots, so a root whose owner exited is reclaimed
by the next fast pass even while a long daily pass runs. A pass whose classes all yield runs
none, as before 0.2.7. Either way its cursor is unchanged and its next run resumes from it. The check
only takes and drops the other pass's lock, and every pass waits up to a second for its own
lock, so the check never makes the other pass skip. A fast pass that yields to a daily pass
over the same roots no longer walks them while the daily pass does, which matters on a host
whose disk is already the bottleneck. `config check` refuses a name that is not a pass of the config, or the pass itself.

### Event deadlines

A pass that an event drain runs because its `on` lists the event, or that `run_deferred`
resumes, has one deadline: the earlier of the drain's remaining `event_budget_seconds` and the
pass's own `time_budget_seconds`. The subprocesses such a pass starts are capped: a `command`
or `tool-command` class, `pre_run`, `delete_veto` and `signal_broker` each get the smaller of
their own timeout and the time left before that deadline, and are not started when no time is
left. Path-class walks stop at that deadline as on every pass, see The pass deadline; a move
or removal already started runs to completion. The grace wait for an exiting owner is not capped
either; it is added to the budget.

Whenever that deadline, and not a command's own timeout, stops or prevents work, the pass
record carries `event_deadline: true`:

- A class command or signal broker call that is not started, or is killed by the deadline
  before its own timeout, leaves its class `deferred` with its cursor saved; nothing that call
  would have signalled is signalled.
- A class of any kind not reached because the deadline passed is `deferred`.
- A `pre_run` that is not started, or is killed by the deadline before its own timeout, runs
  no class and deletes nothing; the pass is `partial-deferred` and its cursor is unchanged.

Unless something in it failed, `status` counts such a record as neither a success nor a
failure: it does not set the last success, and it neither breaks nor extends a run of failing
records. A command or `pre_run` that reaches its own configured timeout is `failing` on every
path. A `delete_veto` call that is not started or does not answer keeps its whole batch as
`veto/unjudged`, and a
`pre_run` that fails for any other reason fails the pass before any class runs.

A scheduled `run --pass`, and a pass the hook backend runs because it is overdue (`hook-due`),
give each command the smaller of its own configured timeout and the time left in the pass's
own `time_budget_seconds` (since 0.2.5; before, a command there ran to its own timeout, so a
pass could end a whole command timeout past its budget). A command, `pre_run`, `delete_veto`,
`signal_broker` or `over_budget_notify` call that budget cuts short is handled as an event cut
above, with reason `pass-deadline` (`pre-run-pass-deadline` for `pre_run`) and
`event_deadline: false`, so `status` counts the record as it counts any other deferred pass.
A `hook-due` pass keeps the event deadline for its path-class work. `event install` runs only
the passes whose `on` lists `install`, never a `hook-due` pass or a deferred one, so the
installer's call stays within the event budget on every backend; the next event runs whatever
is overdue.

A pass with `start_when_fresh = false` is not started by an `install` event or a deferred
rerun while its last success (as `status` counts it) is within its `every_seconds` (since
0.2.7). The event result lists it as `skipped-fresh`, no history record is written, and the
pass leaves the deferred list, since that success already covers it. The key defaults to false
for a pass another pass names in `yield_to`, such as a daily backstop the fast pass yields
to, and to true for every other pass, so an event's own fast pass still starts at once.

The same key holds a scheduled run (since 0.2.7). Every unit `schedule install` writes runs
`run --pass <name> --scheduled`. Such a run of a pass with `start_when_fresh = false` whose
last success ended less than `every_seconds - time_budget_seconds -
unit_timeout_margin_seconds` ago does no work: it records `skipped-fresh` with reason `fresh`
and trigger `schedule`, and exits 0. The timer keeps `OnActiveSec=2min`, so after a reboot
or a `daemon-reload` a stale pass still runs within minutes and a fresh one skips at once.
The window leaves out the longest a unit may run because the timer's interval counts from
the start of the last run, so the regular tick after a run that used its whole budget still
runs. A `run --pass` without `--scheduled` always runs.

## Schedulers

| Backend | Platform | How passes run |
|---|---|---|
| systemd user timers | Linux | one timer per pass |
| launchd agents | macOS | one LaunchAgent per pass |
| Task Scheduler | Windows | one task per pass |
| cron | Linux, macOS | one crontab line per pass |
| hook | any | no OS unit; each `event` also runs every overdue pass |

A systemd unit's `TimeoutStartSec` and a task's `ExecutionTimeLimit` are the pass's
`time_budget_seconds` plus `[package] unit_timeout_margin_seconds` (default 60, a finite number
>= 0; since 0.2.5). Earlier releases used `every_seconds`, so a pass with a budget close to or
above its interval was killed while it still had budget left. The margin covers what a pass
does after its deadline: the start of the interpreter before the deadline clock starts, the
entry a walk is reading when the deadline passes, a move or removal already under way, and the
history record. Two timed dry runs on a Linux host under heavy I/O ended 0.03 s and 2.3 s past
a 240 s budget, and the slower one's process ran 256.6 s from start to exit. A launchd agent and a crontab line have no stop timeout.

Each native unit schedules its first run relative to its own activation, never to boot
(changed in 0.2.0): a systemd timer fires `OnActiveSec=2min` after the timer starts and then
`OnUnitActiveSec` after each run, a LaunchAgent runs at load (`RunAtLoad`), and a task runs at
registration (`RegistrationTrigger`) beside its repeating time trigger. Earlier releases
rendered `OnBootSec=2min`; a timer started after that offset (a user manager started late
after a reboot) read `elapsed` with no next run and never fired until its service was started
by hand.

`schedule install` uses the native backend for the platform. When it is unavailable,
`--fallback cron,hook` tries each in order and prints `state=fallback-cron` or
`state=fallback-hook`. Windows skips `cron`. A hook backend reached this way is degraded:
nothing runs between events, so `status` reports `degraded-no-schedule` and exits 1.

A host that may not register scheduled units can select the hook backend on purpose with a
profile overlay, `scheduler = "hook"` plus a `reason`; that host is not reported degraded, and
no fallback is tried. `status --json` names the backend in use.

`status` exits 1 when a pass is stale (no success in twice its interval), failing (three
failures in a row), never run more than twice its interval after install, or unknown. A corrupt
history or state file reads as unknown, is named in `problems`, and is left in place.
`status --json` also lists each root's quarantine leftovers (entries and bytes), which a
refused or interrupted delete leaves behind for you to inspect. Each delete moves its candidate
into a holder dir it has just created inside the quarantine dir, so the holder's own mtime is
the time of quarantine on every OS. A later pass purges a leftover once nothing in it, the
holder, any subdirectory or symlink included, has changed for `quarantine_grace_seconds`
(default one day, at least 600); on POSIX the entry's ctime counts too. A leftover with more
entries than the age walk reads is kept. Each pass that runs an `owner-root` or `age-residue`
class checks the quarantine dirs of that class's roots, never another root's, and never a
quarantine path that is a symlink. Each leftover goes through the same bound delete, with the
residency and flock proofs run again. The purge is reported as the `quarantine-purge` class
and follows the `apply` setting of the classes that cover the root: a root covered only by
`apply = false` classes gets a plan and no delete.

The purge also proves every owner record inside a leftover dead past grace (new in 0.2.2), at
the age check and again at the re-proof inside the delete. It walks the whole leftover, the
holder's own top included, with no depth limit, following no symlink, staying on its device and
skipping reparse points. The grace is the largest `grace_seconds` of the `owner-root` classes
whose roots include that root, or 60 seconds when none does, and the walk reads at most the
largest `nested_scan_max_entries` of those classes, or 200000. A record that is alive, unknown
or dead within its grace keeps the leftover as `owner/nested-owner`. A record that cannot be
read keeps it as `owner/nested-unproven`. A walk that reaches its entry bound, meets a
directory it cannot list or a record whose presence it cannot read keeps it as
`owner/nested-unscanned`; one the pass deadline stops leaves it deferred (since 0.2.5). Each
pass report counts these under the `quarantine-purge` class's `refused` and names the
directory in the entry's `detail`; `status --json` still lists the leftover's entries and bytes. A leftover holding no owner record purges
as before, and one whose owner is proved dead clears on the first pass after its grace, once
the other proofs hold (on Windows, see the `MAX_PATH` limit under Platform notes).

`bytes_freed` counts allocated blocks (`st_blocks * 512`) on POSIX, so a sparse file counts
what it held on disk, not its apparent size. Windows counts the file size.

Built-in event kinds are `session-end`, `agent-end`, `pytest-end`, `worktree-removed`,
`install`, `pressure`, `low-disk`, `memory-pressure` and `manual`. A host adds its own kind by naming it in a
pass's `on` list; `host-hygiene event <kind>` then runs that pass.

`host-hygiene event` runs the passes before it returns, so it can block for up to the largest
`grace_seconds` of the `owner-root` and `owner-process` classes plus `event_budget_seconds`
(the budget alone when no event it drains names an owner still in its grace). An event that
finds the drain already running returns at once. A hook that must not hold up its caller runs
the command in the background, for example `host-hygiene event session-end &` in a POSIX shell
or through `Start-Process` on Windows.

## Safety contract

- Only `delete.py` removes files and only `process.py` signals processes; a test parses every
  other module to keep it that way. Nothing selects a process by name or pattern.
- Every proof answers proved, refused or unknown. Unknown never deletes.
- A candidate is bound at proof time: its `(st_dev, st_ino)`, its parent's, and a manifest of
  every descendant's identity. The delete runs relative to held directory fds: the candidate is
  renamed into a fresh holder dir in a quarantine dir inside its root, its identity is checked,
  the proofs are run again, and each descendant is renamed into a fresh 0700 isolation dir,
  compared with the manifest there, and only then unlinked. Directories are removed with `rmdir`. Any entry not in
  the manifest, or any mismatch, stops the candidate with `changed-after-proof`.
- The manifest walk reads each entry with one lstat (two on Windows, where the identity comes
  from a handle), and an age-residue class takes the candidate's newest mtime from the same
  reads, so an entry whose age was proved is an entry the delete checks against the manifest.
  A tree with more than `manifest_limit` entries is kept as `manifest/over-limit`.
- A candidate kept only for the size of its tree (`manifest/over-limit`, `flock/over-limit`)
  is recorded once in `over-limit/<class>.json` in the state dir, with its `(st_dev, st_ino)`,
  its mtime and the limit (since 0.2.7). A later pass that reads the same three keeps it with
  the same reason after one lstat, without walking it. A new identity or mtime, a changed
  limit, or a walk that is no longer over the limit drops the record. Only the top
  directory's mtime is compared, so a change deep in the tree alone does not bring the
  candidate back for a proof; that only keeps it longer, it never removes anything.
- The move into quarantine goes relative to the holder dir's open handle, never its path: a
  directory fd on POSIX, and on Windows a handle opened without delete sharing and passed as
  `RootDirectory` to `NtSetInformationFile(FileRenameInformation)` on the candidate's own
  handle. On Windows the open handle blocks delete sharing, so the holder cannot be moved or
  replaced while the rename runs. On POSIX nothing stops another process of the same user
  from moving the holder out of the root and putting a link at its path, and the move then
  lands wherever the holder went. That is detected afterwards: once the move is done, and
  again before anything is removed, each level is compared by name against its held handle
  (the quarantine dir inside the root, the holder inside the quarantine dir). If a level
  differs, the candidate is moved back to its original name in its held parent without
  replacing anything and kept as `identity/holder-moved`. If that move back fails, it is kept
  with `moved_to`, read from the held handle (`/proc/self/fd` on Linux, `F_GETPATH` on macOS,
  `GetFinalPathNameByHandleW` on Windows), or `unresolved:<error>` when that cannot be read.
  Every refused move keeps the candidate in place and puts the OS error in the outcome's
  `detail` (the failing call and its errno, Windows error or NTSTATUS): a holder that cannot be
  opened and identity-checked is `quarantine/holder-unverified`, a denied move is
  `quarantine/rename-denied`, any other failed rename is `quarantine/rename-failed`, and a
  candidate that vanished is `identity/vanished`. Every outcome with `moved_to` stays in the
  class report's details.
- The re-proof reads the quarantined entry through the holder's held fd on Linux
  (`/proc/self/fd/<fd>/<name>`), so a tree swapped in at the holder's path while it runs is not
  what it reads. On macOS it reads the path `F_GETPATH` returns for that fd, and on Windows the
  holder's path. On those two a holder swapped and swapped back while the re-proof runs is not
  detected; the removal itself still goes through the held handles and the manifest.
- A failed re-proof moves the candidate back without replacing anything: `renameat2` with
  `RENAME_NOREPLACE` on Linux, `renameatx_np` with `RENAME_EXCL` on macOS, and a rename with
  `ReplaceIfExists` off on Windows. An entry created at the original name in the meantime
  survives, and the candidate stays in quarantine with `identity/restore-target-exists` and a
  `moved_to` read from the held handle.
- On Linux and macOS, a directory without owner write or search permission (a Go module
  cache, say) is made removable inside the delete. Just before the move into quarantine, a
  candidate root without owner write gets owner write, through the fd whose identity matched
  the proof; a failed move, a failed re-proof and a moved holder put the candidate back and
  restore that root's mode. After the holder and manifest checks pass, the removal walk adds
  owner read, write and search to each directory of the quarantined candidate through the fd
  it holds. Both grants add bits and never clear one, and touch only a directory owned by the
  effective user on the candidate's device, opened without following a symlink; a regular
  file, a symlink and anything outside the candidate keep their modes, and a dry run changes
  none. A tree with a directory the user cannot read or search fails the manifest scan and is
  kept as `manifest/unknown`, before any proof and with no mode changed. A removal that still
  fails leaves the candidate in quarantine for the next pass to retry.
- A `delete_veto` command is asked about the proved candidates in batches of at most
  `veto_batch` paths (default 200), one path per stdin line, each call given
  `veto_timeout_seconds` (default 60). Each batch is reclaimed, or listed as `would_remove` on
  a dry run, before the next call, so a slow veto still lets a pass make progress. An exit 0
  keeps exactly the paths it printed (`veto/kept-by-veto`), so an exit 0 with no output
  approves the whole batch. A call that cannot start, runs past its timeout or exits with any
  other code keeps its whole batch as `veto/unjudged`, with the cause in the detail, and the
  next batch is still judged. Once the pass deadline passes no further batch is judged and the
  rest are deferred (since 0.2.4).
- A delete never crosses a mount boundary or follows a symlink out of its root.
- The quarantine dir must be owned by the running user with mode 0700 (POSIX); a dir another
  user created, or one with a looser mode, refuses the delete with `quarantine-unusable`.
- An owner record with no session id on POSIX refuses its leftover processes with
  `owner-sid-unknown`.
- A blind run (some process unreadable) keeps every candidate that needs `visible`.
- `apply = false` plans only. A dry run deletes nothing and fires no pressure or
  memory-pressure pass, held or not.
- The trim tier and class budgets change only which candidates are eligible and in what order;
  every candidate still passes its class's `require` proofs and the bound delete. The memory
  dimension signals nothing for size.
- `pre_run` exiting 75 holds the pass with nothing deleted, though a volume at `act` or
  `critical` by this pass's reading, or filling, still fires the pressure pass; a pass started
  by pressure skips it.

## Owner records

Changed in 0.1.5:

- On Linux a record carries `pid_ns`, the writer's pid namespace as `/proc/self/ns/pid` reads
  it (for example `pid:[4026531836]`). A producer inside another pid namespace, such as a
  sandboxed shell, records a pid number that means a different process, or none, in the
  namespace of the pass. Liveness still reads DEAD first when the record's `boot_id` differs
  from the current one. After that, on Linux, it reads UNKNOWN when the current pid namespace
  cannot be read, or when the record's `pid_ns` is missing or differs, so the root is kept as
  `owner/unknown`. On macOS and Windows `pid_ns` is `null` and ignored.
- A record written by 0.1.4 has no `pid_ns`. It is kept until the host reboots, and then reads
  DEAD by its `boot_id`. A 0.1.4 record with a `null` `boot_id` has no boot rule to apply, so it
  stays UNKNOWN and is kept even after a reboot.
- A record file is read only when it is a regular file reached without a symlink, owned by the
  effective user on POSIX, and no larger than 4096 bytes. It is opened with `O_NOFOLLOW` and
  `O_NONBLOCK` where the OS has them, and the checks run on the open file, which must be the
  file the path named. Any other record (a symlink, a FIFO, a directory, another user's file,
  an oversized file, a failed read) reads as missing, and its root is kept as
  `owner/missing-record`. A directory holding anything at the record's name is still an owner
  root, so no `age-residue` class selects it.
- `scratch-root`, the pytest plugin and the `create_root` and `write_record` functions refuse to
  write a record for a pid of another user, or a record over 4096 bytes (a large `broker_ref`,
  say), before they create anything. `write_record` also refuses a root that is a symlink, is
  not a directory, is owned by another user on POSIX, or already holds a record. `create_root`
  never checks the base it creates the root in, so a shared base such as a root-owned sticky
  `/tmp`, or a symlinked `/tmp` on macOS, keeps working.

## Unreadable processes and the allow list

Residency reads every same-user process's cwd and open files. A process that exits mid-read is
gone and is skipped. A process that denies the read might hold a file in the root, so the
answer is unknown and the root is kept with `residency/unreadable-same-user-process`. A process
whose owner cannot be read is neither assumed to be yours nor someone else's: it goes through
the same allow check, and with no matching entry it keeps the root with
`residency/unreadable-process-owner-unknown`. This applies on every OS (on POSIX when the
process's uids are denied, on Windows when `username()` is denied), so it errs toward keeping
roots.

The `run` result, `status --json` and the `status` text name the cause: each unreadable
process's pid, name, executable (or `unreadable`) and the read that was denied (`cwd`,
`open_files`, `maps` on Linux, or `owner`; `denied` in JSON), up to 20 with a count of the rest,
and a pointer to `residency_unreadable_allow`. A non-dumpable process, such as an Airflow 3
worker, typically reads its executable, cwd and maps and denies only `open_files`; the veto
stays, as a file it holds cannot be ruled out.

`[package] residency_unreadable_allow` lets you declare that a specific unreadable process
holds no file in a reap root. Each entry declares that its executable never holds files
under a reap root, and a matching process is then ignored for every root. Measure the
processes `status` names on the host first, and list only those you have checked, each by
exact path. An OS update that adds a new agent does not get trusted silently: it shows up in
`status` as a named unreadable process until you add it. The default is empty, and an entry
takes one of three forms:

```toml
residency_unreadable_allow = [
  { exe = "/usr/libexec/lsd" },
  { name = "sshd", root_parent = "sshd" },
  { name = "(sd-pam)", parent_exe = "/usr/lib/systemd/systemd", started_within_seconds = 2 },
  { systemd_user_unit = "airflow-scheduler.service" },
]
```

- `exe` matches when the process's executable resolves to exactly that path, and the path is
  owned by root and not writable by the running user (on macOS also SIP-restricted). An
  unreadable executable never matches.
- `name` with `root_parent` matches when the process has that name and its parent (never pid
  1) runs as root, has the `root_parent` name, and started before the process, read from the
  same process table. This form exists because a non-dumpable process hides its executable
  too.
- `name` with `parent_exe` and `started_within_seconds` matches when the process has that name;
  its parent (never pid 1) has a readable executable that resolves to exactly `parent_exe`, a
  path owned by root and not writable by the running user (on macOS also SIP-restricted); and
  the process started no more than `started_within_seconds` after its parent, both start times
  read from the same process table. It covers a same-user helper whose parent is not root. The
  systemd user manager's PAM helper, `(sd-pam)`, is one: it runs as the user, is non-dumpable,
  so its executable and open files are unreadable, and its parent is `systemd --user`, started
  from a readable root-owned `/usr/lib/systemd/systemd` a fraction of a second earlier. Neither
  other form can match it, so without an entry it keeps every root on such a host. The start
  window matters because the name alone proves nothing: any later same-user process started
  under the same manager could rename itself and turn off dumping, and only its late start
  tells it apart. `config check` accepts a window from 0 to 10 seconds and an absolute
  `parent_exe`; measure the gap on the host and keep the window small.

- `systemd_user_unit` matches a process whose cgroup v2 line (`0::<path>`) lies inside
  `/user.slice/user-<uid>.slice/user@<uid>.service/`, where `<uid>` is the uid the pass runs
  as, and names exactly that unit as a whole path component. It covers a long-lived service the
  user's own systemd manager runs and whose processes hide their files on purpose: Airflow 3's
  workers call `prctl(PR_SET_DUMPABLE, 0)`, so their executable and open files are unreadable,
  while `/proc/<pid>/cgroup` stays readable. No process outside the unit matches by accident,
  but a same-user process can move itself into the unit's cgroup on purpose, and every process
  of the unit is then ignored for every root. A process with no readable cgroup v2 line never
  matches. The value must end in `.service`.

A bare name, a `name` alone, or any other key fails `config check`. Each OS has its own rule:

- Linux: all four forms. `exe` and `parent_exe` need a root-owned file the user cannot write.
- macOS: the first three forms; `systemd_user_unit` fails `config check`. `exe` and `parent_exe` also need the SIP `restricted` flag on the file.
- Windows: only `exe`. The file must be owned by SYSTEM, Administrators or TrustedInstaller,
  `AccessCheck` must deny the user write access, and the opened handle's final path must equal
  the entry. `name`/`root_parent`, `name`/`parent_exe` and `systemd_user_unit` fail `config check`. The template
  has no Windows example: `svchost.exe`, for one, hosts per-user services and must not be
  listed.

The template's macOS examples are exact paths measured on one Mac with macOS 27, each checked
as root-owned, not user-writable and SIP-restricted, with a realpath equal to the path. Paths
under `/System/Library/` can move between macOS releases, so check each one on the host. A host
adds what its own `status` output names.

There is no directory-wide form: a trusted tree would also cover binaries nobody reviewed, such
as a setuid tool started from inside an owner root.

The allow list never applies to `owner-process` signalling: a process whose environment cannot
be read is always kept.

Threat model: the proofs guard against accidental loss, not against a hostile process. A
same-user process can already delete the user's files. Faking the `root_parent` form needs a
root-owned parent, which takes a privilege escalation, and that is outside the model.

## Platform notes

- Linux: a same-user process that is not dumpable (sshd's privilege-separated children, some
  setuid helpers) has unreadable open files, cwd and exe, so it keeps every root until an allow
  entry covers it (see below). Processes are signalled through a pidfd, so a recycled pid is
  never hit.
- Windows: there is no flock. The lock proof opens each file with an exclusive sharing mode; a
  file another process holds open fails that open and reads as locked. `msvcrt.locking` is a
  byte-range lock, not a flock, and is not used. Residency uses the Restart Manager, which
  gives no answer for a file path of 260 characters (`MAX_PATH`) or more, so such a candidate
  reads `residency/restart-manager-unknown` and is kept. The re-proof of a quarantine
  leftover runs inside a fresh holder, 33 characters deeper, so a deep leftover can stay in
  quarantine on Windows after its owner is dead; `status --json` lists it. Deletes go
  by handle: the entry is opened with `DELETE`, its identity compared, a read-only bit cleared
  through that handle, and the delete disposition set on the same handle. A sharing violation
  on the open is retried once, then the candidate is refused with `sharing-violation`. Processes are ended with `OpenProcess` and `TerminateProcess` after
  the start time on the handle is compared.
- macOS: there is no race-free process handle, so the package never signals a process itself.
  It signals only through `signal_broker`, and only for an owner whose record carries a
  `broker_ref` (written by `scratch-root --broker-ref-file`). The broker receives
  `{"pid", "start_token", "owner"}` as JSON on stdin; the package revalidates the root's
  identity just before the call. Without a broker the candidate is refused
  `legacy-unbrokered`. Residency may read unknown for processes macOS will not describe.

## pytest plugin

Installing the package registers a pytest plugin. Each pytest session places its `basetemp` in
an owner root owned by that pytest process, so a `fast` pass reaps it once the run has exited.
Disable it with `-p no:host_hygiene`.

## License

Apache-2.0.
