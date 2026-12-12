# systemd_user_unit: end-to-end CLI transcript

Recorded on the netcup Linux host (nc-lnx) on 2026-12-12 against this branch, with the live
profile's config copied and one entry added. Five Airflow 3 workers (`airflow worker --
LocalExecutor: <idle>`, pids 3485407, 3485408, 3485415, 3488134, 3492051) run as the same user
under the user unit `airflow-scheduler.service`. They are non-dumpable, so `/proc/<pid>/fd` is
denied, and each one made the residency verdict unknown for every dead-owner root.

## 1. config check accepts the form

```text
$ host-hygiene config check --config right.toml --profile nc-lnx
(exit 0; the effective config lists the entry under package.residency_unreadable_allow)
```

The tests also prove `config check` refuses the form on macOS and Windows, refuses a name that
does not end in `.service`, and refuses it combined with another key.

## 2. Dry run, no entry

```text
$ host-hygiene run --config none.toml --profile nc-lnx --pass fast --dry-run
outcome=completed dry_run=True residency_unknown=5 processes (the five workers above)
session-scratch refused: residency/unreadable-same-user-process 4, owner/unknown 5, manifest/unknown 4, owner/alive 1, owner/nested-owner 1
tmp-tool-caches refused: residency/unreadable-same-user-process 1, age/unknown 1
```

## 3. Dry run, the right unit

`residency_unreadable_allow` gains `{ systemd_user_unit = "airflow-scheduler.service" }`.

```text
$ host-hygiene run --config right.toml --profile nc-lnx --pass fast --dry-run
outcome=completed dry_run=True residency_unknown=null
session-scratch refused: flock/unknown 2, owner/unknown 5, manifest/unknown 4, owner/alive 1, owner/nested-owner 1
tmp-tool-caches refused: veto/kept-by-veto 1, age/unknown 1
```

No `residency/unreadable-same-user-process` refusal remains. The roots that are still kept are
kept for their own reasons (owner, manifest, flock, veto), which this form does not touch.

## 4. Dry run, a wrong unit

`residency_unreadable_allow` gains `{ systemd_user_unit = "airflow-worker.service" }`, a unit the
workers are not in.

```text
$ host-hygiene run --config wrong.toml --profile nc-lnx --pass fast --dry-run
outcome=completed dry_run=True residency_unknown=5 processes (the same five workers)
session-scratch refused: residency/unreadable-same-user-process 4, owner/unknown 5, manifest/unknown 4, owner/alive 1, owner/nested-owner 1
tmp-tool-caches refused: residency/unreadable-same-user-process 1, age/unknown 1
```

The result equals the run with no entry: a unit the process is not in changes nothing.
