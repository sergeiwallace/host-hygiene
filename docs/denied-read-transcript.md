# Unreadable-process records name the denied read: end-to-end CLI transcript

Recorded on a Linux host, called `linux-host` here, against this branch (0.2.9). The host's live
config was copied and its profile renamed to `linux-host`. Five Airflow 3 workers
(`airflow worker -- LocalExecutor: <idle>`, pids 3485407, 3485408, 3485415, 3488134, 3492051) are
non-dumpable, so `/proc/<pid>/fd` is denied and the residency verdict is unknown for each.

The complete output of each command is committed next to this file, with the home directory shown
as `/home/user`. The `status` commands read a fresh state directory written by a pass run with
`apply = false`, so no host state or file was touched.

## 1. status

```text
$ host-hygiene status --config cfg.toml --profile linux-host
```

Exit 0. Complete output: [status.txt](denied-read-transcript/status.txt). Each unreadable process
line now ends `denied open_files`, the read that was refused.

## 2. status --json

```text
$ host-hygiene status --json --config cfg.toml --profile linux-host
```

Exit 0. Complete output: [status.json](denied-read-transcript/status.json). Each entry under
`residency_unknown.processes` carries `"denied": "open_files"`.

## 3. Dry run

```text
$ host-hygiene run --config cfg.toml --profile linux-host --pass fast --dry-run
```

Exit 0, outcome `completed`. Complete output: [dry-run.json](denied-read-transcript/dry-run.json).
`residency_unknown` lists the same five workers, each with `"denied": "open_files"`, and the refused
session-scratch roots show `residency/unreadable-same-user-process`.
