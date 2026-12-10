# Security policy

host-hygiene deletes files and ends processes, so a bug that removes the wrong path or signals
the wrong process is a security issue even when no attacker is involved.

## Reporting

Report a vulnerability privately through GitHub's "Report a vulnerability" button on this
repository's Security tab. Please do not open a public issue for it. Include the platform,
the config (with private paths replaced), the command you ran, and what was removed or
signalled.

You should get an answer within seven days. A confirmed issue is fixed on `main` and released,
and the advisory credits the reporter unless they ask otherwise.

## In scope

- A path removed that a proof should have kept: a live owner's root, a resident or locked
  file, anything outside the configured roots, across a mount, or through a symlink.
- A race that lets a path swapped in after proof be removed.
- A process signalled that was not a proved leftover: another user's, a recycled pid, one
  without the ownership marker, or a group signal.
- A config, event or state file that makes the package act instead of refusing.

## Known limits

- On macOS, psutil cannot read a process's memory maps, so residency sees open files and
  working directories but not a process that mapped a file and then closed its descriptor.
  Such a file can be removed while it is still mapped. Unlinking is safe for the process
  holding the mapping: the data stays readable through the mapping until it is unmapped, and
  only the directory entry goes away.

## Out of scope

- Effects of a `command` or `tool-command` class you configured; those tools run with your
  permissions and do what they do.
- A deliberately configured `delete_veto`, `pre_run` or `signal_broker` that misbehaves.
- Running as root or as another user than the one whose residue is cleaned. The package is
  designed to run as the user that owns the residue.
