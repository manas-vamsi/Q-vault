# Activity log: who did what, from where

Set `QVAULT_AUDIT_DIR` to a folder (machine-wide) and every `qvault` run records who ran it, on which machine, from which address (including SSH or remote-desktop origin), what it did and whether it worked. Each opened file is recorded with the key that opened it.

## Properties

- **Tamper-evident:** each line carries the hash of the line before it, so an edited, removed or added line shows.
- **Sealed:** `qvault audit checkpoint -tsa URL` seals how far every log file has got, with the same quantum-safe seal as documents. A log file deleted or cut short afterwards shows in `qvault audit verify`, and no later checkpoint can cover it up: a new checkpoint is refused while an earlier one proves damage. Checkpoint seals are linked in `qvault-audit.chain` next to the key, so a removed checkpoint shows too. Run it on a schedule and keep a copy of the log folder and that chain off the machine.
- **No log, no access:** if the log can't be written, `unlock`, `share`, `revoke` and `protect-key` refuse to run.
- **Alerts:** `qvault audit alerts` reports repeated failures (passphrase guessing, a key without access), mass unlocking, access outside working hours, documents that fail verification and log tampering. It exits 1 when there are alerts, and `-json` feeds a monitoring system. A flood of attempts gives one alert, not thousands.
- **Your SIEM:** the log is plain JSON lines, one file per run, which Splunk, Sentinel, Wazuh and similar agents read directly.

## Operating notes

Passwords typed into arguments (a `user:password@` URL, a PKCS#11 `pin-value`) are masked before they are logged. On a machine shared by several accounts, give them a common group with write access to the log folder.

The log holds names and network addresses, which are personal data: it stays on your machines (Q-Vault never receives it), and you decide how long to keep it.

## Limits

Someone with full control of the machine can stop logging before acting, or delete everything written since the last checkpoint. Frequent checkpoints and an off-machine copy shrink that window.

## Commands

```bash
export QVAULT_AUDIT_DIR=/var/log/qvault            # turn the log on, machine-wide
qvault audit checkpoint -tsa http://timestamp.digicert.com   # seal the log so far (schedule this)
qvault audit verify                                # was anything edited, cut or deleted?
qvault audit alerts -since 24h -hours 9-18         # suspicious patterns; exits 1 if any (-json for monitoring)
```

---

[Back to the README](../README.md)
