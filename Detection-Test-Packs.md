# Detection Test Packs

> **Authorized testing only.** These scripts actually escalate to root or SYSTEM. Run them only on systems you own or are explicitly permitted to assess.

Everything else in privscope is read-only. `privscope attack` is the one active part: it turns a collection's findings into a self-contained **detection-test script** for the host they came from — bash for a Linux collection, PowerShell for a Windows one. The script performs the real local-privesc techniques behind the findings, so you can see whether that host's IDS/IPS, EDR or audit rules catch them. The collector and analyzer never touch it and stay read-only.

```
python -m privscope attack collection.json -o pack.sh     # Linux collection
python -m privscope attack collection.json -o pack.ps1    # Windows collection
```

A test is generated only for a finding that actually fired, so the pack matches the host.

## The gate

A generated script is **dry-run by default** — run it with no arguments and it lists its tests and changes nothing. It detonates only when all three hold:

1. you pass `--execute` (`-Execute`);
2. an **authorization marker** exists on the host — `/etc/privscope-authorized`, or `C:\privscope-authorized.txt`, or the path in `$PRIVSCOPE_AUTHORIZED`. You place this on each host you're cleared to test; its contents (scope, date) are echoed into the run log;
3. the host's name matches the collection's (`--force-host` / `-ForceHost` overrides this for throwaway lab VMs).

```sh
./pack.sh                       # dry run: list the tests, change nothing
sudo sh -c 'echo "engagement X, authorized <date>" > /etc/privscope-authorized'
./pack.sh --execute
```

**Run the pack as the unprivileged account whose findings you're testing, not as root or full admin.** The point is to escalate *up* from that account; as root there's nothing to prove and the detection you care about never fires. Collect high (root sees the most), test low. The only step that needs elevation is placing the marker once.

## What each test does

- Performs the technique with a **benign end action**: it proves the elevated context with `id` / `whoami` into a marker file and the run log, and does nothing else as root.
- **Backs up anything it modifies and restores it** on exit, including on Ctrl-C. No new accounts, no persistence, no exfiltration, no hash cracking.
- **No evasion.** No obfuscation, no AMSI/ETW tampering. The point is to be seen.
- Logs one JSON object per step to `<testroot>/run-<id>.jsonl` with a run-wide correlation id, the MITRE ATT&CK technique, a UTC timestamp, a status and a detail. Line your detections up against these. A test never claims success without a captured `id` / `whoami` proof.

## Techniques

Each maps to the rule IDs that trigger it, so a test exists only for a finding that fired.

| Script id | ATT&CK | What it does |
|---|---|---|
| LIN-SUID-SHELL | T1548.001 | Run a command through a setuid-root shell-capable binary |
| LIN-SUID-WRITABLE | T1548.001 | Overwrite a writable setuid-root binary (needs a compiler) |
| LIN-CAP-SETUID | T1548.001 | Drop to uid 0 through a `cap_setuid` interpreter |
| LIN-SUDO-ALL | T1548.003 | `sudo -n id` under passwordless-to-anything |
| LIN-SUDO-SHELL | T1548.003 | Run a command via a passwordless-sudo shell-capable program |
| LIN-SUDO-LDPRELOAD | T1548.003 | Load a library into a sudo-run command (needs a compiler) |
| LIN-CRON-WRITABLE | T1053.003 | Append a root-proof line to a writable root cron program |
| LIN-LDPRELOAD-FILE | T1574.006 | Write a library path into a writable `/etc/ld.so.preload` |
| LIN-DOCKER-SOCK | T1611 | Launch a host-root container through a writable engine socket |
| LIN-PATH-WRITABLE | T1574.007 | Plant a command in a writable root `PATH` dir |
| LIN-SHADOW-READ | T1003.008 | Read a readable shadow file (counts only; contents not stored) |
| WIN-SERVICE-BIN | T1574.010 | Overwrite a writable service binary, restart, prove, restore |
| WIN-UNQUOTED | T1574.009 | Plant a payload at an unquoted service path's hijack point |
| WIN-SERVICE-DLL | T1574.001 | Drop a DLL in a writable service directory |
| WIN-TASK-BIN | T1053.005 | Overwrite a privileged task's program, run it, prove, restore |
| WIN-AUTORUN | T1547.001 | Overwrite a machine-wide logon program (fires next logon) |
| WIN-AIE-MSI | T1548.002 | Run a benign MSI under AlwaysInstallElevated |
| WIN-HOOK-TARGET | T1546 | Overwrite the file a registry execution hook points at |
| WIN-REGKEY-SERVICE | T1574.011 | Redirect a service's `ImagePath` through its writable registry key |

The Linux set is validated end to end against `tests/lab/` (a deliberately misconfigured container): the pack reaches real root and then restores every change. The Windows set is authored against real findings and parses, but isn't detonated in CI — run it on your own test VMs. [`REDTEAM.md`](https://github.com/magikh0e/privscope/blob/main/REDTEAM.md) is the full contract.
