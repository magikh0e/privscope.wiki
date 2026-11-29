<p align="center"><img src="https://raw.githubusercontent.com/magikh0e/privscope/main/assets/logo-512.png" alt="privscope: defensive local privilege-escalation auditor" width="240"></p>

# privscope

privscope is a defensive local privilege-escalation auditor for Windows and Linux. It tells you what's misconfigured on a host, *why* it's exploitable, *how* to fix it, and *what changed* since the last run.

It runs in two halves. A small, read-only **collector** runs on the host and dumps configuration *facts* to JSON — file and registry ACLs, service and scheduled-task definitions, sudo rules, setuid bits, capabilities. An offline **analyzer** takes that JSON anywhere Python runs and works out what an ordinary account could actually use to reach SYSTEM or root. The collector never makes a judgment and never changes anything; all of that lives offline, where it can be versioned, re-run and diffed.

I wrote it for my own machines and for engagements, because I wanted one read-only sweep that answers "could a normal user here become admin, and if so, which exact permission lets them?" — and that I could re-run after fixing things to prove the hole is closed. This wiki is the guide; the [README](https://github.com/magikh0e/privscope#readme) is the quick reference.

## Quick start

On the target, nothing to install:

```powershell
# Windows
powershell -ExecutionPolicy Bypass -File .\Invoke-PrivscopeCollector.ps1
# -> privscope-<HOSTNAME>-<yyyyMMdd-HHmmss>.json
```

```sh
# Linux
sh privscope-collect.sh          # add --no-sudo to skip `sudo -n -l`
# -> ./privscope-<host>-<yyyyMMdd-HHmmss>.json
```

Then anywhere with Python 3.9+:

```
python -m privscope analyze privscope-HOST-20261128-120000.json
```

[[Getting Started]] has the rest.

## Guide

| Page | What's in it |
|---|---|
| [[Getting Started]] | Running the collector, running the analyzer, perspectives, exit codes |
| [[How It Works]] | The collector/analyzer split, why it only collects facts, and whose access counts |
| [[Windows Checks]] | Services, tasks, registry hooks and key DACLs, PATH, policy, privileges, credentials |
| [[Linux Checks]] | setuid, capabilities, cron/systemd, sudo, root's files and PATH, sockets and NFS |
| [[Reports]] | Text, Markdown, the self-contained HTML report, JSON, and run-to-run diff |
| [[Writing Rules]] | The JSON rule format, so you can add checks of your own |
| [[Detection Test Packs]] | `privscope attack`: turning findings into gated detection tests for your IDS/IPS |
| [[FAQ]] | Common questions |

## What it won't do

The collector and analyzer never exploit anything, never write to the target, and never read the contents of a secret file — only its path and metadata. The one piece that runs real techniques, `privscope attack`, is opt-in, gated behind an on-host authorization marker, and for authorized testing only ([[Detection Test Packs]]).

## Elsewhere

- **Bugs and ideas:** [Issues](https://github.com/magikh0e/privscope/issues). Please swap real hostnames and addresses for documentation ones before pasting output.
- **The story behind it:** [write-up on magikh0e.pl](https://magikh0e.pl/pubCode/privscope.html)
- **Like it?** [Buy me a coffee](https://buymeacoffee.com/magikh0e). Mahalo!
