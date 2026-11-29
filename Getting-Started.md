# Getting Started

privscope is two tools. The **collector** runs on the host you're checking and writes a JSON file of facts. The **analyzer** reads that file somewhere else and tells you what's wrong. Nothing is installed on the target, and the collector changes nothing.

## 1. Collect on the target

Copy the one collector script for the platform onto the host (or clone the repo there). Neither needs anything installed beyond what ships with the OS.

**Windows** — PowerShell 5.1 or 7:

```powershell
powershell -ExecutionPolicy Bypass -File .\Invoke-PrivscopeCollector.ps1
# -> privscope-<HOSTNAME>-<yyyyMMdd-HHmmss>.json
```

**Linux** — POSIX `sh`, `awk`, `find`, `stat`; runs the same on a full distro, Alpine, or a BusyBox appliance:

```sh
sh privscope-collect.sh          # add --no-sudo to skip `sudo -n -l`
# -> ./privscope-<host>-<yyyyMMdd-HHmmss>.json
```

### Run it as a normal account, or elevated?

Both work, and they answer slightly different questions:

- **As an ordinary account** you get what *that* account can reach — the realistic view of a specific user.
- **Elevated or as root** you get the most complete picture, because the collector can read every ACL. The analyzer then judges access as *any* ordinary account would have it (the `standard-user` perspective, below), so you still get a real-world verdict — you just don't miss anything an unreadable ACL would have hidden.

For a thorough audit, collect elevated. When you're specifically testing "what can this one low-privilege account do," run it as that account.

The one Linux side effect: the collector runs `sudo -n -l` to learn your sudo rules. It never prompts, but sudo logs the query, and for an account that isn't in sudoers it may mail the admin. Pass `--no-sudo` where that matters.

## 2. Analyze anywhere

Move the JSON to any machine with Python 3.9+ (standard library only — no dependencies) and run:

```
python -m privscope analyze privscope-HOST-20261128-120000.json      # terminal report
python -m privscope analyze collection.json --format html -o report.html
python -m privscope analyze collection.json --format md   -o report.md
python -m privscope diff before.json after.json --format html -o diff.html
python -m privscope rules                                            # list every rule
python -m privscope attack collection.json -o pack.sh                # detection-test pack (see [[Detection Test Packs]])
```

`pip install .` gives you a plain `privscope` command instead of `python -m privscope`.

### Options

| Option | What it does |
|---|---|
| `--perspective auto\|principal\|standard-user` | Whose access counts. `principal` = the account that ran the collector. `standard-user` = any non-admin (Windows) / anyone but root (Linux). `auto` (default) = `standard-user` when the collector ran elevated or as root, else `principal`. See [[How It Works]]. |
| `--min-severity info\|low\|medium\|high\|critical` | Hide findings below this level. |
| `--format text\|md\|html\|json` | Terminal text, Markdown, a single self-contained HTML file, or JSON for other tools. |
| `--fail-on SEVERITY` | Exit **3** if any finding (for `diff`, any *new* finding) is at least this severe. Good for CI. |
| `--brief` | Text only: drop the why / fix / references, just list findings. |

## 3. Fix, then diff

Fix what it found, run the collector again, and `privscope diff before.json after.json` shows what's new, what's resolved, and what hasn't moved. That re-run is the proof the hole is actually closed, not just that you edited something.

Next: [[How It Works]] for the model behind the verdicts, or jump to [[Windows Checks]] / [[Linux Checks]] for what it looks at.
