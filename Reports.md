# Reports

`privscope analyze` writes four formats, picked with `--format`. Every finding carries the same thing: the exact permission that makes it a problem, why it matters, and how to fix it.

A terminal finding reads like:

```
[CRITICAL] PS-SVC-001  Service "VulnUpdater" binary is overwritable
  C:\ProgramData\OEM\UpgradeTool\updater.exe is writable by Users (Modify)
  why: the service runs as LocalSystem; replacing the binary runs your code as SYSTEM at next start
  fix: remove write for non-admins, or move the binary under %ProgramFiles%
```

## The four formats

| `--format` | What you get |
|---|---|
| `text` | The terminal report above. `--brief` drops the why / fix / references and just lists findings. |
| `md` | A Markdown report, good for pasting into an engagement doc or an issue. |
| `html` | One self-contained HTML file (see below). |
| `json` | Structured findings for feeding another tool. |

## The HTML report is locked down

The HTML report is a single file with **no JavaScript and nothing loaded from anywhere else**, and it carries a Content-Security-Policy that forbids both. That's deliberate: every path and name in a report comes from the machine that was scanned, and on an engagement I can't assume that machine is friendly. A report you open should never be able to call home or run anything.

## Diff: prove the fix

Fix the findings, re-collect, then:

```
python -m privscope diff before.json after.json
python -m privscope diff before.json after.json --format html -o diff.html
```

It shows what's **new**, what's **resolved**, and what **hasn't moved**. The re-run is the proof the hole is closed — not just that you changed a setting.

## Filtering and CI

- `--min-severity high` hides everything below `high`.
- `--fail-on high` exits **3** if any finding is at least `high` (for `diff`, any *new* finding at least that severe). Drop that in a pipeline and a host that regresses fails the build.

Next: [[Writing Rules]] to add checks of your own, or [[Detection Test Packs]] to validate that your IDS/IPS actually catches the techniques behind these findings.
