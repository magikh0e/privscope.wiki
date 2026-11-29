# Writing Rules

Rules are **data, not code**. They live in `privscope/rules/<platform>/*.json` and are read by both the Python analyzer and the browser engine, which must produce identical findings. This page is the practical tour; [`RULES.md`](https://github.com/magikh0e/privscope/blob/main/RULES.md) is the exact contract, and any change to engine behaviour starts there.

## A whole rule

This is `PS-REGK-001`, the writable-service-key check, verbatim:

```json
{
  "id": "PS-REGK-001",
  "title": "Service registry key can be modified by non-admins",
  "category": "registry",
  "severity": "critical",
  "select": "facts.services[*]",
  "where": {
    "all": [
      { "writable_key": "reg_key" },
      { "field": "start_mode", "ne": "Disabled" }
    ]
  },
  "subject": "{name}",
  "evidence": { "service": "name", "key": "reg_key", "runs as": "run_as" },
  "why": "Whoever can write a service's registry key can change its ImagePath to their own program, which the service then runs as its account, usually SYSTEM.",
  "fix": "Restore the default permissions on HKLM\\SYSTEM\\CurrentControlSet\\Services\\<service> so only SYSTEM and Administrators can write it.",
  "refs": ["https://attack.mitre.org/techniques/T1574/011/"]
}
```

## The fields

| Field | Required | Meaning |
|---|---|---|
| `id` | yes | Stable: `PS-<AREA>-<NNN>` (Windows) or `PL-<AREA>-<NNN>` (Linux). Never reuse an id for a different check — run-to-run diffs key on it. |
| `title` | yes | One line stating the problem. |
| `category` | yes | Grouping label (`services`, `registry`, `sudo`, …). |
| `severity` | yes | `critical` / `high` / `medium` / `low` / `info`. |
| `select` | yes | Which records to look at. |
| `where` | yes | The condition a record must meet to be a finding. |
| `subject` | no | Template naming the affected thing, e.g. `"{name}"`; unique per finding. |
| `evidence` | no | `{"label": "field path"}` pairs copied into the finding. |
| `why` / `fix` | yes | Why it's exploitable, and how to fix it. |
| `refs` | no | Reference URLs. |

## select

A dotted path from the document root. A segment ending in `[*]` iterates an array, and each element becomes a record whose **parent** is where the array was reached from:

- `facts.services[*]` — one record per service.
- `facts.scheduled_tasks[*].actions[*]` — one record per action; `$parent` is the task.
- `facts.policies` — one record, that object.

In field paths, `$parent.` steps one `[*]` level up (repeatable) and `$root.` reaches the whole document. Anything missing resolves to `null`.

## where

Combinators `{"all": [...]}`, `{"any": [...]}`, `{"not": c}`, nesting freely. Leaves are either **field tests** or **path tests**.

**Field tests** — `{"field": "<path>", "<op>": <value>}`, exactly one op:

| Op | True when |
|---|---|
| `eq` / `ne` | JSON equality / inequality (`true` ≠ `1`; `null` equals only `null`). |
| `in` / `not_in` | Value equals / doesn't equal any list element. |
| `eq_field` / `ne_field` | Value equals / differs from the value at another field path. |
| `regex` | Value is a string the pattern matches anywhere, case-insensitively (portable subset only — no lookbehind, named groups or inline flags). |
| `exists` | `true`: value isn't null. `false`: it is. |
| `lt` `lte` `gt` `gte` | Numeric comparison (never booleans). |

**Path tests** — the field holds a filesystem (or registry) path, and a true result also adds human-readable notes to the finding:

| Op | True when |
|---|---|
| `writable` | The object exists and grants the perspective write. |
| `readable` | The object exists and grants the perspective read. |
| `creatable` | A missing **folder** whose nearest existing ancestor grants create-folder. |
| `creatable_file` | A missing **file** whose folder grants write (or, if missing too, whose ancestor grants create-folder). |
| `unquoted_hijack` | Windows only. A space in the path where the folder holding `<prefix>.exe` is writable. |
| `writable_key` | Windows only. The field holds a registry key path; its DACL in `facts.reg_acls` grants the perspective registry-write (SetValue / CreateSubKey / WriteDAC / WriteOwner). |

"Writable" is relative to the **perspective** — see [[How It Works]]. Access that can't be determined (an object missing from the facts) is never a finding: unknown is not a vulnerability.

## Conventions and testing

- Rules about things that run (services, tasks) skip disabled ones; a separate low-severity rule reports a disabled-but-would-be-exploitable item so it still gets cleaned up.
- Rules about the collecting account's own groups and privileges require `$root.principal.is_admin` to be `false` — for an admin or root they're expected.
- Every rule needs at least one case in `tests/conformance/` that expects it to fire. The suite fails otherwise:

```
python -m unittest discover -s tests -t .
```

That shared-case requirement is what keeps the Python and browser engines in agreement. Read [`RULES.md`](https://github.com/magikh0e/privscope/blob/main/RULES.md) for the exact access model (bit mappings, path normalization, Linux folder traversal) before changing engine behaviour.
