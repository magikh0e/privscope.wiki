# How It Works

## Two halves, on purpose

privscope is split so the part that touches the host stays small and quiet, while every judgment happens somewhere else:

- The **collector** records raw facts — ACLs, service and task definitions, registry keys and their DACLs, sudo rules, file modes, capabilities — and writes them to JSON. It decides nothing. It never writes to the target, never restarts a service, never does a "can I write here?" test write, and never reads the *contents* of a secret file (for answer files, autologon, shadow, SSH keys and the like it records the path and metadata only).
- The **analyzer** reads that JSON offline and applies the rules. It's where "is this writable by a non-admin?" gets decided.

Keeping all the privilege-escalation-shaped logic off the target matters for two reasons. On an engagement I don't want escalation logic running on a box I'm assessing. And because the facts and the verdicts are separate, I can change a rule, or add one, and re-judge an old collection without going back to the host.

## Whose access counts: perspectives

A finding only means something relative to *who* could abuse it. That's the perspective:

- **`principal`** — the account that ran the collector. This is "what can *I*, right now, reach?"
- **`standard-user`** — any ordinary account: on Windows any non-admin (Everyone, Users, Authenticated Users, …); on Linux anyone who isn't root. This is "what could *any* normal user here reach?"
- **`auto`** (the default) — `standard-user` when the collector ran elevated or as root, otherwise `principal`. So an elevated collection is still judged as an ordinary user would experience it.

Two platform details fall out of this:

- **Windows filtered admin.** If the collector ran as an administrator but *without* elevation (a UAC split token), the `principal` view shows what non-elevated code in that session can reach without a UAC prompt — the silent elevation paths.
- **Linux non-root owners.** The `standard-user` view counts files owned by a non-root user, or writable by a non-root group, even when "other" bits wouldn't allow it. That's why a root cron job that runs a script owned by an ordinary user is a finding: whoever owns the file can change what root runs.

## The access model, briefly

Each recorded object is either a Windows DACL or Linux file metadata, and the analyzer asks the same question of both — does the perspective get **write**, **read**, or **create** here?

- **Windows** maps the ACEs (names like `Modify` or raw rights integers, generic bits expanded) to effective bits, allowed minus denied. Change-permissions and take-ownership count as write everywhere, because either one lets the holder grant themselves the rest. Registry keys use the registry rights model instead (SetValue / CreateSubKey / WriteDAC / WriteOwner), which is how the `writable_key` checks find a service or hook key you could rewrite from scratch.
- **Linux** reads the octal mode against the actor (owner / group / other, or root), and then requires that same actor to have the search bit on *every* folder above the object up to `/` — a file you could write is no use if you can't traverse into its directory.

A missing or unreadable object grants nothing: unknown is never reported as a finding.

The full, exact contract — every operator, how paths are normalized, how creatable-but-missing is decided — is in [[Writing Rules]] and in [`RULES.md`](https://github.com/magikh0e/privscope/blob/main/RULES.md).

Next: [[Windows Checks]] or [[Linux Checks]] for what all this is applied to.
