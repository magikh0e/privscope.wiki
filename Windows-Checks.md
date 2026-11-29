# Windows Checks

41 rules in `privscope/rules/windows/`. Each has a stable ID (`PS-…`) so a finding lines up run to run, and each asks the same question: could someone who isn't admin use this to become admin? `python -m privscope rules` prints the full list with IDs and severities.

## Services

The classic service hijacks. A service running as SYSTEM whose executable **anyone can overwrite** is game over — replace the binary, restart, you're SYSTEM. privscope also flags a service **folder that accepts new files** (drop a DLL the service loads), an **unquoted path with a writable gap** (`C:\Program Files\...` where `C:\Program.exe` would win and you can write `C:\`), and a **missing executable a non-admin could create**. Disabled services are skipped, since nothing can start them until an admin re-enables them, and the service's own registry key is checked too (below).

## Scheduled tasks

Tasks that run as SYSTEM, a service account, or at highest privilege, whose program is **overwritable**, **missing but creatable**, or sits in a **writable folder**. A disabled task that *would* be exploitable gets a separate low-severity finding, so it still gets cleaned up before someone re-enables it.

## Logon programs

Machine-wide `HKLM` Run / RunOnce entries with the same problems — overwritable program, missing-but-creatable, a hijackable unquoted path, or a writable folder. These fire at the next logon.

## Registry hooks

Registry values that make another program load code: Image File Execution Options (and SilentProcessExit), `AppInit_DLLs`, `AppCertDlls`, Winlogon `Userinit` / `Shell` / `Taskman`, Active Setup `StubPath`, and LSA / print-monitor / netsh DLL registrations. privscope resolves each to the program it points at and flags the ones pointing at a file you could **overwrite or create** — so you could hijack an existing hook.

## Registry key DACLs

The other half of the registry story: keys a non-admin can **write to**, even when nothing is hooked there today. A writable **service key** lets you redirect that service's `ImagePath`; a writable **execution-hook key** lets you add a hook from scratch; a writable machine-wide **Run key** lets you add a logon program. This uses the registry rights model (SetValue / CreateSubKey / WriteDAC / WriteOwner), not file rights.

## System PATH

Writable directories on the machine `PATH`, and missing directories a non-admin could create — either lets you plant a command that a privileged process resolves by name.

## Policy

Registry settings that hand out privilege: `AlwaysInstallElevated` (install any MSI as SYSTEM), UAC switched off / no prompt / no secure desktop, remote UAC filtering off, WDigest cleartext credential caching, LSA protection off, Point and Print (printer-driver install as a user), WSUS over plain HTTP, and LM / NTLMv1.

## The account

When the collector ran as a non-admin, the privileges and groups that *already* amount to admin: `SeImpersonate`, `SeBackup`, `SeDebug`, `SeTakeOwnership` and friends, admin-equivalent groups, and `docker-users`. (For an admin or root these are expected, so they're not reported.)

## Credentials

Secret-bearing artifacts a non-admin can read or that got left behind: readable or leftover setup answer files (`Unattend.xml`, `sysprep.inf`), an autologon password sitting in the registry, and PowerShell history. Presence and metadata only — never the contents.

See [[How It Works]] for what "writable" means here, and [[Linux Checks]] for the other platform.
