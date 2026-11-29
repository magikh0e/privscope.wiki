# FAQ

**How is it different from winPEAS or linPEAS?**
Those are built for the person doing the escalating and do their analysis on the target. privscope collects facts on the target and does the analysis offline. It tells you how to *fix* each finding, keeps stable rule IDs so you can compare one run with the next, and never reads secret files.

**Does the collector change anything?**
No. No writes, no service restarts, no test writes, no judgments on the host. It records raw ACLs, modes, SIDs and ids; the analyzer decides what's exploitable. The one documented side effect is on Linux: it runs `sudo -n -l` to learn your sudo rules (never prompting), which sudo logs — pass `--no-sudo` to skip it.

**Does it read my passwords or secrets?**
No. For answer files, autologon entries, shadow, SSH keys, credential files and shell history it records the path, size and timestamps — enough to flag that a secret is readable — but never the contents.

**Does it need admin or root?**
No, but it sees more with it. Run it as an ordinary account for the realistic view of what that account can reach, or elevated / as root for the most complete picture. Either way the analyzer judges access as a normal user would have it. See [[Getting Started]].

**Do I need to install anything?**
On the target, no — the Windows collector is PowerShell 5.1/7 and the Linux collector is POSIX `sh` + `awk` + `find` + `stat`. For the analyzer you need Python 3.9+, standard library only, with no third-party packages.

**What does it not check yet?**
On Windows, a service's control-manager security descriptor directly (it checks who can rewrite the service's registry key, which is the usual way in, but not the descriptor itself) and COM server hijacks. On Linux, ACLs set with `setfacl`. And missing patches: the collectors record the OS and kernel versions, and matching those against known local-privesc CVEs is planned via [cvescope](https://github.com/magikh0e/cvescope).

**Can it generate exploit code?**
Only for authorized detection testing, and only if you ask. `privscope attack` turns real findings into gated test scripts for validating your host IDS/IPS — see [[Detection Test Packs]]. The collector and analyzer never run a technique.

**Is it free?**
Yes — GPL-3.0-or-later, source on [GitHub](https://github.com/magikh0e/privscope).
