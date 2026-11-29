# Linux Checks

37 rules in `privscope/rules/linux/`. Stable IDs (`PL-…`), same question as the Windows set: could an ordinary account use this to become root? `python -m privscope rules` lists them all. The Linux collector sticks to POSIX `sh`, `awk`, `find` and `stat`, so these run the same on a full distro, an Alpine container and a BusyBox appliance.

## setuid and capabilities

Writable setuid / setgid programs (overwrite one and it runs as its owner), setuid-root programs that can **run commands or write files** (a shell-capable setuid binary is a root shell), setuid files **outside the system folders** (where they don't belong), and file capabilities that lead to root — `cap_setuid` on an interpreter is as good as setuid-root.

## cron, systemd and boot

Root jobs and services whose program is **overwritable**, **replaceable through its folder**, or **missing but creatable**; writable unit files; writable init scripts and `rc.local`. A root cron job that runs a script owned by an ordinary user counts here too — whoever owns the file can change what root runs (see the `standard-user` perspective in [[How It Works]]).

## root's PATH

Writable, creatable, relative or empty entries in the paths root actually uses: sudo's `secure_path`, `/etc/environment`, `/etc/login.defs`, cron's `PATH`, and the Windows `PATH` leaking into WSL. Any of these lets you plant a command root runs by name.

## Files root relies on

Writable `passwd` / `group` / `shadow` / `sudoers` / PAM config, readable password hashes, writable cron / systemd / loader configuration and shell startup files, and a readable `/root`. These are the files where write access *is* the escalation.

## Loader, NFS and sockets

Writable preloaded libraries and loader folders (`/etc/ld.so.preload`, `ld.so.conf.d`), `no_root_squash` NFS exports, and writable Docker / Podman / containerd sockets — a writable engine socket is a trivial host-root container.

## sudo

Passwordless sudo for anything, or for a program that can start a shell; rules that run a **writable** program; wildcards; and `LD_PRELOAD` and friends kept through `env_keep`. These come from `sudo -n -l` on the collecting account, and from parsing sudoers directly when the collector ran as root.

## The account

Group memberships that are root-equivalent: `docker`, `lxd`, `incus`, `disk`, `libvirt`, plus `shadow` and `adm` (which read secrets). Reported only when the collector ran as a non-admin.

## Credentials

Other accounts' readable SSH keys, cloud / database / git credential files, and shell history — path and metadata only, never contents.

See [[How It Works]] for the owner/group/other and folder-traversal model behind these, and [[Windows Checks]] for the other platform.
