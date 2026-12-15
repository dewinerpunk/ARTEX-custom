---
phase: "exploit"
name: pt-linux-containers
description: Linux privilege escalation, jail escapes, Docker/container breakout, namespaces and post-exploitation.
---

# pt-linux-containers — self-contained ARTEX topic skill

Source: ARTEX pentest references/ht-linux-containers.md (inlined because worker sandboxes cannot read /app/skills).

# HackTricks — Linux & Container Index

Paths relative to `references/hacktricks/linux-hardening/`.

**Entry points:** `linux-basics/linux-privilege-escalation/README.md` (the 95k master page) and
`main-system-information/linux-privilege-escalation-checklist.md` (condensed checklist).
For containers start at `containers-namespaces/container-security/README.md`.

---

## 1. Linux privilege escalation

| Page | Contents |
|------|----------|
| `linux-basics/linux-privilege-escalation/README.md` | System info, defenses, drives, processes, cron, services, timers, sockets, D-Bus, network, container-breakout checks |
| `main-system-information/linux-privilege-escalation-checklist.md` | Ordered checklist version |
| `main-system-information/sudo-command-abuse.md` | Sudo-allowed interpreters/editors |
| `interesting-files-permissions/suid-shared-library-and-linker-abuse.md` | Missing .so injection, writable lib dirs, RPATH/RUNPATH, LD_PRELOAD, SUID hardlink confusion |
| `interesting-files-permissions/ld.so.conf-example.md` | ld.so.conf privesc walkthrough |
| `interesting-files-permissions/linux-capabilities.md` | Every capability's abuse path (CAP_SYS_ADMIN/PTRACE/MODULE/DAC_*/CHOWN...), incl. in containers |
| `interesting-files-permissions/wildcards-spare-tricks.md` | tar/rsync/chown/7z/zip wildcard injection, tcpdump -z RCE, sudoers patterns |
| `interesting-files-permissions/write-to-root.md` | Turning arbitrary file write into root |
| `interesting-files-permissions/nfs-no_root_squash-misconfiguration-pe.md` | NFS no_root_squash |
| `interesting-files-permissions/selinux.md` | SELinux enumeration, policy analysis, hidden denials |
| `user-information/interesting-groups-linux-pe/README.md` | docker/lxd/disk/shadow/video/adm/staff/wheel group abuse |
| `user-information/interesting-groups-linux-pe/lxd-privilege-escalation.md` | lxd/lxc group escalation (offline) |
| `user-information/euid-ruid-suid.md` | UID semantics that matter for exploits |
| `user-information/ssh-forward-agent-exploitation.md` | SSH agent forwarding hijack |
| `main-system-information/kernel-modules-and-modprobe.md` | modprobe / module loading misconfigs |
| `processes-crontab-systemd-dbus/d-bus-enumeration-and-command-injection-privilege-escalation.md` | D-Bus enumeration and injection |
| `processes-crontab-systemd-dbus/payloads-to-execute.md` | Payload snippets for cron/service hijack |
| `network-information/socket-command-injection.md` | Root-owned UNIX socket abuse |
| `network-information/local-network-and-socket-triage.md` | Loopback service enum, local pivot, TLS keylogging |
| `main-system-information/filesystem-inodes-and-recovery.md` | Hardlink abuse, deleted-file recovery via FDs, debugfs |

### Kernel LPE case studies
`main-system-information/kernel-lpe-cves/posix-cpu-timers-toctou-cve-2025-38352.md` ·
`copy-fail-af_alg-splice-page-cache-overwrite-cve-2026-31431.md` ·
`linux-ptrace-exit-race-pidfd_getfd-fd-theft.md` ·
`vmware-tools-service-discovery-untrusted-search-path-cve-2025-41244.md`

## 2. Restriction / jail escapes

| Page | Contents |
|------|----------|
| `linux-basics/bypass-linux-restrictions/README.md` | Shell restriction bypasses, char-limited execution, bashsledding |
| `linux-basics/bypass-linux-restrictions/bypass-fs-protections-read-only-no-exec-distroless/README.md` | read-only / noexec / distroless execution |
| `linux-basics/bypass-linux-restrictions/bypass-fs-protections-read-only-no-exec-distroless/ddexec.md` | DDexec / EverythingExec memory-only execution |
| `main-system-information/escaping-from-limited-bash.md` | GTFOBins, chroot escapes, bash/python/lua jails |
| `linux-basics/linux-environment-variables.md` | Env vars useful for hacking |
| `linux-basics/useful-linux-commands.md` | Command cheatsheet incl. eBPF rootkit hunting, journald triage |

## 3. Containers

| Page | Contents |
|------|----------|
| `containers-namespaces/container-security/README.md` | What the container boundary actually is; how to read this section |
| `containers-namespaces/container-security/assessment-and-hardening.md` | Enumeration tools, triage questions, runtime baseline |
| `containers-namespaces/container-security/runtimes-and-engines.md` | OCI runtimes/engines/builders; why runtime identification matters |
| `containers-namespaces/container-security/privileged-containers.md` | Escape paths from `--privileged` |
| `containers-namespaces/container-security/sensitive-host-mounts.md` | /proc, /sys, /var, kubelet state, runtime sockets, writable hostPath |
| `containers-namespaces/container-security/runtime-api-and-daemon-exposure.md` | Docker/containerd API exposure abuse |
| `containers-namespaces/container-security/authorization-plugins.md` | Runtime authz plugin bypass |
| `containers-namespaces/container-security/image-security-and-secrets.md` | Registry trust, build-time and runtime secrets |
| `containers-namespaces/container-security/distroless.md` | Post-exploitation inside distroless |
| `containers-namespaces/containerd-ctr-privilege-escalation.md` · `runc-privilege-escalation.md` | ctr/runc escalation |

### Container protections (each page: operation, lab, misconfigurations, abuse, checks, defaults)
`container-security/protections/README.md` · `capabilities.md` · `seccomp.md` · `apparmor.md` · `selinux.md` ·
`cgroups.md` · `no-new-privileges.md` · `masked-paths.md` · `read-only-paths.md`

### Namespaces
`container-security/protections/namespaces/README.md` · `pid-namespace.md` · `mount-namespace.md` ·
`network-namespace.md` · `user-namespace.md` · `ipc-namespace.md` · `uts-namespace.md` ·
`cgroup-namespace.md` · `time-namespace.md`

## 4. Linux software targets

| Page | Contents |
|------|----------|
| `software-information/freeipa-pentesting.md` | FreeIPA enumeration and privesc |
| `software-information/splunk-lpe-and-persistence.md` | Universal Forwarder abuse, scripted-input persistence |
| `software-information/logstash.md` | Logstash privesc |
| `software-information/pam-pluggable-authentication-modules.md` | PAM backdooring (pam_unix hook) |
| `software-information/electron-cef-chromium-debugger-abuse.md` | Node inspector / CDP abuse → RCE |
| `software-information/android-rooting-frameworks-manager-auth-bypass-syscall-hook.md` | KernelSU/Magisk manager auth bypass |
| `network-information/cisco-vmanage.md` | vManage local triage + multiple root paths |
| `user-information/linux-active-directory.md` | Linux hosts joined to AD: enumeration, ticket handling |

## 5. Post-exploitation

| Page | Contents |
|------|----------|
| `post-exploitation/linux-post-exploitation/README.md` | PAM password sniffing, GPG loot, $HOME credential artifacts, container env harvesting, systemd creds, BPFDoor-style backdoors |

> Reverse shells, tunneling, and exfiltration live in `ht-recon-network.md`.

