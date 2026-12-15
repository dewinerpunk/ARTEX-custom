---
phase: "exploit"
name: pt-windows-ad
description: Windows and Active Directory testing: AD recon, Kerberoast/AS-REP, ADCS ESC, lateral movement, credential dumping, local privesc.
---

# pt-windows-ad — self-contained ARTEX topic skill

Source: ARTEX pentest references/ht-windows-ad.md (inlined because worker sandboxes cannot read /app/skills).

# HackTricks — Windows & Active Directory Index

Paths relative to `references/hacktricks/windows-hardening/`.

**Entry points:** `active-directory-methodology/README.md` (the AD kill chain, staged by what you hold:
nothing → creds → privileged creds → forest) and `checklist-windows-privilege-escalation.md` (local privesc checklist).

---

## 1. AD recon & enumeration

| Page | Contents |
|------|----------|
| `active-directory-methodology/README.md` | Master page: recon with no creds, enumeration with creds, privesc, post-ex, trusts, AD→Azure |
| `active-directory-methodology/bloodhound.md` | BloodHound, AD Explorer, ADRecon, Group3r, PingCastle |
| `active-directory-methodology/adws-enumeration.md` | ADWS collection (SoaPy, SOAPHound, ADWSDomainDump) — stealth LDAP alternative |
| `basic-powershell-for-pentesters/powerview.md` | PowerView/SharpView query cookbook |
| `basic-powershell-for-pentesters/README.md` | PS basics, download-and-exec, history, AppLocker/CLM context |
| `basic-cmd-for-pentesters.md` | cmd.exe enum one-liners, ADS cheatsheet |
| `active-directory-methodology/kerberos-authentication.md` | Attacker-relevant Kerberos internals + error → attack mapping |
| `active-directory-methodology/security-descriptors.md` | Security descriptor abuse |
| `active-directory-methodology/privileged-groups-and-token-privileges.md` | Account Operators, Backup Operators, DnsAdmins, Exchange Windows Permissions, Hyper-V Admins, GPO creators |

## 2. Credential access (no/low privilege)

| Page | Contents |
|------|----------|
| `active-directory-methodology/password-spraying.md` | Spraying AD, OWA, M365/Entra, Google, Okta |
| `active-directory-methodology/asreproast.md` | AS-REP roasting incl. without credentials |
| `active-directory-methodology/kerberoast.md` | Kerberoasting |
| `active-directory-methodology/TimeRoasting.md` | Unauth NTP-based roasting with NetExec + hashcat |
| `active-directory-methodology/printers-spooler-service-abuse.md` | Coercion: PrinterBug, PetitPotam-class, PrivExchange, NTLMv1 cracking |
| `active-directory-methodology/ad-information-in-printers.md` | Printer pass-back credential capture |
| `ntlm/README.md` | NTLM internals, PtH, relay, Responder, Internal Monologue |
| `ntlm/places-to-steal-ntlm-creds.md` | File/UI primitives that leak NTLM |
| `active-directory-methodology/ad-dns-records.md` | ADIDNS spoofing for relay positioning |

## 3. AD privilege escalation

| Page | Contents |
|------|----------|
| `active-directory-methodology/acl-persistence-abuse/README.md` | GenericAll/GenericWrite/WriteDACL/WriteOwner/ForceChangePassword/DCSync rights, GPO delegation |
| `active-directory-methodology/acl-persistence-abuse/shadow-credentials.md` | msDS-KeyCredentialLink abuse |
| `active-directory-methodology/acl-persistence-abuse/BadSuccessor.md` + `badsuccessor-dmsa-migration-abuse.md` | dMSA migration abuse |
| `active-directory-methodology/golden-dmsa-gmsa.md` | Offline gMSA/dMSA password derivation |
| `active-directory-methodology/unconstrained-delegation.md` | Unconstrained delegation → DC compromise |
| `active-directory-methodology/constrained-delegation.md` | S4U2Proxy abuse |
| `active-directory-methodology/resource-based-constrained-delegation.md` | RBCD incl. cross-domain/forest |
| `active-directory-methodology/laps.md` | LAPS read, LAPSToolkit, persistence |
| `active-directory-methodology/abusing-ad-mssql.md` | MSSQL links → domain movement, xp_cmdshell |
| `active-directory-methodology/sccm-management-point-relay-sql-policy-secrets.md` | MP relay → OSD policy secret extraction, PXE harvesting |
| `active-directory-methodology/lansweeper-security.md` | Credential harvest, secret decryption, deployment → SYSTEM |
| `active-directory-methodology/printnightmare.md` | Spooler RCE/LPE |
| `active-directory-methodology/kerberos-double-hop-problem.md` | Double-hop workarounds |
| `active-directory-methodology/ldap-signing-and-channel-binding.md` | What relay hardening blocks (know before relaying) |

## 4. AD CS (certificates)

| Page | Contents |
|------|----------|
| `active-directory-methodology/ad-certificates/README.md` (and `ad-certificates.md`) | Enrollment + certificate authentication primer |
| `active-directory-methodology/ad-certificates/domain-escalation.md` | ESC1-ESC11 in full, incl. NTLM relay to AD CS (ESC8), weak mappings (ESC9/ESC10) |
| `active-directory-methodology/ad-certificates/certificate-theft.md` | THEFT1-THEFT5 (crypto APIs, DPAPI, PKINIT UnPAC) |
| `active-directory-methodology/ad-certificates/account-persistence.md` | PERSIST1-PERSIST5, altSecurityIdentities mapping, 2025 strong-mapping impact |
| `active-directory-methodology/ad-certificates/domain-persistence.md` | Golden Certificate, rogue CA trust, DPERSIST3 |

## 5. Domain compromise & persistence

| Page | Contents |
|------|----------|
| `active-directory-methodology/dcsync.md` | DCSync replication abuse |
| `active-directory-methodology/golden-ticket.md` · `silver-ticket.md` · `diamond-ticket.md` | Ticket forging variants |
| `active-directory-methodology/pass-the-ticket.md` · `over-pass-the-hash-pass-the-key.md` | PtT / PtK |
| `active-directory-methodology/sid-history-injection.md` | Cross-domain escalation via SID history |
| `active-directory-methodology/dcshadow.md` | Rogue DC replication |
| `active-directory-methodology/skeleton-key.md` · `custom-ssp.md` · `dsrm-credentials.md` | LSASS-level persistence |
| `active-directory-methodology/ad-dynamic-objects-anti-forensics.md` | dynamicObject anti-forensics, self-deleting computers, AdminSDHolder pollution |
| `active-directory-methodology/external-forest-domain-one-way-outbound.md` · `external-forest-domain-oneway-inbound.md` | Trust traversal both directions |

## 6. Lateral movement

| Page | Contents |
|------|----------|
| `lateral-movement/psexec-and-winexec.md` | PsExec/SMBExec/ScExec mechanics + OPSEC |
| `lateral-movement/wmiexec.md` · `dcomexec.md` · `atexec.md` · `scmexec.md` · `rdpexec.md` | Alternative exec channels |
| `lateral-movement/winrm.md` | WinRM movement, relay to WS-Man |
| `active-directory-methodology/rdp-sessions-abuse.md` | RDP process injection, RDPInception, shadow RDP, CredUI abuse |

## 7. Windows local privilege escalation

| Page | Contents |
|------|----------|
| `windows-local-privilege-escalation/README.md` | The 100k master page: services, registry, DLL/PATH hijack, AlwaysInstallElevated, WSUS, autoruns, tokens |
| `checklist-windows-privilege-escalation.md` | Condensed checklist |
| `windows-local-privilege-escalation/privilege-escalation-abusing-tokens.md` | Token privilege table (SeImpersonate, SeBackup, SeDebug, ...) |
| `windows-local-privilege-escalation/seimpersonate-from-high-to-system.md` · `sedebug-+-seimpersonate-copy-token.md` | Token-copy SYSTEM paths |
| `windows-local-privilege-escalation/roguepotato-and-printspoofer.md` · `juicypotato.md` | Potato family |
| `windows-local-privilege-escalation/from-high-integrity-to-system-with-name-pipes.md` · `named-pipe-client-impersonation.md` | Named-pipe impersonation + coercion triggers |
| `windows-local-privilege-escalation/local-ntlm-reflection-via-smb-arbitrary-port.md` | Local NTLM reflection |
| `windows-local-privilege-escalation/dll-hijacking/README.md` | Finding/exploiting missing DLLs + case studies |
| `windows-local-privilege-escalation/dll-hijacking/writable-sys-path-dll-hijacking-privesc.md` · `advanced-html-staged-dll-sideloading.md` | Sideloading variants |
| `windows-local-privilege-escalation/com-hijacking.md` | TreatAs + TypeLib hijacking |
| `windows-local-privilege-escalation/appenddata-addsubdirectory-permission-over-service-registry.md` | Partial-write registry service abuse |
| `windows-local-privilege-escalation/service-triggers.md` | Service trigger enumeration and activation |
| `windows-local-privilege-escalation/privilege-escalation-with-autorun-binaries.md` | Autoruns, scheduled tasks, writable folders |
| `windows-local-privilege-escalation/abusing-auto-updaters-and-ipc.md` | Enterprise updater/IPC abuse (Netskope/ASUS/MSI patterns), localhost CSRF |
| `windows-local-privilege-escalation/leaked-handle-exploitation.md` | Handle leak exploitation |
| `windows-local-privilege-escalation/uiaccess-admin-protection-bypass.md` | Admin Protection escape via UIAccess |
| `windows-local-privilege-escalation/secure-desktop-accessibility-registry-propagation-regpwn.md` | RegPwn registry-link + oplock race |
| `windows-local-privilege-escalation/telephony-tapsrv-arbitrary-dword-write-to-rce.md` | TapiSrv DWORD write → RCE |
| `windows-local-privilege-escalation/windows-registry-hive-exploitation.md` · `arbitrary-kernel-rw-token-theft.md` · `kernel-race-condition-object-manager-slowdown.md` | Kernel-level primitives |
| `windows-local-privilege-escalation/access-tokens.md` · `integrity-levels.md` · `acls-dacls-sacls-aces.md` | Theory needed for the above |
| `windows-local-privilege-escalation/create-msi-with-wix.md` · `msi-wrapper.md` · `windows-c-payloads.md` | Payload construction (UAC bypasses, AMSI/ETW patch, PPL child) |
| `windows-local-privilege-escalation/notepad-plus-plus-plugin-autoload-persistence.md` | Plugin autoload persistence |
| `authentication-credentials-uac-and-efs/README.md` | AppLocker, Defender, EFS, gMSA, LAPS, CLM, SSPI, UAC overview |
| `authentication-credentials-uac-and-efs/uac-user-account-control.md` | UAC internals + bypass catalogue |
| `protocol-handler-shell-execute-abuse.md` | ShellExecute abuse via markdown renderers |

## 8. Credential dumping & protections

| Page | Contents |
|------|----------|
| `stealing-credentials/README.md` | LSASS dumping (incl. PPLBlade, LalsDumper), SAM/SYSTEM, NTDS.dit, LaZagne, SSMS/hMailServer secrets |
| `stealing-credentials/credentials-mimikatz.md` | Mimikatz option reference |
| `stealing-credentials/credentials-protections.md` | WDigest, LSA PPL, Credential Guard, RestrictedAdmin, Protected Users |
| `stealing-credentials/wts-impersonator.md` | WTS session impersonation |
| `windows-local-privilege-escalation/dpapi-extracting-passwords.md` | DPAPI vaults, masterkeys, triage |

## 9. Evasion & C2

| Page | Contents |
|------|----------|
| `av-bypass.md` | AV evasion methodology, DLL sideloading/proxying, direct/indirect syscalls, AMSI/ETW, obfuscation, MoTW |
| `cobalt-strike.md` | Beacon operations, token games, PtH, injection OPSEC |
| `mythic.md` | Mythic + Apollo/Poseidon agents |

> Authorization gate: sections 8-9 are for engagements whose scope explicitly permits credential dumping
> and defensive-control evasion. Confirm before use.

