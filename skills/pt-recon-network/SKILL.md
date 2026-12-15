---
phase: "recon"
name: pt-recon-network
description: Recon and network attack-surface checklist: OSINT, subdomain/port enumeration, Wi-Fi, pivoting, sandbox escapes, fuzzing. Invoke for recon or network-service mapping.
---

# pt-recon-network — self-contained ARTEX topic skill

Source: ARTEX pentest references/ht-recon-network.md (inlined because worker sandboxes cannot read /app/skills).

# HackTricks — Recon, Network, Delivery & Forensics Index

Paths relative to `references/hacktricks/`. Covers `generic-methodologies-and-resources/` (84 pages)
and `generic-hacking/` (12 pages).

---

## 1. External recon / OSINT

| Page | Contents |
|------|----------|
| `generic-methodologies-and-resources/external-recon-methodology/README.md` | Full chain: asset discovery, domains, subdomains, IPs, web-server hunting, public cloud assets, emails, credential/secret leaks, public code vulns, automation |
| `generic-methodologies-and-resources/external-recon-methodology/github-leaked-secrets.md` | GitHub dorks + leak hunting |
| `generic-methodologies-and-resources/external-recon-methodology/wide-source-code-search.md` | Cross-platform code search methodology and blind spots |
| `generic-methodologies-and-resources/external-recon-methodology/database-leaks.md` | Breach search engines and enumeration tools |
| `generic-methodologies-and-resources/threat-modeling.md` | Threat modeling before testing |
| `generic-methodologies-and-resources/pentesting-methodology.md` | The overall HackTricks engagement flow |
| `generic-hacking/search-exploits.md` | Finding public exploits for a fingerprinted version |

> `references/recon.md` in this skill is the primary recon playbook; use these pages for HackTricks-specific
> tooling detail and the cloud-asset/leak sections.

## 2. Network pentesting

| Page | Contents |
|------|----------|
| `generic-methodologies-and-resources/pentesting-network/README.md` | Host discovery inside/outside, scanning, sniffing, LAN attacks, spoofing, Bluetooth L2CAP/ATT/GATT |
| `generic-methodologies-and-resources/pentesting-network/nmap-summary-esp.md` | Nmap parameter reference + speed tuning + static build |
| `generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md` | Responder/Inveigh poisoning + NTLM and Kerberos relay |
| `generic-methodologies-and-resources/pentesting-network/pentesting-ipv6.md` | IPv6 discovery and local-network attacks |
| `generic-methodologies-and-resources/pentesting-network/dhcpv6.md` | DHCPv6 offensive notes |
| `generic-methodologies-and-resources/pentesting-network/lateral-vlan-segmentation-bypass.md` | VLAN hopping with and without switch CLI |
| `generic-methodologies-and-resources/pentesting-network/glbp-and-hsrp-attacks.md` · `eigrp-attacks.md` | FHRP hijacking, EIGRP route injection/blackhole |
| `generic-methodologies-and-resources/pentesting-network/spoofing-ssdp-and-upnp-devices.md` | EvilSSDP |
| `generic-methodologies-and-resources/pentesting-network/network-protocols-explained-esp.md` | Protocol primer (mDNS, SSDP, WSD, RADIUS, SMB, LDAP, AD) |
| `generic-methodologies-and-resources/pentesting-network/ids-evasion.md` | TTL/fragment/checksum/overlap evasion |
| `generic-methodologies-and-resources/pentesting-network/telecom-network-exploitation.md` | GTP/SS7/Diameter, 5G NAS, PFCP hijack, SBI fuzzing |
| `generic-methodologies-and-resources/pentesting-network/webrtc-dos.md` | WebRTC DoS |

### Wi-Fi
`generic-methodologies-and-resources/pentesting-wifi/README.md` (WPS/WEP/WPA-PSK/WPA-Enterprise, evil twin, KARMA/MANA, Wi-Fi Direct) ·
`evil-twin-eap-tls.md` (EAP identity leak, broken server validation) ·
`enable-nexmon-monitor-and-injection-on-android.md`

## 3. Delivery: phishing & social engineering

| Page | Contents |
|------|----------|
| `generic-methodologies-and-resources/phishing-methodology/README.md` | Domain selection, GoPhish, mail server/SPF-DKIM-DMARC setup, cloning, MFA phishing, detection evasion checks |
| `generic-methodologies-and-resources/phishing-methodology/detecting-phising.md` | Defender view of the same |
| `generic-methodologies-and-resources/phishing-methodology/homograph-attacks.md` | Homoglyph domains |
| `generic-methodologies-and-resources/phishing-methodology/clone-a-website.md` | wget/goclone/SET |
| `generic-methodologies-and-resources/phishing-methodology/phishing-documents.md` | Office/ODT macros, HTA, LNK loaders, NTLM-theft files, JS/VBS droppers |
| `generic-methodologies-and-resources/phishing-methodology/clipboard-hijacking.md` | ClickFix / ClearFake pastejacking chains |
| `generic-methodologies-and-resources/phishing-methodology/discord-invite-hijacking.md` | Invite hijack flow |
| `generic-methodologies-and-resources/phishing-methodology/mobile-phishing-malicious-apps.md` | Android/iOS malicious app distribution |
| `generic-methodologies-and-resources/phishing-methodology/ai-agent-abuse-local-ai-cli-tools-and-mcp.md` | Repo-controlled config poisoning of local AI CLIs, MCP capability extension, remote MCP pentesting |
| `generic-methodologies-and-resources/phishing-methodology/ai-agent-mode-phishing-abusing-hosted-agent-browsers.md` | AI-in-the-middle via shared prompts, agentic-browser prompt injection |

> Scope gate: phishing/social engineering is out of scope on most bug-bounty programs and many pentests.
> Confirm explicit written authorization before using this section.

## 4. Post-RCE plumbing

| Page | Contents |
|------|----------|
| `generic-hacking/reverse-shells/linux.md` · `windows.md` | Reverse shell one-liners per interpreter/LOLBAS |
| `generic-hacking/reverse-shells/full-ttys.md` | TTY upgrade, ReverseSSH, Penelope |
| `generic-hacking/reverse-shells/msfvenom.md` | msfvenom payload cheatsheet |
| `generic-hacking/reverse-shells/expose-local-to-the-internet.md` | ngrok/cloudflared/frp/Tailscale/Serveo + OPSEC notes |
| `generic-hacking/tunneling-and-port-forwarding.md` | SSH, sshuttle, chisel, ligolo-ng, socat, plink, netsh, reGeorg, meterpreter |
| `generic-hacking/exfiltration.md` | HTTP/webhooks/rclone/FTP/SMB/SCP/ICMP/DNS/DoH/SMTP channels + whitelisted domains |
| `generic-hacking/brute-force.md` | Default creds, wordlist building, per-service brute force, hashcat masks |
| `generic-hacking/esim-javacard-exploitation.md` | eSIM/Java Card type confusion, cloning |

## 5. Sandbox escapes & language tricks

| Page | Contents |
|------|----------|
| `generic-methodologies-and-resources/python/bypass-python-sandboxes/README.md` | The full Python jail-escape corpus: builtins recovery, no-call execution, encodings, pickle |
| `generic-methodologies-and-resources/python/bypass-python-sandboxes/js2py-sandbox-escape-cve-2024-28397.md` | Js2Py escape |
| `generic-methodologies-and-resources/python/bypass-python-sandboxes/load_name-load_const-opcode-oob-read.md` | Opcode OOB read |
| `generic-methodologies-and-resources/python/bypass-python-sandboxes/reportlab-xhtml2pdf-triple-brackets-expression-evaluation-rce-cve-2023-33733.md` | ReportLab/xhtml2pdf RCE |
| `generic-methodologies-and-resources/python/class-pollution-pythons-prototype-pollution.md` | Python class pollution |
| `generic-methodologies-and-resources/python/python-internal-read-gadgets.md` | Read gadgets from internal objects |
| `generic-methodologies-and-resources/python/keras-model-deserialization-rce-and-gadget-hunting.md` | Keras/.h5 Lambda RCE, allowlist gadget hunting |
| `generic-methodologies-and-resources/python/pyscript.md` | PyScript pentesting |
| `generic-methodologies-and-resources/python/basic-python.md` · `web-requests.md` · `bruteforce-hash-few-chars.md` · `venv.md` | Support pages |
| `generic-methodologies-and-resources/lua/bypass-lua-sandboxes/README.md` | Lua sandbox escape in embedded VMs/game clients |

## 6. Fuzzing

`generic-methodologies-and-resources/fuzzing.md` — grammar vs mutational, corpus diversity, comparison-aware
mutation, stateful sequences, snapshot fuzzing, harness introspection, target selection.

## 7. Forensics & DFIR (useful for blue-team deliverables and CTF)

| Page | Contents |
|------|----------|
All paths below start with `generic-methodologies-and-resources/basic-forensic-methodology/`.

| Page | Contents |
|------|----------|
| `README.md` | Forensic workflow index |
| `image-acquisition-and-mount.md` · `partitions-file-systems-carving/README.md` · `partitions-file-systems-carving/file-data-carving-recovery-tools.md` | Imaging, filesystems, carving |
| `memory-dump-analysis/README.md` · `memory-dump-analysis/volatility-cheatsheet.md` | Memory analysis |
| `pcap-inspection/README.md` · `pcap-inspection/wireshark-tricks.md` · `pcap-inspection/suricata-and-iptables-cheatsheet.md` · `pcap-inspection/usb-keystrokes.md` · `pcap-inspection/wifi-pcap-analysis.md` · `pcap-inspection/dnscat-exfiltration.md` | Network forensics |
| `linux-forensics.md` · `windows-forensics/README.md` · `windows-forensics/interesting-windows-registry-keys.md` · `docker-forensics.md` | Host forensics |
| `malware-analysis.md` · `adaptixc2-config-extraction-and-ttps.md` · `android-malware-post-exploitation.md` | Malware triage |
| `anti-forensic-techniques.md` · `file-integrity-monitoring.md` | Anti-forensics and FIM blind spots |
| `specific-software-file-type-tricks/README.md` | Per-format siblings in that directory: `.pyc.md`, `pdf-file-analysis.md`, `png-tricks.md`, `zips-tricks.md`, `office-file-analysis.md`, `browser-artifacts.md`, `local-cloud-storage.md`, `discord-cache-forensics.md`, `video-and-audio-file-analysis.md`, `desofuscation-vbs-cscript.exe.md`, `structural-file-format-exploit-detection.md`, `mach-o-entitlements-and-ipsw-indexing.md`, `svg-font-glyph-analysis-and-web-drm-deobfuscation.md` |
| `ios-backup-forensics.md` | iOS backup triage |
| `generic-methodologies-and-resources/side-channel-attacks-on-messaging-protocols.md` | E2EE delivery-receipt side channels |

