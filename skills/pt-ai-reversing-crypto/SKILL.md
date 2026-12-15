---
phase: "assess→exploit"
name: pt-ai-reversing-crypto
description: AI/LLM security, binary exploitation, macOS hardening, reverse engineering, crypto/CTF and hardware attack indexes.
---

# pt-ai-reversing-crypto — self-contained ARTEX topic skill

Source: ARTEX pentest references/ht-misc.md (inlined because worker sandboxes cannot read /app/skills).

# HackTricks — AI, Binary, macOS, Crypto, Hardware Index

Paths relative to `references/hacktricks/`.

---

## 1. AI / LLM security (`AI/`, 25 pages)

| Page | Contents |
|------|----------|
| `AI/README.md` | Section map: ML algorithms vs AI security |
| `AI/AI-Prompts.md` | The main offensive page: prompt-injection taxonomy (direct, context manipulation, text alteration), agentic browsing/search injection + redirector exfil, prompt-WAF bypass, Copilot hidden-markup and YOLO-mode injection, coding-agent harness persistence (hooks/rules files), transcript JSON injection |
| `AI/AI-Risk-Frameworks.md` | OWASP ML Top 10, Google SAIF, MITRE ATLAS, LLMJacking, self-hosted inference hardening, phantom-squatting supply chain |
| `AI/AI-MCP-Servers.md` | MCP protocol, building a server, MCP vulnerability classes |
| `AI/AI-Models-RCE.md` | Model file formats → RCE (PyTorch pickle etc.), model path traversal |
| `AI/Web-Black-Box-AI-Pentester-Bots.md` | Designing agentic web pentesters: observability, orchestrator, adversarial validator, high-signal heuristics |
| `AI/AI-Assisted-Fuzzing-and-Vulnerability-Discovery.md` | LLM seed generation, grammar evolution, agent PoV generation, AI-guided patching |
| `AI/AI-Burp-MCP.md` | Burp + MCP LLM-assisted traffic review, passive-review prompt pack |
| `AI/KYC-Bypass-Using-AI.md` | KYC/liveness bypass chain and testing angles |
| `AI/AI-Deep-Learning.md`, `AI-Supervised-Learning-Algorithms.md`, `AI-Unsupervised-Learning-Algorithms.md`, `AI-Reinforcement-Learning-Algorithms.md`, `AI-Model-Data-Preparation-and-Evaluation.md` | ML background (RL page includes attack vectors on RL systems) |
| `AI/AI-llm-architecture/README.md` | LLM internals; siblings `0.-basic-llm-concepts.md`, `1.-tokenizing.md`, `2.-data-sampling.md`, `3.-token-embeddings.md`, `4.-attention-mechanisms.md`, `5.-llm-architecture.md`, `6.-pre-training-and-loading-models.md`, `7.0.-lora-improvements-in-fine-tuning.md`, `7.1.-fine-tuning-for-classification.md`, `7.2.-fine-tuning-to-follow-instructions.md` |
| `todo/test-llms.md` | Running/testing models locally and online |

> Cross-ref: prompt injection against agent harnesses and MCP servers is also covered in
> `generic-methodologies-and-resources/phishing-methodology/ai-agent-abuse-local-ai-cli-tools-and-mcp.md`
> and `generic-methodologies-and-resources/phishing-methodology/ai-agent-mode-phishing-abusing-hosted-agent-browsers.md`
> (see `ht-recon-network.md`).

---

## 2. Binary exploitation (`binary-exploitation/`, 102 pages)

### Methodology & tooling
`basic-stack-binary-exploitation-methodology/README.md` · `elf-tricks.md` (program headers, relocations, TLS, auxv) ·
`tools/README.md` (gdb/ghidra/objdump/IDA) · `tools/pwntools.md`

### Stack
`stack-overflow/README.md` · `stack-overflow/ret2win/README.md` + `stack-overflow/ret2win/ret2win-arm64.md` ·
`stack-overflow/stack-shellcode/README.md` + `stack-overflow/stack-shellcode/stack-shellcode-arm64.md` ·
`stack-pivoting.md` · `pointer-redirecting.md` · `uninitialized-variables.md` · `array-indexing.md` ·
`integer-overflow-and-underflow.md` · `windows-seh-overflow.md` · `windows-exploiting-basic-guide-oscp-lvl.md`

### ROP family
`rop-return-oriented-programing/README.md` (ROP/JOP, x86/x64/ARM64, stack pivot) · `ret2lib/README.md` +
`one-gadget.md` + `ret2lib-printf-leak-arm64.md` + `rop-leaking-libc-address/README.md` + `rop-leaking-libc-template.md` ·
`rop-syscall-execv/README.md` + `ret2syscall-arm64.md` · `ret2csu.md` · `ret2dlresolve.md` · `ret2esp-ret2reg.md` ·
`ret2vdso.md` · `srop-sigreturn-oriented-programming/README.md` + `srop-arm64.md` · `brop-blind-return-oriented-programming.md`

### Format strings
`format-strings/README.md` · `format-strings-arbitrary-read-example.md` · `format-strings-template.md`

### Heap (glibc)
`libc-heap/README.md` · `bins-and-memory-allocations.md` · `heap-overflow.md` · `off-by-one-overflow.md` ·
`double-free.md` · `use-after-free/README.md` + `first-fit.md` · `overwriting-a-freed-chunk.md` ·
`tcache-bin-attack.md` · `fast-bin-attack.md` · `unsorted-bin-attack.md` · `large-bin-attack.md` · `unlink-attack.md` ·
`house-of-force.md` · `house-of-spirit.md` · `house-of-lore.md` · `house-of-orange.md` · `house-of-einherjar.md` ·
`house-of-rabbit.md` · `house-of-roman.md` · `gnu-obstack-function-pointer-hijack.md` ·
`libc-heap/heap-memory-functions/malloc-and-sysmalloc.md` · `libc-heap/heap-memory-functions/free.md` ·
`libc-heap/heap-memory-functions/unlink.md` · `libc-heap/heap-memory-functions/heap-functions-security-checks.md`

### Arbitrary write → exec
`arbitrary-write-2-exec/aw2exec-got-plt.md` · `aw2exec-__malloc_hook.md` · `aw2exec-__printf_arginfo_table.md` ·
`www2exec-.dtors-and-.fini_array.md` · `www2exec-atexit.md` · `aw2exec-sips-icc-profile.md`

### Protections & bypasses
`common-binary-protections-and-bypasses/`: `aslr/README.md` + `ret2plt.md` + `ret2ret.md` · `pie/README.md` +
`bypassing-canary-and-pie.md` · `stack-canaries/README.md` + `bf-forked-stack-canaries.md` + `print-stack-canary.md` ·
`no-exec-nx.md` · `relro.md` · `cet-and-shadow-stack.md` · `libc-protections.md` · `memory-tagging-extension-mte.md`

### Kernel / hypervisor / browser
`linux-kernel-exploitation/af-unix-msg-oob-uaf-skb-primitives.md` · `ksmbd-streams_xattr-oob-write-cve-2025-37947.md` ·
`posix-cpu-timers-toctou-cve-2025-38352.md` · `arm64-static-linear-map-kaslr-bypass.md` ·
`adreno-a7xx-sds-rb-priv-bypass-gpu-smmu-kernel-rw.md` · `pixel-bigwave-bigo-job-timeout-uaf-kernel-write.md` ·
`vmware-workstation-pvscsi-lfh-escape.md` · `virtualbox-slirp-nat-packet-heap-exploitation.md` ·
`freebsd-ptrace-rfi-vm_map-prot_exec-bypass-ps5.md` · `chrome-exploiting.md` · `windows-vectored-overloading.md` ·
`common-exploiting-problems.md` · `common-exploiting-problems-unsafe-relocation-fixups.md`

### iOS/Apple exploitation
`ios-exploiting/README.md` (mitigations, EMTE/MIE, kernel + userland heap eras, IOSurface physical UAF) ·
`ios-physical-uaf-iosurface.md` · `ios-example-heap-exploit.md` · `webkit-dfg-store-barrier-uaf-angle-oob.md` ·
`imessage-media-parser-zero-click-coreaudio-pac-bypass.md` · `CVE-2021-30807-IOMobileFrameBuffer.md` ·
`CVE-2020-27950-mach_msg_trailer_t.md` · `ios-corellium.md`

---

## 3. macOS (`macos-hardening/`, 82 pages)

| Area | Pages |
|------|-------|
| Overview | `macos-security-and-privilege-escalation/README.md` · `macos-useful-commands.md` · `macos-security-and-privilege-escalation/macos-users.md` |
| Privesc | `macos-security-and-privilege-escalation/macos-privilege-escalation.md` · `macos-auto-start-locations.md` (persistence + sandbox-bypass launch points) |
| Protections | `macos-security-protections/README.md` · `macos-sip.md` · `macos-gatekeeper.md` · `macos-tcc/README.md` + `macos-tcc-bypasses/README.md` + `macos-tcc-payloads.md` + `macos-tcc-credential-and-data-theft.md` + `macos-apple-events.md` · `macos-sandbox/README.md` + `macos-sandbox-debug-and-bypass/README.md` + `macos-office-sandbox-bypasses.md` · `macos-amfi-applemobilefileintegrity.md` · `macos-code-signing.md` + `macos-code-signing-weaknesses-and-sandbox-escapes.md` · `macos-dangerous-entitlements.md` · `macos-launch-environment-constraints.md` · `macos-macf-mandatory-access-control-framework.md` · `macos-sealed-system-volume-and-datavault.md` · `macos-authorizations-db-and-authd.md` · `macos-fs-tricks/README.md` |
| IPC / process abuse | `macos-proces-abuse/README.md` · `macos-ipc-inter-process-communication/README.md` · `macos-mig-mach-interface-generator.md` · `macos-thread-injection-via-task-port.md` · `macos-xpc/README.md` + `macos-xpc-authorization.md` + `macos-xpc-connecting-process-check/README.md` + `macos-pid-reuse.md` + `macos-xpc_connection_get_audit_token-attack.md` · `macos-xpc-mach-services-abuse.md` |
| Injection | `macos-proces-abuse/macos-library-injection/README.md` + `macos-dyld-process.md` + `macos-dyld-hijacking-and-dyld_insert_libraries.md` · `macos-electron-applications-injection.md` · `macos-chromium-injection.md` · `macos-.net-applications-injection.md` · `macos-java-apps-injection.md` · `macos-perl-applications-injection.md` · `macos-python-applications-injection.md` · `macos-ruby-applications-injection.md` · `macos-dirty-nib.md` · `macos-function-hooking.md` · `macos-automator-preference-panes-nsservices.md` · `macos-quicklook-generators.md` |
| Architecture | `mac-os-architecture/README.md` · `macos-iokit.md` · `macos-kernel-extensions.md` · `macos-kernel-vulnerabilities.md` · `macos-nvram.md` · `macos-system-extensions.md` |
| Binaries/formats | `macos-files-folders-and-binaries/README.md` · `universal-binaries-and-mach-o-format.md` · `macos-bundles.md` · `macos-installers-abuse.md` · `macos-sensitive-locations.md` · `macos-memory-dumping.md` · `macos-applefs.md` · `macos-file-extension-apps.md` |
| Analysis | `macos-apps-inspecting-debugging-and-fuzzing/README.md` · `arm64-basic-assembly.md` · `introduction-to-x64.md` · `objects-in-memory.md` · `macos-basic-objective-c.md` · `macos-gcd-grand-central-dispatch.md` |
| Red team | `macos-red-teaming/README.md` · `macos-keychain.md` · `macos-mdm/README.md` + `enrolling-devices-in-other-organisations.md` + `macos-serial-number.md` · `macos-security-and-privilege-escalation/macos-bypassing-firewalls.md` · `macos-defensive-apps.md` · `macos-protocols.md` |

---

## 4. Reversing (`reversing/`, 8 pages)

`reversing-tools-basic-methods/README.md` (per-language decompilers: .NET, Java, wasm, Rust, Delphi, Go, Python; ARM/MIPS; shellcode; MBA deobfuscation) ·
`angr/README.md` + `angr-examples.md` · `satisfiability-modulo-theories-smt-z3.md` · `cheat-engine.md` ·
`blobrunner.md` · `common-api-used-in-malware.md` · `word-macros.md`

## 5. Crypto & CTF (`crypto/`, 9 pages)

`crypto/README.md` · `ctf-workflow/README.md` (triage checklist, encodings, classical ciphers) ·
`symmetric/README.md` (ECB patterns, padding oracle, CBC bit-flipping, CBC-MAC, XOR/RC4) ·
`public-key/README.md` + `rsa/README.md` (common RSA attacks, Coppersmith) · `hashes/README.md` (length extension, cracking) ·
`tls-and-certificates/README.md` · `crypto-in-malware/README.md` · `ctf-misc/README.md`

## 6. Steganography (`stego/`, 7 pages)

`stego/README.md` · `workflow/README.md` · `images/README.md` · `audio/README.md` · `text/README.md` ·
`documents/README.md` · `malware-and-network/README.md`

## 7. Blockchain / Web3 (`blockchain/`, 7 pages)

`blockchain-and-crypto-currencies/README.md` (chain analysis, privacy heuristics) ·
`value-centric-web3-red-teaming.md` (MITRE AADAPT methodology) ·
`web3-signing-workflow-compromise-safe-delegatecall-proxy-takeover.md` ·
`erc-4337-smart-account-security-pitfalls.md` · `defi-amm-hook-precision.md` ·
`defi-amm-virtual-balance-cache-exploitation.md` · `smart-contract-security/mutation-testing-with-slither.md`
(also `pentesting-web/dapps-DecentralizedApplications.md` — see `ht-web.md`)

## 8. Hardware, firmware, radio, physical

| Page | Contents |
|------|----------|
| `hardware-physical-access/firmware-analysis/README.md` | Acquisition, unpacking, analysis, emulation, dynamic analysis, downgrade attacks, key recovery |
| `hardware-physical-access/firmware-analysis/bootloader-testing.md` | U-Boot, PXE, ROM recovery modes, UEFI, Android ABL/GBL |
| `hardware-physical-access/firmware-analysis/firmware-integrity.md` | Checksum-only containers, BadUSB via firmware rewrite |
| `hardware-physical-access/firmware-analysis/android-mediatek-secure-boot-bl2_ext-bypass-el3.md` · `mediatek-xflash-carbonara-da2-hash-bypass.md` | MediaTek secure-boot bypasses |
| `hardware-physical-access/firmware-analysis/synology-encrypted-archive-decryption.md` | PAT/SPK decryption workflow |
| `hardware-physical-access/physical-attacks.md` | BIOS passwords, cold boot, DMA, BitLocker, BadUSB, chassis intrusion |
| `hardware-physical-access/escaping-from-gui-applications.md` | Kiosk escapes (Windows, browsers, iPad) |
| `todo/hardware-hacking/` | `jtag.md`, `uart.md`, `spi.md`, `i2c.md`, `radio.md`, `side_channel_analysis.md`, `fault_injection_attacks.md`, `README.md` |
| `todo/radio-hacking/` | `pentesting-rfid.md`, `pentesting-ble-bluetooth-low-energy.md`, `sub-ghz-rf.md`, `infrared.md`, `ibutton.md`, `proxmark-3.md`, `low-power-wide-area-network.md`, `maxiprox-mobile-cloner.md`, `fissure-the-rf-framework.md`, `flipper-zero/README.md`, `flipper-zero/fz-nfc.md`, `flipper-zero/fz-sub-ghz.md`, `flipper-zero/fz-infrared.md`, `flipper-zero/fz-125khz-rfid.md`, `flipper-zero/fz-ibutton.md` |
| `todo/industrial-control-systems-hacking/README.md` · `modbus.md` | ICS/OT intro + Modbus (see also `ht-services.md` ports 502/44818/47808/4840) |

## 9. Odds and ends (`todo/`)

`more-tools.md` (tool lists by category) · `online-platforms-with-api.md` (OSINT APIs) ·
`interesting-http.md` · `other-web-tricks.md` · `stealing-sensitive-information-disclosure-from-a-web.md` ·
`post-exploitation.md` · `cookies-policy.md` · `burp-suite.md` · `android-forensics.md` · `rust-basics.md`

