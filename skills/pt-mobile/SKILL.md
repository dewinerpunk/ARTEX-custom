---
phase: "recon→exploit"
name: pt-mobile
description: Android and iOS application testing: attack surface, root/jailbreak and SSL-pinning bypass, Frida, cross-platform frameworks.
---

# pt-mobile — self-contained ARTEX topic skill

Source: ARTEX pentest references/ht-mobile.md (inlined because worker sandboxes cannot read /app/skills).

# HackTricks — Mobile (Android / iOS) Index

Paths relative to `references/hacktricks/mobile-pentesting/`.

**Entry points:** `android-checklist.md` and `ios-pentesting-checklist.md` (per-item checklists),
then `android-app-pentesting/README.md` / `ios-pentesting/README.md` (master pages).

---

## Android

### Core
| Page | Contents |
|------|----------|
| `android-app-pentesting/README.md` | Full methodology: ADB, smali, static + dynamic analysis, physical attacks, automation, deobfuscation, labs |
| `android-app-pentesting/android-applications-basics.md` | Security model, components, intents, deep links, AIDL/Binder, WebViews, MDM |
| `android-checklist.md` | Checklist form |
| `android-app-pentesting/adb-commands.md` | ADB command reference |
| `android-app-pentesting/apk-decompilers.md` · `smali-changes.md` | Decompile/patch/recompile workflow, smali rule-based hunting |
| `android-app-pentesting/manual-deobfuscation.md` | Manual + dynamic deobfuscation |
| `android-app-pentesting/reversing-native-libraries.md` | JNI/native reversing |
| `android-app-pentesting/avd-android-virtual-device.md` | Emulator setup, ARM→x86 translation, Burp cert |

### Attack surface
| Page | Contents |
|------|----------|
| `android-app-pentesting/intent-injection.md` | Deep link → WebView sinks, intent redirection (CWE-926), hijacking, exported-component automation, Frida intent tracing |
| `android-app-pentesting/drozer-tutorial/README.md` · `exploiting-content-providers.md` | Drozer usage; DB- and FS-backed provider exploitation, confused deputy |
| `android-app-pentesting/webview-attacks.md` | WebView config flaws, file exfil, XSS via loadData, bridge credential theft |
| `android-app-pentesting/content-protocol.md` | content:// abuse |
| `android-app-pentesting/android-task-hijacking.md` · `tapjacking.md` | Task affinity attacks, overlay phishing |
| `android-app-pentesting/accessibility-services-abuse.md` | Accessibility-driven UI automation, ATS, seed-phrase extraction, NFC relay |
| `android-app-pentesting/inputmethodservice-ime-abuse.md` | Malicious keyboards |
| `android-app-pentesting/android-vpn-bypass.md` | VPN lockdown bypass via hidden Binder APIs |
| `android-app-pentesting/insecure-in-app-update-rce.md` | Updater TrustManager flaws → malicious plugin RCE |
| `android-app-pentesting/exploiting-a-debuggeable-applciation.md` | Debuggable app runtime injection |
| `android-app-pentesting/android-enterprise-work-profile-bypass.md` | Work-profile required-app replacement |
| `android-app-pentesting/shizuku-privileged-api.md` | Shizuku privileged service abuse |
| `android-app-pentesting/android-application-level-virtualization.md` | App cloning/virtualization abuse and fingerprinting |
| `android-app-pentesting/android-hce-nfc-emv-relay-attacks.md` | HCE/EMV relay |
| `android-app-pentesting/android-physical-attacks.md` | BFU/AFU, FBE, physical extraction |
| `android-app-pentesting/abusing-android-media-pipelines-image-parsers.md` | 0-click media parser chains |
| `android-app-pentesting/in-memory-jni-shellcode-execution.md` | JNI shellcode execution |
| `android-app-pentesting/firmware-level-zygote-backdoor-libandroid_runtime.md` | Firmware/supply-chain backdoor patterns |

### Bypasses
| Page | Contents |
|------|----------|
| `android-app-pentesting/android-anti-instrumentation-and-ssl-pinning-bypass.md` | The one to read first: anti-Frida detection, Magisk DenyList, late attach, Java + native stubbing, Objection patching, TLS pinning patch |
| `android-app-pentesting/install-burp-certificate.md` · `make-apk-accept-ca-certificate.md` | Cert installation incl. Android 14+ |
| `android-app-pentesting/bypass-biometric-authentication-android.md` | 8 biometric bypass methods |
| `android-app-pentesting/play-integrity-attestation-bypass.md` | BASIC/DEVICE/STRONG integrity spoofing, weak-integration angles |
| `android-app-pentesting/spoofing-your-location-in-play-store.md` | Location/mock-location checks |

### Frida / instrumentation
`android-app-pentesting/frida-tutorial/README.md` (server vs gadget, JDWP injection, DEX dumping) ·
`frida-tutorial-1.md` · `frida-tutorial-2.md` · `objection-tutorial.md` · `owaspuncrackable-1.md` ·
`google-ctf-2018-shall-we-play-a-game.md`

### Cross-platform frameworks
`android-app-pentesting/flutter.md` (TLS intercept, libapp.so Dart reversing) ·
`android-app-pentesting/react-native-application.md` (Hermes bytecode) ·
`cordova-apps.md` · `xamarin-apps.md`

---

## iOS

| Page | Contents |
|------|----------|
| `ios-pentesting/README.md` | Master page: basics, environment, data storage, keyboard cache, logs, backups, memory analysis, broken crypto, local auth, IPC, network |
| `ios-pentesting-checklist.md` | Checklist form |
| `ios-pentesting/ios-basics.md` | Filesystem, sandbox, data protection, capabilities |
| `ios-pentesting/ios-testing-environment.md` · `basic-ios-testing-operations.md` | Device access, app extraction, jailbreak + detection bypass |
| `ios-pentesting/ios-pentesting-without-jailbreak.md` | Decrypted IPA workflow on stock devices |
| `ios-pentesting/burp-configuration-for-ios.md` | Burp cert on device and simulator |
| `ios-pentesting/frida-configuration-in-ios.md` | Frida install, no-jailbreak options, tracing, LLDB-assisted detection bypass, Swift hooking, fuzzing |
| `ios-pentesting/ios-hooking-with-objection.md` | Objection enumeration/hooking |
| `ios-pentesting/ios-custom-uri-handlers-deeplinks-custom-schemes.md` | Scheme hijacking, x-callback-url abuse |
| `ios-pentesting/ios-universal-links.md` | Universal link checks |
| `ios-pentesting/ios-webviews.md` · `ios-protocol-handlers.md` | WebView types/config, native bridges, protocol handler bugs |
| `ios-pentesting/ios-serialisation-and-encoding.md` | NSKeyedArchiver and friends |
| `ios-pentesting/ios-uipasteboard.md` · `ios-uiactivity-sharing.md` · `ios-app-extensions.md` | Data-sharing surfaces |
| `ios-pentesting/extracting-entitlements-from-compiled-application.md` | Entitlement extraction |
| `ios-pentesting/air-keyboard-remote-input-injection.md` | Unauthenticated TCP/WS listener case study |
| `ios-pentesting/itunesstored-bookassetd-sandbox-escape.md` | Sandbox escape chain |
| `ios-pentesting/zero-click-messaging-image-parser-chains.md` | 0-click parser chains (DNG/RawCamera) |

> iOS kernel/userland exploitation and Apple mitigations live in `ht-misc.md` (`binary-exploitation/ios-exploiting/`).
> macOS is also in `ht-misc.md`.

