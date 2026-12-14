---
phase: "recon→exploit"
name: mobile-android
description: "Invoke this skill when the target ships an Android app (or a decompiled APK/IPA is available): decomposing the app into parallel test streams, reading Retrofit/OkHttp interfaces for the real API contract, transport security and pinning, auth and token storage, exported components and deep links, WebView bridges, secrets that are and are not secrets, and the backend defects an APK exposes that the web surface hides."
---

# Mobile / Android (APK static analysis → backend finding)

An APK is not one grep job. It is a **map of the backend**: every Retrofit interface, every header
interceptor, every flavor base URL, every version-only route the web app never calls. The value of
the APK is usually not the Android bug; it is the API surface it discloses and the server-side
authorization defects that surface still carries.

Run the streams in the order below. The first two pay for the rest.

## 0. Acquire and decompile

- Get the artifact from the engagement: Play Store mirror in scope, APK from the target's own
  download page, or an APK the operator supplied. Record its package name, versionName, versionCode
  and sha256 as a fact — every later claim is tied to that exact build.
- Decompile both ways; they answer different questions:
  ```bash
  apktool d -f -s app.apk -o apktool_out          # manifest, resources, smali, network config
  jadx -d jadx_out --show-bad-code app.apk        # Java-like source, Retrofit annotations readable
  ```
  Read `AndroidManifest.xml` from `jadx_out/resources/` or `apktool_out/AndroidManifest.xml`; read
  code from `jadx_out/sources/`. Use `ghidra_*` (`ghidra_analyze`, `ghidra_strings`,
  `ghidra_decompile`) only for native `lib/*/lib*.so` that JNI-wraps auth, crypto or networking.
- Confirm the manifest flags before anything else:
  ```bash
  rg -n 'android:(debuggable|allowBackup|usesCleartextTraffic|exported|networkSecurityConfig|usesCleartextTraffic)' \
     apktool_out/AndroidManifest.xml
  ```

## 1. The streams, in the order that pays

Run them as separate tasks; they do not depend on each other.

| # | Stream | What it yields |
|---|---|---|
| 1 | API contract | the real endpoint list, base URLs per flavor, headers, versioning |
| 2 | Transport | pinning, cleartext, TrustManager/HostnameVerifier, mixed content |
| 3 | Auth flow | token issuance, refresh, storage, logout, biometrics, device binding |
| 4 | Exported components | activities/services/receivers/providers, intents, deep links, task hijacking |
| 5 | WebView bridges | `addJavascriptInterface`, `loadUrl` with untrusted input, file access |
| 6 | Secrets | which keys are public by design vs which are real secrets |
| 7 | Storage | SharedPreferences, SQLite/Room, external files, backup extraction |
| 8 | Build hygiene | debuggable, backup, test/staging endpoints, verbose logs, debug interceptors |

## 2. API contract — READ the interfaces, do not grep strings

This is the rule that matters most. **Open the Retrofit/API interface files and read them** — the
annotation set on each method is the contract (HTTP method, path, where each parameter goes), and
the OkHttp interceptor chain is how auth, headers and base URL actually attach.

Find the interfaces first, then read them:
```bash
rg -l '@(GET|POST|PUT|PATCH|DELETE|HTTP)\(' jadx_out/sources | head -50
rg -n -B2 -A8 '@(GET|POST|PUT|PATCH|DELETE|HTTP)\(' jadx_out/sources --glob '*.java'
```
For each endpoint read: method + path, `@Query`/`@QueryMap`/`@Path`/`@Body`/`@Field`/`@Header`,
return type, and the base URL the service is built with.

Base URLs per flavor — they hide staging, admin and internal hosts:
```bash
rg -n 'BuildConfig|BASE_URL|baseUrl|API_URL|HOST|https?://' jadx_out/sources --glob '*.java' \
  | rg -i 'base|host|url' | head -80
rg -n 'buildTypes|productFlavors|flavorDimensions|BASE_URL|buildConfigField' apktool_out/ 2>/dev/null
find jadx_out -iname '*BuildConfig*' -o -iname '*Flavor*' -o -iname '*Endpoint*'
```

OkHttp wiring — interceptors add the headers you must replay, and may leak tokens to logs:
```bash
rg -n 'Interceptor|addInterceptor|addNetworkInterceptor|OkHttpClient|Retrofit\.Builder' jadx_out/sources
rg -n 'addHeader|header\(|Authorization|Bearer|X-Api-Key|X-Device|X-Signature|User-Agent' jadx_out/sources
```
A custom `Interceptor` that computes an HMAC signature, device id or a fixed header is the most
important file in the APK: replay requires reproducing it. Read it in full before writing any probe.

**Two annotations that turn into findings fast:**
- `@Query` / `@QueryMap` / `@Path` carrying a password, PIN, OTP, token or national id, on any
  method → credential in URL (server access logs, proxies, crash reports, CDNs). Confirm from the
  interface file, then prove one real request through the proxy and quote the request line.
- `@POST` to an auth/transfer/password path that is also reachable with the same parameters from
  the web API → test it there too; the APK may be calling a version-only route.

**String grepping is a lead, never a map.** Grep for `https?://` in a 40 MB dex returns dozens of
false hits: XML namespaces, license URLs, ad SDK endpoints, schema strings, CDN and analytics
hosts, class names that look like paths. Expect most hits to be dead. Only an interface file (or a
base-URL constant read in context) names an endpoint that the app actually calls. If a URL comes
from a grep hit, mark it unverified until the code path or a live request confirms it.

## 3. Transport security

```bash
cat apktool_out/res/xml/network_security_config.xml 2>/dev/null
rg -n 'pin-set|pin digest|CertificatePinner|sha256/|<domain-config|cleartextTrafficPermitted' \
   apktool_out jadx_out/sources | head -40
rg -n 'X509TrustManager|checkServerTrusted|TrustAllCerts|ALLOW_ALL|HostnameVerifier|return true' \
   jadx_out/sources | head -40
rg -n 'MIXED_CONTENT_ALWAYS_ALLOW|setMixedContentMode' jadx_out/sources
```
Signal → decision: a `<pin-set>` on the production API domain means interception breaks without a bypass;
no `network_security_config` and `usesCleartextTraffic="true"` or an HTTP base URL in a production
flavor means the credential/URL finding has a transport leg. A custom `TrustManager` accepting all
certs is a defect in the app's own security, but it is a **Low** on its own unless paired with
sensitive traffic — chain it (no pinning + password in URL = credential interception).

## 4. Auth flow

- Find the login/refresh/logout methods and read where the token goes, how long it lives, whether
  refresh rotates it, whether logout revokes it server-side, whether a failed refresh clears local
  state, whether biometric/device-lock is local-only.
  ```bash
  rg -n -i 'refresh_token|refreshToken|access_token|accessToken|expires_in|expiresAt|logout|revoke' jadx_out/sources | head -60
  rg -n -i 'biometric|BiometricPrompt|KeyguardManager|createConfirmDeviceCredentialIntent' jadx_out/sources
  ```
- A local biometric gate that only compares a boolean before calling the same API is bypassable by
  calling the API directly — the proof is the authenticated request working with the stored token
  without the gate. Test that on our own account.
- Token in `@Query` or a logging interceptor is the finding; token in a password-grant body is not.

## 5. Exported components, intents, deep links

```bash
rg -n 'exported="true"|intent-filter|android:scheme|android:host|android:pathPrefix|android:autoVerify' \
   apktool_out/AndroidManifest.xml
rg -n 'android:permission=|android:grantUriPermissions|android:authorities|android:readPermission|android:writePermission' \
   apktool_out/AndroidManifest.xml
rg -n 'getIntent\(\)|getStringExtra|getData\(\)|Uri\.parse|getQueryParameter|PendingIntent|FLAG_MUTABLE' jadx_out/sources | head -60
```
Check each exported entry point for: input from the intent that reaches a sensitive action (reset,
transfer, account switch) or a WebView; a mutable `PendingIntent`; a `ContentProvider` without
read/write permission; task hijacking via `taskAffinity` + `launchMode`. The finding is only real
when the deep link actually drives the action — send the intent with `adb shell am start -a
android.intent.action.VIEW -d "<uri>"` against our own account and capture the resulting request.
A deep link that opens a login screen is not a finding; one that carries a token or performs an
action is.

## 6. WebView bridges

```bash
rg -n 'addJavascriptInterface|setJavaScriptEnabled|loadUrl|loadDataWithBaseURL|@JavascriptInterface' jadx_out/sources
rg -n 'setAllowFileAccess|setAllowContentAccess|setAllowUniversalAccessFromFileURLs|MIXED_CONTENT' jadx_out/sources
```
Read every `@JavascriptInterface` method. A bridge method that reads files, returns tokens, or
executes native actions, reachable when the WebView loads an attacker-controllable URL (deep link,
redirect, server-side content) is a real finding. `setJavaScriptEnabled(true)` alone is not.

## 7. Secrets — what is and is not a secret

Grep candidates:
```bash
rg -n -i '(api[_-]?key|secret|password|passwd|token|bearer|private[_-]?key|BEGIN [A-Z ]*PRIVATE KEY)' \
   jadx_out/sources apktool_out/res | head -100
```
**Not a finding (public by design — do not report):**
- Firebase/Google API keys in resources (`google_api_key`, `google_crash_reporting_api_key`,
  `google_app_id`). Public by design; the SDK requires them client-side.
- Google Maps API key — public, restricted by package name/signature.
- reCAPTCHA site key — embedded in every page that uses it; never a finding.
- GCM/FCM sender ID, OneSignal app ID — public identifiers.
- RSA/EC **public** keys used for pinning, license verification or JWT validation — public by
  definition. Package name, version code, build config, obfuscated class names — not secrets.

**A finding only when:**
- the key grants **server-side write or admin access** — test it: Firebase Storage write, Firestore
  admin, a database URL with open rules (`/.json`), a REST API key with write scope. Test the
  write, then read it back.
- a **private** key is present (`BEGIN ... PRIVATE KEY`, a signing key, an HMAC secret that signs
  server-accepted requests), or a hardcoded credential logs in.
- the identifier enables **account takeover or push injection** — e.g. OneSignal REST API key
  exposed and notifications can be sent to arbitrary users; verify with one send to our own device,
  never a burst.
- the key is an internal/staging backend credential, not a mobile SDK key — confirm by the request
  it authenticates.

Record the non-findings as facts too (one line, "public by design"), so the next agent does not
re-litigate them.

## 8. Storage and build hygiene

```bash
rg -n 'getSharedPreferences|PreferenceManager|openFileOutput|getExternalStorage|Environment\.getExternal' jadx_out/sources
rg -n 'Room\.databaseBuilder|SQLiteOpenHelper|SQLiteDatabase|encryptedSharedPreferences|EncryptedSharedPreferences' jadx_out/sources
rg -n 'Log\.(d|i|v|w|e)|HttpLoggingInterceptor|ChuckerInterceptor|Stetho|LeakCanary|Flipper|setWebContentsDebuggingEnabled' jadx_out/sources
rg -n -i 'staging|\.dev/|test\.|localhost|10\.0\.|192\.168\.|debug|sandbox' jadx_out/sources apktool_out/res | head -60
```
- Sensitive plaintext in SharedPreferences/SQLite/external storage, or a logging interceptor in the
  release build (Chucker/Stetho/Flipper) that logs auth headers or bodies → finding at the level of
  what is actually stored/logged; prove the data is there (backup of our own device or the code
  path), not that storage is "insecure".
- `android:allowBackup="true"` with tokens in SharedPreferences → exploitable via
  `adb backup`/backup extraction, chain with what is stored. On its own it is Low.
- Debug/staging endpoints reachable from a production build: pull them into the API contract
  (stream 1) and test them as scoped targets.

## 9. Root/tamper detection — present AND missing

Document RootBeer/Frida/emulator/Play Integrity checks and what an attacker bypasses, but this is
a control observation, not a High. The absence of pinning or root detection is a finding only when
chained with sensitive traffic or token storage. Do not spend a stream on it.

## 10. From app defect to backend finding

The APK's real payoff is endpoints the web surface never shows. Build the endpoint map from the
interface files, then hand it to the backend:

1. **Hidden / version-only routes** — `/v2/`, `/v3/`, `/internal/`, `/admin/`, `/mobile/`, legacy
   paths that only the app calls. Test each against the web API's auth: the web session may not
   be accepted there (different authorizer) or may be accepted with fewer checks.
2. **Admin and debug APIs** discovered in the map — call them with our ordinary account session;
   BFLA if they answer. A 401/403 is a negative row; a 200 with data is a finding.
3. **Debug flags and test endpoints** — flags read from the server (`debug`, `isTest`, `env`) that
   the client gated but the server trusts if sent.
4. **Authorization defects the mobile contract exposes** — object ids in `@Path`/`@Query`, batch
   payloads, `@Body` fields the UI never sends. Send them as the API allows; mass-assignment and
   BOLA are tested the same way as on the web API.
5. **Prove cross-user impact with our own two accounts** — register two identities (our own numbers),
   take A's object id from A's response, request it with B's token, and read the object back. One
   object, whole, is proof; our own two accounts are enough. A write is verified by reading it back
   through the product, never by the status code alone.
6. Every endpoint from the map that you test gets a coverage row (`record_coverage`): route,
   identity, request, response, verdict. A route you never called is a lead, not a negative.

## 11. Proxy and capture discipline

- **The app's traffic goes through our engagement proxy, not the phone's browser and never a
  direct hand-rolled request that bypasses capture.** Every request the app makes must land in the
  proxy history so it can be replayed. Capture the login and one object read before testing
  anything; quote the captured request as the proof artefact.
- Pinning bypass (Frida `frida -U -f <pkg> -l frida-multiple-unpinning.js`, objection, or a patched
  test build via `apktool` + `apksigner`) is **only** for our own test build or an in-scope device
  running the in-scope app. Never install a bypass build on a stranger's device; never reproduce a
  bypass against a target outside the engagement.
- When a flow is app-only (attestation, Play Integrity, biometric, a webview the web product does
  not ship): use the handset — real device, app installed, OTP read from the device's SMS inbox —
  and **name the step as app-only** in the fact. Everything after the app-only step (the token, the
  session) goes back through the proxy. Do not browse the target in the phone's browser.
- Keep requests paced: login/OTP sends are one at a time, ≥30 s apart, ≤3 per identity per session.
  The phone is a shared resource; check the attached device serial before any adb action.

## 12. iOS differences (short)

Same audit axes, Apple mechanics. IPA static only unless in scope for dynamic:
- **Info.plist**: `NSAppTransportSecurity` (`NSAllowsArbitraryLoads=true` = cleartext allowed;
  note per-domain exceptions), `CFBundleURLTypes` (custom schemes — unvalidated handlers are the
  deep-link finding), `NSAllowsLocalNetworking`, `get-task-allow` (debug build).
- **Transport**: AFSecurityPolicy/TrustKit/pinning presence; absence on a finance/health app is a
  finding only if chained.
- **Keychain**: what is stored and with which accessibility (`kSecAttrAccessibleAlways` leaks on
  jailbreak; `kSecAttrAccessibleAfterFirstUnlock` vs `WhenUnlocked`).
- **Storage**: UserDefaults/SQLite/CoreData/Realm for tokens and PII, unencrypted = finding.
- **Universal links**: `associated-domains` + `apple-app-site-association` — scope mismatch or an
  open redirect through the link is the finding.
- `otool -l` `LC_ENCRYPTION_INFO` `cryptid 1` = still FairPlay-encrypted (decrypt before strings);
  `strings -a`, `class-dump`, `nm` for the endpoint/secret map. Same "read the API layer, not just
  the strings" rule as Android.

## 13. Per-stream record template

Each stream ends with one `record_fact` and, where a class closed, one `record_coverage` row:
- **signal** — the file:line or annotation (e.g. `ApiService.java:41 @POST("auth/password")`).
- **decision** — finding / negative / lead, and the severity reason from the chain, not the raw observation.
- **command / request** — the exact grep, adb command or replayed request that proved it.
- **proof artefact** — the captured request/response, the file:line, the decoded record. An
  evidence line holds what you actually saw, copied verbatim.

## Completion self-check

- [ ] APK sha256, package, version recorded as a fact; decompiled with both apktool and jadx.
- [ ] Every Retrofit/API interface file read; endpoints, base URLs per flavor and interceptor headers mapped.
- [ ] Transport config read (pinning, cleartext, TrustManager) and the no-pinning finding chained to real data or dropped.
- [ ] Exported components and deep links checked, with one real intent sent where a handler exists.
- [ ] Secrets filtered through the not-a-vulnerability list; any kept key was tested for server-side write/admin and read back.
- [ ] Storage and build-hygiene checks done; sensitive plaintext or debug interceptor confirmed on a real build.
- [ ] Endpoints exposed by the APK tested against the backend with our own two accounts; cross-user proof captured through the proxy.
- [ ] Every stream has a fact and every tested route a coverage row; non-findings (public keys) recorded so the next agent does not re-do them.
