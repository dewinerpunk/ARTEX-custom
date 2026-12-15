---
phase: "assess→exploit"
name: pt-logic-deser-auth
description: Business-logic and workflow attacks, race conditions, deserialization chains and authentication flaws.
---

# pt-logic-deser-auth — self-contained ARTEX topic skill

Source: ARTEX pentest references/logic-deser-auth.md (inlined because worker sandboxes cannot read /app/skills).

# Modules 7–9: Advanced Web Application State Attacks

**Duration:** 2 hours  
**Audience:** Intermediate security students / junior pentesters  
**Mode:** Instructor-led, lab-safe, offensive mindset with defensive reporting  
**Scope:** Use only on owned labs, CTFs, or systems with written permission.

---

## Course Goal

Teach students how attackers abuse **application state**, not just input fields.

The three modules connect like this:

```mermaid
flowchart LR
    A[Module 7: Business Logic & Workflow] --> D[State Abuse]
    B[Module 8: Deserialization & File Primitives] --> D
    C[Module 9: Authentication Flaws] --> D
    D --> E[Broken assumptions about order, trust, identity, files, and tokens]
```

---

## Learning Objectives

By the end, students should be able to:

1. Find race conditions, workflow bypasses, and session-state mistakes.
2. Recognize unsafe deserialization and file-handling attack surfaces.
3. Test MFA, password reset, OAuth, and SSO flows for logic flaws.
4. Build safe proof-of-concepts in a lab without using destructive payloads.
5. Explain impact, evidence, and fixes in a professional report.

---

## 2-Hour Class Plan

| Time | Topic | Focus |
|---:|---|---|
| 0–5 min | Introduction | Rules, lab scope, state-attack mindset |
| 5–45 min | Module 7 | Race conditions, session manipulation, workflow bypass |
| 45–80 min | Module 8 | Deserialization, path traversal, upload logic attacks |
| 80–115 min | Module 9 | MFA bypass, password reset chains, OAuth/SSO flaws |
| 115–120 min | Wrap-up | Cheat sheet, questions, homework |

---

# Core Attack Mindset

Most advanced web bugs come from one of these broken assumptions:

| Broken assumption | What attacker tests |
|---|---|
| “The user followed the UI.” | Skip, repeat, reorder, or forge requests. |
| “Only one request happens at a time.” | Send parallel requests to the same action. |
| “The session is trustworthy.” | Check fixation, variable confusion, and privilege changes. |
| “This file is safe.” | Test name, path, type, content, and parser behavior. |
| “Authentication is complete.” | Check every route and API for `auth_complete`, `mfa_verified`, and token binding. |

## Universal Testing Loop

```mermaid
flowchart TD
    A[Map the normal flow] --> B[Find trust points]
    B --> C[Change order, timing, token, file, or state]
    C --> D[Compare server response and backend state]
    D --> E{Unexpected success?}
    E -->|Yes| F[Minimize proof and document impact]
    E -->|No| G[Test another transition or trust point]
    F --> H[Suggest server-side fix]
```

---

# MODULE 7: Business Logic & Workflow Attacks

## Module 7 Big Idea

Business logic attacks abuse what the application **believes happened**.

Examples:

- The app believes a coupon was used once.
- The app believes the user completed MFA.
- The app believes the checkout review step happened.
- The app believes the session belongs to the correct privilege level.

---

## 7.1 Race Conditions in Web Context

### Simple Definition

A race condition happens when two or more requests touch the same sensitive state at almost the same time, and the server does not protect that state correctly.

### Common Targets

| Target | What can go wrong |
|---|---|
| Coupons / discounts | Same code redeemed twice. |
| Wallet / balance | Double spend or negative balance. |
| Invite links | One invite creates multiple accounts. |
| Password reset token | Token reused or state confused. |
| MFA / factor enrollment | Old and new factor accepted together. |
| Email change | Confirmation race binds wrong email. |
| Inventory / booking | Same seat or item reserved twice. |
| Rate limits | Multiple requests pass before counter updates. |

### Advanced Race Patterns

| Pattern | Meaning | Lab-safe test idea |
|---|---|---|
| Limit overrun | Multiple requests pass a one-time limit. | Redeem same lab coupon twice in parallel. |
| TOCTOU | Server checks state, then later updates it. | Trigger two actions between check and update. |
| Multi-endpoint race | Two different endpoints collide on same state. | Send `change-email` and `confirm-email` together in lab. |
| Hidden sub-state | One request briefly creates a privileged internal state. | Pause at “pending” state and send next step quickly. |
| Rate-limit race | Counter increments after decision. | Send parallel wrong OTP attempts in lab only. |
| Idempotency failure | Repeated action creates multiple side effects. | Submit same order/request ID twice. |

### Offensive Testing Steps — Lab Safe

1. Choose one sensitive action: redeem, reset, transfer, confirm, enroll, approve.
2. Capture a valid request in a proxy.
3. Make two or more identical lab requests.
4. Send them as close together as possible.
5. Check both the HTTP responses and database/application state.
6. Reduce the test until the minimum proof remains.
7. Report the broken state transition, not just “I sent fast requests.”

### Race Condition Flowchart

```mermaid
flowchart TD
    A[Two requests hit same resource] --> B[Server checks current state]
    B --> C{State locked or atomically updated?}
    C -->|No| D[Both requests see valid state]
    D --> E[Both actions succeed]
    E --> F[Duplicate use, double spend, or corrupted state]
    C -->|Yes| G[One succeeds]
    G --> H[Second rejected or treated as duplicate]
```

### Race Testing Tricks

Use these only in a lab or authorized engagement.

| Trick | Why it helps |
|---|---|
| Test same endpoint first | Easiest way to find simple limit overruns. |
| Then test two related endpoints | Finds deeper workflow races. |
| Compare backend state, not only response text | Some races show only in data. |
| Test actions with “pending” state | Pending states often hide weak transitions. |
| Watch audit logs | Duplicate success events are strong evidence. |
| Look for slow operations | Email, payment, image processing, and external API calls widen the race window. |
| Test idempotency keys | Weak or client-controlled keys can create duplicate effects. |

### Secure Design Notes

- Use database transactions.
- Use unique constraints for one-time actions.
- Enforce idempotency server-side.
- Lock sensitive records during updates.
- Update state before slow external calls where possible.
- Log duplicate attempts against one-time resources.

---

## 7.2 Session Manipulation

### Simple Definition

Session manipulation happens when an attacker changes, preserves, or confuses server-side session state.

### Key Attack Types

| Type | Meaning | What to test |
|---|---|---|
| Session fixation | Session ID stays the same after login. | Cookie before login vs after login. |
| Session puzzling | Same session variable used for different meanings. | Public flow sets variable used by protected flow. |
| Privilege-change failure | Session not renewed after role change. | User -> admin, password reset, MFA completion. |
| Concurrent-session weakness | App cannot show or revoke other sessions. | Login from two browsers. |
| Remember-me token weakness | Long-lived token acts like password. | Rotation, binding, revocation. |
| Cookie scope confusion | Cookie valid across too many subdomains/paths. | Domain and path attributes. |

### Session Fixation Flow

```mermaid
sequenceDiagram
    participant A as Attacker/Lab User
    participant S as Server
    A->>S: Visit site, receive anonymous session
    A->>S: Login using same session
    S-->>A: Session ID unchanged
    A->>S: Use fixed session as authenticated
    Note over S: Vulnerable if session was not regenerated
```

### Session Puzzling Flow

```mermaid
flowchart TD
    A[Public endpoint sets session.user_id] --> B[User later visits protected endpoint]
    B --> C{Protected endpoint checks real auth?}
    C -->|No| D[App trusts polluted session variable]
    C -->|Yes| E[Request rejected]
```

### Testing Tricks

| Trick | Why it matters |
|---|---|
| Save anonymous cookie, then login | Checks fixation. |
| Compare cookie after MFA completion | MFA should be a privilege boundary. |
| Trigger forgot-password before login | Recovery flows may seed identity variables. |
| Use two browsers | Finds concurrent-session and revocation issues. |
| Logout in one browser, test another | Finds incomplete session termination. |
| Change password, test old session | Old sessions should usually be invalidated. |
| Change role, test old cookie | Privilege transitions need session renewal. |

### Secure Design Notes

- Rotate session ID after login, MFA, password reset, and privilege change.
- Separate session variables by purpose.
- Do not let public routes write privileged session fields.
- Bind sensitive sessions to expected security context.
- Provide active-session list and revoke options.
- Invalidate old sessions after password reset or major security changes.

---

## 7.3 Workflow State Bypassing

### Simple Definition

Workflow bypass happens when the server trusts the UI order instead of verifying the workflow state itself.

### Common Workflow Attacks

| Attack | Example |
|---|---|
| Skip step | Go directly from cart to payment confirmation. |
| Repeat step | Apply same approval twice. |
| Reorder step | Confirm before review. |
| Stale state abuse | Use expired quote/reservation. |
| Client-side state trust | Change hidden field `approved=true`. |
| Direct endpoint access | Call `/admin/approve` without visiting approval UI. |
| Negative quantity / price logic | Abuse business math, not SQL/XSS. |
| Role transition abuse | Start as low user, complete as high user. |

### Workflow Bypass Flowchart

```mermaid
flowchart TD
    A[Normal workflow: Start] --> B[Step 1: Review]
    B --> C[Step 2: Confirm]
    C --> D[Step 3: Commit]
    A --> E[Attacker calls Step 3 directly]
    E --> F{Server checks completed steps?}
    F -->|No| G[Bypass succeeds]
    F -->|Yes| H[Rejected]
```

### Testing Tricks

| Trick | Use |
|---|---|
| Build a state diagram | Shows allowed and forbidden transitions. |
| Call final endpoints directly | Tests server-side step enforcement. |
| Replay one-time requests | Tests one-use state. |
| Modify hidden fields | Tests client-side trust. |
| Hold a flow open | Tests expiry and stale state. |
| Switch users mid-flow in lab | Tests session-user binding. |
| Test browser back button | Sometimes restores stale states. |

### Secure Design Notes

- Store workflow state server-side.
- Reject out-of-order transitions.
- Never trust hidden fields for approval, price, role, or completion state.
- Expire pending states.
- Bind workflow state to user, session, and transaction ID.
- Make destructive actions one-time and auditable.

---

## Module 7 Mind Map

```mermaid
mindmap
  root((Module 7: State & Workflow))
    Race Conditions
      Limit overrun
      TOCTOU
      Multi-endpoint race
      Hidden sub-state
      Idempotency failure
    Session Manipulation
      Fixation
      Puzzling
      Cookie scope
      Remember-me tokens
      Concurrent sessions
    Workflow Bypass
      Skip steps
      Repeat steps
      Reorder steps
      Stale state
      Client-side trust
    Fixes
      Transactions
      Session rotation
      Server-side workflow
      One-time records
      Audit logs
```

### Module 7 Memory Aid: **STATE**

| Letter | Meaning |
|---|---|
| S | Synchronize sensitive actions. |
| T | Trust only server-side state. |
| A | Always rotate sessions at privilege changes. |
| T | Tie transitions to verified prerequisites. |
| E | Enforce one-time use in the backend. |

---

# MODULE 8: Data Structure Compromise — Deserialization & File Primitives

## Module 8 Big Idea

Files and serialized data are not passive. They can control:

- What object is created.
- What path is opened.
- What parser runs.
- What storage location is used.
- What downstream process handles the content.

---

## 8.1 Insecure Deserialization

### Simple Definition

Deserialization converts stored or transmitted data back into an object. It becomes dangerous when the attacker controls that data and the application rebuilds it as trusted objects.

### Where to Look

| Location | Clue |
|---|---|
| Cookies | Long encoded blobs. |
| Hidden fields | Base64-looking values. |
| API body | Type metadata such as class/type names. |
| Message queues | Serialized job objects. |
| Cache/session stores | Native object blobs. |
| Remember-me tokens | Signed or unsigned object state. |

### Format Fingerprints

| Ecosystem | Common clue |
|---|---|
| Java serialization | `AC ED 00 05` or Base64 starting with `rO0` |
| PHP serialization | `O:`, `a:`, `s:`, `i:` style markers |
| Python pickle | Binary pickle or Base64 blob, often not human-readable |
| .NET JSON.NET | `$type` metadata when unsafe type handling is enabled |
| Node.js | JSON objects with trusted role/state fields |
| Ruby Marshal | Binary Marshal data |

### Attack Concepts Without Weaponized Payloads

| Concept | Safe classroom version |
|---|---|
| Field clobbering | Change harmless field like theme, role in toy app, or display name. |
| Type steering | Try to make app load a benign lab type. |
| Gadget chain | Explain as “object methods triggered automatically,” no real RCE payloads. |
| Signed object bypass | Modify object and observe signature failure. |
| Logic abuse | Change trusted serialized state in a lab app. |

### Deserialization Flowchart

```mermaid
flowchart TD
    A[User-controlled serialized data] --> B[Application deserializes]
    B --> C{Is type/data restricted and verified?}
    C -->|No| D[Attacker controls object fields or type]
    D --> E[Logic abuse or dangerous side effect]
    C -->|Yes| F[Safe DTO/plain data only]
```

### Testing Tricks

| Trick | Why it helps |
|---|---|
| Decode before attacking | Identify format first. |
| Change harmless fields | Confirms trust boundary safely. |
| Break the object gently | Error messages reveal deserializer/framework. |
| Look for type metadata | Type control is high risk. |
| Compare signed vs unsigned blobs | Unsigned state is easier to tamper with. |
| Search code for dangerous APIs | `pickle.loads`, `unserialize`, `ObjectInputStream`, unsafe type handling. |
| Test object reuse across privilege levels | Low-trust object may be accepted in high-trust route. |

### Secure Design Notes

- Avoid native object deserialization for user-controlled data.
- Use plain DTOs and strict schemas.
- Sign and integrity-protect state if it must leave the server.
- Restrict allowed classes/types.
- Never deserialize directly into domain or privileged objects.
- Log deserialization exceptions.

---

## 8.2 Path Traversal and File Read/Write Primitives

### Simple Definition

Path traversal happens when attacker-controlled input escapes the intended directory.

### Common File Primitive Types

| Primitive | Meaning |
|---|---|
| Arbitrary file read | Read files outside intended folder. |
| Arbitrary file write | Write to unexpected location. |
| File overwrite | Replace existing file. |
| Delete primitive | Remove file by path manipulation. |
| Archive extraction primitive | Zip/Tar extracts outside destination. |
| Include primitive | App loads attacker-controlled file as code/config/template. |

### Safe Traversal Probes

Use only harmless fixture files in your lab.

| Probe type | Example idea |
|---|---|
| Basic traversal | `../` to reach lab-only file. |
| Encoded traversal | Percent-encoded dot/slash characters. |
| Mixed separators | Windows `\` and Unix `/` variations in lab. |
| Double encoding | Encoded payload decoded twice by framework. |
| Absolute path test | Check if app accepts full paths. |
| Null-byte concept | Historical issue; discuss, do not rely on it. |

### Path Traversal Flowchart

```mermaid
flowchart TD
    A[User supplies filename] --> B[App joins base path + filename]
    B --> C{Canonicalized and allowlisted?}
    C -->|No| D[Filesystem resolves escape sequence]
    D --> E[File outside allowed directory accessed]
    C -->|Yes| F[Only approved file ID/path served]
```

### Testing Tricks

| Trick | Why it works |
|---|---|
| Identify intended root first | You need to know what “escape” means. |
| Test download, preview, import, export | File bugs hide in helper features. |
| Try encoded variants | Filters often check raw input only. |
| Test archive extraction | Zip Slip-style bugs are workflow file bugs. |
| Check write destinations | Upload + traversal can become overwrite. |
| Test logs and templates | File include can become more serious than file read. |
| Test object storage keys | Cloud buckets can have path/key confusion too. |

### Secure Design Notes

- Use file IDs instead of user-supplied paths.
- Normalize and canonicalize paths before checking.
- Enforce allowed root after normalization.
- Use allowlists, not blocklists.
- Store sensitive files outside webroot.
- Run file operations with least privilege.

---

## 8.3 Advanced File Upload Logic Attacks

### Simple Definition

File upload bugs happen when the app trusts the file name, extension, MIME type, storage path, or parser pipeline.

### Upload Attack Surfaces

| Surface | What to test |
|---|---|
| Extension validation | Is allowlist strict? |
| MIME type | Does server trust client header? |
| Magic bytes | Does content match claimed type? |
| Filename | Path separators, Unicode, long names, collisions. |
| Storage location | Webroot vs outside webroot vs object storage. |
| Retrieval | Can unauthenticated users fetch uploads? |
| Parser pipeline | Thumbnailer, metadata extractor, AV/CDR, PDF/image parsers. |
| Archive handling | Zip nesting, path escape, too many files. |
| Overwrite behavior | Same filename replaces another user’s file. |

### Lab-Safe Upload Tricks

Do **not** upload shells or destructive files. Use harmless markers.

| Trick | Safe version |
|---|---|
| Extension mismatch | Text file named as image in lab. |
| MIME mismatch | Send harmless file with wrong content type. |
| Magic-byte mismatch | File header does not match extension. |
| Double extension | Harmless `avatar.jpg.txt` style test. |
| Unicode filename | Confusable characters in lab filename. |
| Long filename | Tests truncation and collision. |
| Same filename twice | Tests overwrite risk. |
| Metadata-heavy image | Tests parser error handling safely. |
| Archive extraction | Zip with harmless files and lab paths only. |
| Public retrieval check | Upload harmless marker, test who can access it. |

### File Upload Flowchart

```mermaid
flowchart TD
    A[User uploads file] --> B[Server validates metadata]
    B --> C{Only extension/MIME checked?}
    C -->|Yes| D[Weak validation]
    D --> E[Unsafe storage or parser chain]
    E --> F[Overwrite, exposure, parser abuse, or execution risk]
    C -->|No| G[Extension + signature + size + content checked]
    G --> H[Server renames and stores safely]
    H --> I[Retrieved through controlled handler]
```

### Secure Design Notes

- Use extension allowlists.
- Verify file signature/magic bytes.
- Do not trust `Content-Type` alone.
- Rename files server-side.
- Store outside webroot or on isolated storage.
- Do not allow direct execution of uploaded files.
- Apply size limits.
- Sandbox parser/thumbnail operations.
- Strip metadata where possible.
- Use authorization checks on retrieval.

---

## Module 8 Mind Map

```mermaid
mindmap
  root((Module 8: Data & File Primitives))
    Deserialization
      Format fingerprinting
      Field clobbering
      Type metadata
      Signed state
      Safe DTOs
    Path Traversal
      Encodings
      Separators
      Canonicalization
      Read primitive
      Write primitive
      Archive extraction
    File Upload
      Extension
      MIME
      Magic bytes
      Filename tricks
      Parser pipeline
      Storage isolation
    Fixes
      Allowlists
      Server-side names
      Sandbox parsers
      Least privilege
```

### Module 8 Memory Aid: **FILES**

| Letter | Meaning |
|---|---|
| F | Fingerprint formats and file types. |
| I | Isolate upload storage and parsers. |
| L | Limit paths, types, size, and access. |
| E | Enforce canonicalization and allowlists. |
| S | Sign state or safely serialize plain data only. |

---

# MODULE 9: Web Application Authentication Flaws

## Module 9 Big Idea

Authentication is not one page. It is a state machine.

The key question is:

> Does every sensitive route verify the final trusted state, or only one step of the login flow?

---

## 9.1 MFA Bypass Through Logic Flaws

### Simple Definition

MFA bypass happens when the app treats password success as full login, or when alternate paths do not enforce MFA.

### Common MFA Bypass Subjects

| Subject | What to test |
|---|---|
| Step-one bypass | Access account after password but before OTP. |
| API bypass | API checks login but not MFA. |
| Mobile route bypass | Mobile endpoints use weaker auth state. |
| Backup code weakness | Codes reused, predictable, or not rate-limited. |
| Remember-device token | Token not bound, too long-lived, or reusable. |
| Factor reset | Attacker can remove or replace MFA with weak verification. |
| Factor enrollment | New factor added without existing factor proof. |
| OAuth/SSO path | Federated login bypasses local MFA policy. |
| Recovery flow | Password reset logs user in without MFA. |

### MFA Logic Flowchart

```mermaid
flowchart TD
    A[User submits password] --> B[Server sets password_ok]
    B --> C[User requests account/API route]
    C --> D{Route requires mfa_verified?}
    D -->|No| E[MFA bypass]
    D -->|Yes| F[Challenge required]
    F --> G[Correct factor submitted]
    G --> H[Server sets mfa_verified]
```

### Testing Tricks

Use only your own lab account.

| Trick | Why it matters |
|---|---|
| Stop after password step | Checks if first factor is treated as full auth. |
| Directly request account page | Tests browser route enforcement. |
| Directly request API endpoint | APIs often miss MFA checks. |
| Try factor change after login | Sensitive changes need step-up auth. |
| Test backup codes | They need single-use, entropy, and rate limits. |
| Test remember-device token | It should be scoped, rotated, and revocable. |
| Reset password, then test MFA state | Recovery should not silently bypass MFA. |
| Try SSO login path | SSO users may skip local MFA controls. |

### Secure Design Notes

- Use a final server-side state like `mfa_verified=true`.
- Check that state on every sensitive route and API.
- Rate-limit OTP and backup code attempts.
- Notify users of factor changes.
- Require existing factor or strong re-verification for factor reset.
- Prefer phishing-resistant MFA for high-risk apps.

---

## 9.2 Password Reset Chain Attacks

### Simple Definition

Password reset is dangerous because it can replace login. A weak reset flow can become account takeover.

### Password Reset Attack Chain

```mermaid
flowchart TD
    A[Request reset] --> B{User enumeration?}
    B --> C[Token generated]
    C --> D{Token strong, single-use, expiring?}
    D -->|No| E[Token abuse]
    D -->|Yes| F[Reset link delivered]
    F --> G{Trusted host used in link?}
    G -->|No| H[Reset poisoning risk]
    G -->|Yes| I[Password changed]
    I --> J{Old sessions invalidated?}
    J -->|No| K[Old session remains active]
    J -->|Yes| L[Secure reset complete]
```

### Password Reset Subjects

| Subject | What to test |
|---|---|
| Account enumeration | Different message or timing for valid users. |
| Reset flooding | No rate limit on reset emails. |
| Token entropy | Short, guessable, or predictable tokens. |
| Token reuse | Same token works more than once. |
| Token expiry | Token valid too long. |
| Host header trust | Reset link built from attacker-controlled host. |
| Referrer leakage | Token leaks to third-party content. |
| Auto-login after reset | User becomes logged in without normal checks. |
| Old session survival | Old sessions remain valid after password change. |
| Email change chain | Reset plus email change can hijack account. |

### Lab-Safe Testing Tricks

| Trick | Safe version |
|---|---|
| Compare valid vs fake account | Use your own lab user and fake lab user. |
| Measure response timing | Look for obvious difference, not exact side-channel exploitation. |
| Reuse reset link | Token should fail after first use. |
| Reset password twice | Old links should become invalid. |
| Modify host in local lab | Reset URL should use trusted configured origin. |
| Check old browser session | Password reset should invalidate old sessions. |
| Check notification | User should get security email after reset. |
| Check MFA after reset | Reset should not silently disable MFA. |

### Secure Design Notes

- Same response for valid and invalid accounts.
- Rate-limit reset requests.
- Use long random tokens.
- Store reset tokens hashed server-side.
- Make tokens single-use and short-lived.
- Build reset URLs from trusted configuration, not request headers.
- Do not auto-login after reset unless risk has been carefully handled.
- Invalidate old sessions after reset.
- Notify users after password changes.

---

## 9.3 SSO / OAuth / OpenID Connect Implementation Flaws

### Simple Definition

OAuth and SSO flaws happen when login responses, codes, tokens, redirect URIs, or user identity claims are not strongly bound to the correct client, session, and issuer.

### Key Terms

| Term | Simple meaning |
|---|---|
| Client | The application using OAuth/SSO. |
| Authorization Server | The identity provider / login server. |
| Resource Owner | The user. |
| Authorization Code | Temporary code exchanged for tokens. |
| Redirect URI | Where the provider sends the response. |
| State | Random value binding response to browser session. |
| Nonce | Random value binding ID token to request. |
| PKCE | Code protection against interception/replay. |
| Issuer | Which identity provider created the token. |
| Audience | Which app/API the token is for. |

### Common OAuth/SSO Flaws

| Flaw | Risk |
|---|---|
| Weak `redirect_uri` matching | Code/token sent to wrong place. |
| Missing `state` | Login CSRF or response injection. |
| Weak `state` binding | Attacker uses own response in victim session. |
| Missing OIDC `nonce` | ID token replay risk. |
| Missing PKCE | Authorization code interception risk. |
| Code reuse | Same code can be exchanged more than once. |
| Wrong issuer accepted | Mix-up between identity providers. |
| Weak audience validation | Token for one app accepted by another. |
| Email-based account linking | Account takeover if email claim is not trusted/verified. |
| Implicit flow in modern app | Token exposed in browser URL fragments/logs. |
| Token in URL/referrer | Leakage to logs or third parties. |

### OAuth Flowchart

```mermaid
flowchart TD
    A[Client starts OAuth login] --> B[Authorization request]
    B --> C{redirect_uri exact match?}
    C -->|No| D[Code/token leakage risk]
    C -->|Yes| E[User authenticates]
    E --> F[Provider redirects back with code + state]
    F --> G{Client validates state and nonce?}
    G -->|No| H[Login CSRF or replay risk]
    G -->|Yes| I[Client exchanges code]
    I --> J{PKCE, issuer, audience valid?}
    J -->|No| K[Code injection, mix-up, or token confusion]
    J -->|Yes| L[Secure federated login]
```

### OAuth Testing Tricks — Lab Only

| Trick | What it tests |
|---|---|
| Change `redirect_uri` slightly | Exact redirect matching. |
| Remove `state` | Client-side state enforcement. |
| Reuse old `state` | Session binding. |
| Reuse authorization code | One-time code enforcement. |
| Login with attacker account then swap response | Login CSRF concept in lab. |
| Test two IdPs | Issuer mix-up validation. |
| Change audience in test token | Audience validation. |
| Test email linking | App should not trust unverified email claims. |
| Check URL logs | Tokens/codes should not leak into logs/referrers. |
| Disable PKCE in lab client | Confirms server requires modern protection. |

### Secure Design Notes

- Require exact redirect URI matching.
- Use authorization code flow with PKCE.
- Do not use implicit flow for new apps.
- Generate strong `state` and bind it to the user session.
- Validate OIDC `nonce`.
- Validate issuer and audience.
- Make authorization codes one-time and short-lived.
- Keep tokens out of URLs and browser storage where possible.
- Be careful with account linking by email.
- Use step-up MFA for sensitive account actions.

---

## Module 9 Mind Map

```mermaid
mindmap
  root((Module 9: Authentication State))
    MFA Bypass
      password_ok vs mfa_verified
      API bypass
      Backup codes
      Remember device
      Factor reset
      SSO path
    Password Reset
      Enumeration
      Token strength
      Host header
      Token reuse
      Old sessions
      Notifications
    OAuth and SSO
      redirect_uri
      state
      nonce
      PKCE
      issuer
      audience
      account linking
    Fixes
      Server-side auth state
      Rate limits
      Session invalidation
      Exact validation
```

### Module 9 Memory Aid: **FAIR**

| Letter | Meaning |
|---|---|
| F | Factor enforcement everywhere. |
| A | Account recovery hardened. |
| I | Issuer, audience, and redirect validation. |
| R | Replay resistance and rate limits. |

---

# Combined Attack Checklist

## Module 7 Checklist

- [ ] Can one-time actions be used twice in parallel?
- [ ] Can steps be skipped, repeated, or reordered?
- [ ] Does the session rotate after login, MFA, and privilege changes?
- [ ] Can public routes set protected session variables?
- [ ] Are old sessions killed after password reset?
- [ ] Does the backend enforce workflow order?
- [ ] Are hidden fields trusted for price, approval, role, or status?

## Module 8 Checklist

- [ ] Does traffic contain serialized object blobs?
- [ ] Is user-controlled data deserialized into native objects?
- [ ] Can type metadata be controlled?
- [ ] Can file paths escape intended roots?
- [ ] Are encoded path variants handled safely?
- [ ] Are uploads checked by extension, MIME, signature, size, and content?
- [ ] Are uploaded files renamed and stored outside webroot?
- [ ] Are parsers sandboxed?
- [ ] Can one user overwrite or fetch another user’s file?

## Module 9 Checklist

- [ ] Does every route require completed MFA state?
- [ ] Do APIs enforce MFA, not just web pages?
- [ ] Are backup codes single-use and rate-limited?
- [ ] Is factor reset protected by strong verification?
- [ ] Are password reset responses uniform?
- [ ] Are reset tokens strong, single-use, expiring, and stored safely?
- [ ] Are reset links built from trusted host config?
- [ ] Are old sessions invalidated after reset?
- [ ] Does OAuth require exact redirect URI matching?
- [ ] Are `state`, `nonce`, PKCE, issuer, and audience validated?

---

# Instructor Demo Ideas

## Demo 1: Race Condition Coupon Lab

**Setup:** Toy shop with coupon `LAB10` that should work once.  
**Vulnerable result:** Two parallel redemptions both succeed.  
**Secure result:** One success, one rejection.

Teaching point: race bugs are backend state bugs, not “fast clicking” bugs.

---

## Demo 2: Session Fixation Lab

**Setup:** User receives anonymous session, then logs in.  
**Vulnerable result:** Session ID stays the same.  
**Secure result:** Session ID rotates after login and MFA.

Teaching point: authentication is a privilege boundary.

---

## Demo 3: Workflow Bypass Lab

**Setup:** Checkout requires `review -> confirm -> pay`.  
**Vulnerable result:** Direct call to `pay` works.  
**Secure result:** Server rejects because `review_complete` is missing.

Teaching point: server must enforce workflow state.

---

## Demo 4: Deserialization Marker Lab

**Setup:** Toy app accepts serialized profile state.  
**Vulnerable result:** Lab marker field changes trusted state.  
**Secure result:** App rejects tampered object or parses only plain DTO.

Teaching point: unsafe object reconstruction is dangerous even before RCE.

---

## Demo 5: Upload Validation Lab

**Setup:** Avatar upload service.  
**Vulnerable result:** Harmless text file with image extension accepted.  
**Secure result:** App checks extension, signature, size, content, and safe storage.

Teaching point: MIME and extension are not enough.

---

## Demo 6: MFA Step Bypass Lab

**Setup:** Login sets `password_ok`; MFA later sets `mfa_verified`.  
**Vulnerable result:** Account page checks only `password_ok`.  
**Secure result:** Account page requires `mfa_verified`.

Teaching point: MFA is a state gate, not a page.

---

## Demo 7: Password Reset Chain Lab

**Setup:** Local mail sink receives reset links.  
**Vulnerable result:** Old token reuse or old session survives.  
**Secure result:** Token is one-time, short-lived, and old sessions are invalidated.

Teaching point: reset flow is authentication.

---

## Demo 8: OAuth Binding Lab

**Setup:** Local identity provider and client.  
**Vulnerable result:** Client accepts missing `state` or weak redirect URI.  
**Secure result:** Exact redirect, session-bound state, PKCE, nonce, issuer, audience.

Teaching point: OAuth security is binding security.

---

# Student Exercise Sheet

## Exercise A: Find the Broken State

For each scenario, students answer: **What state is trusted incorrectly?**

1. A coupon can be used twice with two fast requests.
2. A user logs in and the session ID does not change.
3. `/checkout/pay` works without visiting `/checkout/review`.
4. A profile cookie contains serialized role data.
5. File preview accepts `../` and reads a lab fixture.
6. Avatar upload accepts a text file as an image.
7. API returns account data after password step but before MFA.
8. Reset link works twice.
9. OAuth client accepts callback with missing `state`.
10. SSO creates account based only on unverified email.

## Exercise B: Report Like a Professional

For one finding, students write:

- Title
- Affected endpoint or flow
- Preconditions
- Safe proof steps
- Evidence
- Business impact
- Root cause
- Recommended fix
- Retest steps

---

# Quick Quiz

1. Why is a race condition usually fixed in the backend, not the frontend?
2. What should happen to a session ID after login?
3. Why are hidden fields unsafe for approval or price state?
4. What is the difference between a filename and a file ID?
5. Why is native deserialization dangerous with untrusted input?
6. Why is checking only file extension weak?
7. What is the difference between `password_ok` and `mfa_verified`?
8. Why should password reset tokens be single-use?
9. What does OAuth `state` protect?
10. Why should `redirect_uri` matching be exact?

---

# Final One-Page Cheat Sheet

## Attack Questions

Ask these in every advanced web test:

1. Can I do this twice?
2. Can I do this out of order?
3. Can I do this before verification completes?
4. Can I keep old state after a security change?
5. Can I make the server trust client-controlled state?
6. Can I change the file name, path, type, or parser?
7. Can I reuse a token, code, link, or session?
8. Can I make one flow complete another flow’s job?

## Defensive Pattern

```mermaid
flowchart LR
    A[Client input] --> B[Normalize]
    B --> C[Validate]
    C --> D[Bind to user/session/transaction]
    D --> E[Authorize every sensitive action]
    E --> F[Commit atomically]
    F --> G[Log and monitor]
```

---

# Recommended Lab Tools

| Tool | Use |
|---|---|
| OWASP Juice Shop | General web logic and auth practice. |
| OWASP WebGoat | Structured training app. |
| PortSwigger Web Security Academy | Guided labs for race, auth, OAuth, upload, deserialization. |
| OWASP ZAP or Burp Suite Community | Proxy, inspect, replay lab traffic. |
| Docker Compose | Run isolated lab stack. |
| Keycloak | Local OAuth/OIDC identity provider. |
| Mailpit/MailHog | Safe local email sink for reset links. |

---

# Suggested References

- OWASP Web Security Testing Guide
- OWASP Cheat Sheet Series: Session Management, File Upload, Deserialization, Forgot Password, MFA, OAuth
- PortSwigger Web Security Academy
- CWE-22 Path Traversal
- CWE-362 Race Condition
- CWE-434 Unrestricted Upload of File with Dangerous Type
- NIST SP 800-63B Digital Identity Guidelines
- OAuth 2.0 Security Best Current Practice / RFC 9700
- RFC 7636 PKCE
- OpenID Connect Core

---

# Instructor Closing Message

Advanced web attacks are usually not magic payloads. They are careful tests of **state, order, timing, trust, and binding**.

The best student takeaway:

> If the server does not prove the state itself, the attacker will try to invent the state.


---

# Appendix: Real-World CVE Case Studies and Safe Attacker Scenarios

Use this appendix after the main theory section. It gives students real-world anchors for each attack area without turning the class into a weaponized exploit walkthrough.

**Teaching rule:** explain the attacker’s reasoning, the vulnerable assumption, the business impact, and the fix. Do **not** provide live exploit payloads, public-target instructions, or copy-paste exploit chains. Recreate only simplified, harmless behavior inside your own lab.

## Quick Case Map

| Course section | Real-world case | Why it fits | Safe classroom focus |
|---|---|---|---|
| Race Conditions | PortSwigger 2023 research: *Smashing the State Machine* | Shows real web race bugs, hidden sub-states, email-change races, and high-profile targets. | Teach timing/state collision with harmless coupon or email-marker lab. |
| Session Manipulation | CVE-2025-54236, Adobe Commerce / Magento Open Source | Improper input validation leading to security feature bypass and session takeover risk. | Teach session trust boundaries and API validation. |
| Workflow State Bypassing | CVE-2023-22515, Atlassian Confluence | Broken access control allowed unauthorized administrator account creation on public instances. | Teach setup-flow and admin-flow revalidation. |
| Insecure Deserialization | CVE-2017-9805, Apache Struts REST Plugin | XStream deserialization without type filtering led to RCE risk. | Teach unsafe object reconstruction and allowlisted types. |
| Path Traversal | CVE-2021-41773 / CVE-2021-42013, Apache HTTP Server | Path normalization regression allowed traversal outside configured directories; incomplete first fix. | Teach canonicalization, path roots, and patch verification. |
| Advanced File Upload Logic | CVE-2021-22205, GitLab CE/EE | Image files passed to a parser were not validated correctly, leading to remote command execution. | Teach upload pipeline risk: validation + parser + post-processing. |
| MFA Bypass | CVE-2026-0723, GitLab CE/EE | Forged device responses could bypass 2FA when the attacker knew a victim credential ID. | Teach MFA as server-side state, not just a screen. |
| Password Reset Chains | CVE-2026-23813, HPE Aruba AOS-CX | Web management authentication bypass could allow admin password reset in some cases. | Teach recovery/reset flows as critical admin actions. |
| SSO/OAuth/OIDC | CVE-2025-55241, Microsoft Entra ID Actor Tokens | Token validation failure allowed cross-tenant impersonation in Azure AD Graph according to public research. | Teach issuer, tenant, audience, token binding, and legacy-protocol risk. |

---

## 1. Module 7 Case: Race Conditions and Hidden State

### Case: PortSwigger “Smashing the State Machine” research, 2023

**What happened:** PortSwigger’s research showed that web race conditions go beyond simple “redeem twice” bugs. The research described hidden sub-states during normal HTTP request processing, realistic race windows, and real-world examples involving email or role state confusion. One highlighted pattern involved simultaneous email-change behavior where different confirmation values could become confused across concurrent operations.

**Vulnerable assumption:**

> “Each request is atomic, and the application will finish one security decision before another request can interact with the same state.”

That assumption is often false. A single HTTP request can briefly pass through multiple internal states before the final response is sent.

### Safe attacker scenario for class

1. The attacker identifies a state-changing feature such as coupon redemption, email update, invite acceptance, role selection, or password reset.
2. The attacker asks: “What object is shared?” Examples: account record, cart, email field, reset token, session object, rate-limit counter.
3. The attacker sends two harmless lab requests at nearly the same time.
4. If both requests pass the “check” before either performs the “write,” the app may accept an impossible state.
5. The attacker looks for duplicate success, mixed state, wrong email confirmation, skipped role choice, or inconsistent audit events.

**Classroom-safe demo idea:** use a local coupon lab. The vulnerable version allows the same `LAB10` coupon to apply twice under a parallel request burst. The fixed version uses an atomic database update or unique single-use record.

```mermaid
flowchart TD
    A[Attacker finds shared state] --> B[Two requests target same object]
    B --> C[Both pass server check]
    C --> D{Is update atomic?}
    D -->|No| E[Duplicate success or mixed state]
    D -->|Yes| F[One success, one rejected]
    E --> G[Lesson: lock or atomically update server state]
```

**Detection clues:** unusually close timestamps, duplicate success events, one-time token used twice, two writes to the same record, or audit trail order that should be impossible.

**Fix pattern:** atomic transactions, database constraints, idempotency keys checked server-side, single-use records, locking/queueing for high-value transitions, and retry-safe business logic.

**Sources:**
- https://portswigger.net/research/smashing-the-state-machine
- https://portswigger.net/web-security/race-conditions

---

## 2. Module 7 Case: Session Manipulation

### Case: CVE-2025-54236, Adobe Commerce / Magento Open Source “SessionReaper”

**What happened:** Adobe’s bulletin says CVE-2025-54236 affected Adobe Commerce and Magento Open Source, involved improper input validation, required no authentication or admin privileges, and successful exploitation could lead to security feature bypass. Adobe later noted that the CVE was being exploited in the wild.

**Why it belongs here:** this is not a classic “steal cookie from browser” lesson. It is a stronger session/state lesson: server-side API input validation can become a session takeover or session trust failure when the application lets unauthenticated input influence privileged session behavior.

**Vulnerable assumption:**

> “Only legitimate application flows can influence customer session state.”

### Safe attacker scenario for class

1. The attacker studies public API routes and looks for routes that accept complex request bodies.
2. The attacker searches for parameters that affect identity, cart/customer context, or session-linked objects.
3. The attacker sends malformed but non-destructive lab requests to see whether the server rejects invalid state cleanly.
4. In the vulnerable pattern, the server accepts input that should never be trusted before authentication.
5. The result is a security feature bypass or session takeover condition.

**Classroom-safe demo idea:** build a toy shop API where an unauthenticated request can set `customer_id` in server-side session state. Students prove the issue by changing only their own lab account marker, then patch the API so identity is derived only from a verified session.

```mermaid
flowchart TD
    A[Unauthenticated API request] --> B[Complex input reaches session-sensitive logic]
    B --> C{Server validates identity source?}
    C -->|No| D[Session/customer state becomes attacker-influenced]
    D --> E[Security feature bypass or takeover risk]
    C -->|Yes| F[Request rejected or treated as anonymous]
```

**Detection clues:** unauthenticated calls to customer/session APIs, session identifiers followed by unusual identity changes, API errors near account takeover attempts, and requests to patched vulnerable routes.

**Fix pattern:** never accept identity/session authority from request body fields; bind identity to server-side authenticated session only; validate object ownership; patch affected versions; add API-level anomaly logging.

**Sources:**
- https://helpx.adobe.com/security/products/magento/apsb25-88.html
- https://nvd.nist.gov/vuln/detail/CVE-2025-54236

---

## 3. Module 7 Case: Workflow State Bypassing

### Case: CVE-2023-22515, Atlassian Confluence Data Center and Server

**What happened:** Atlassian described CVE-2023-22515 as a broken access control vulnerability in Confluence Data Center and Server. The advisory states that external attackers may have exploited publicly accessible instances to create unauthorized Confluence administrator accounts and access Confluence instances. Atlassian also advised blocking access to `/setup/*` endpoints as an interim mitigation when immediate upgrade was not possible.

**Vulnerable assumption:**

> “Setup or administrative workflow endpoints cannot be reached in a dangerous state after installation.”

This is a classic workflow-state failure: a route that should only be valid during setup can become reachable in a production state.

### Safe attacker scenario for class

1. The attacker maps special lifecycle routes: setup, install, migration, bootstrap, recovery, admin enrollment, and first-run configuration.
2. The attacker checks whether those routes are still exposed after the product is already configured.
3. The attacker attempts to reach later workflow steps without completing earlier prerequisites.
4. In the vulnerable pattern, the server treats a production instance as though it were still in setup mode.
5. That creates an unauthorized admin path.

**Classroom-safe demo idea:** a local admin setup lab has `/setup/start`, `/setup/admin`, and `/dashboard`. The vulnerable version lets `/setup/admin` run after installation. The secure version requires a server-side `setup_mode=true` flag and permanently disables the route after setup.

```mermaid
flowchart TD
    A[Production app is already configured] --> B[Legacy setup endpoint still reachable]
    B --> C{Does server verify setup mode?}
    C -->|No| D[Attacker completes admin-only workflow]
    D --> E[Unauthorized administrator account]
    C -->|Yes| F[Endpoint blocked after setup]
```

**Detection clues:** requests to setup endpoints on production systems, newly created admin users, unexpected membership in admin groups, and internet-facing access to install/bootstrap paths.

**Fix pattern:** remove or block setup routes after installation, enforce lifecycle state server-side, require strong authentication and authorization on admin enrollment, and monitor for impossible workflow transitions.

**Sources:**
- https://confluence.atlassian.com/security/cve-2023-22515-broken-access-control-vulnerability-in-confluence-data-center-and-server-1295682276.html
- https://nvd.nist.gov/vuln/detail/CVE-2023-22515

---

## 4. Module 8 Case: Insecure Deserialization

### Case: CVE-2017-9805, Apache Struts REST Plugin

**What happened:** NVD describes CVE-2017-9805 as an Apache Struts REST Plugin flaw where XStream was used for XML deserialization without type filtering, which could lead to remote code execution when XML payloads were deserialized.

**Vulnerable assumption:**

> “XML or serialized object input is just data.”

In deserialization flaws, input may rebuild objects, trigger constructors or magic methods, or instantiate types the developer never intended to expose.

### Safe attacker scenario for class

1. The attacker identifies an endpoint that consumes XML or another structured object format.
2. The attacker fingerprints whether the endpoint maps input directly into runtime objects.
3. The attacker checks whether type selection is controlled by the client or restricted by the server.
4. In the vulnerable pattern, the server accepts attacker-chosen object types or object graphs.
5. Dangerous side effects can occur during reconstruction.

**Classroom-safe demo idea:** use a toy XML deserializer that accepts only a harmless `MessageDTO`. The vulnerable version accepts arbitrary class names and writes a benign `DESER-POC` marker to logs. The fixed version rejects anything outside a strict DTO allowlist.

```mermaid
flowchart TD
    A[Structured object input arrives] --> B[Deserializer rebuilds object]
    B --> C{Type filtering enforced?}
    C -->|No| D[Attacker-influenced object graph]
    D --> E[Dangerous side effect during reconstruction]
    C -->|Yes| F[Only safe DTO is accepted]
```

**Detection clues:** XML object payloads, serialized magic bytes, `$type` fields, deserialization exceptions, references to unexpected classes, or requests with unusual content types.

**Fix pattern:** avoid native object deserialization for untrusted input; use simple DTOs; enforce type allowlists; sign and verify messages where needed; patch vulnerable frameworks and libraries.

**Sources:**
- https://nvd.nist.gov/vuln/detail/CVE-2017-9805
- https://struts.apache.org/docs/s2-052.html

---

## 5. Module 8 Case: Path Traversal

### Case: CVE-2021-41773 and CVE-2021-42013, Apache HTTP Server

**What happened:** NVD describes CVE-2021-41773 as a path-normalization flaw in Apache HTTP Server 2.4.49 that allowed path traversal to map URLs to files outside configured directories under certain configurations. NVD also notes that the initial fix in 2.4.50 was incomplete and points to CVE-2021-42013.

**Vulnerable assumption:**

> “After URL normalization, the requested path is still inside the intended directory.”

Path traversal happens when the application or server disagrees with the operating system about where a path finally resolves.

### Safe attacker scenario for class

1. The attacker finds a route that maps URL path segments to files.
2. The attacker tests whether encoded path segments are decoded before or after security checks.
3. The attacker checks whether aliases, static-file roots, and script directories are protected consistently.
4. In the vulnerable pattern, normalization fails and the final resolved path escapes the intended root.
5. If script execution is enabled, traversal can chain into code execution.

**Classroom-safe demo idea:** create a local file viewer with `public/report.txt` and `private/lab-note.txt`. Students test whether traversal can read only the harmless private fixture. The fixed version resolves the canonical path and rejects anything outside the allowed root.

```mermaid
flowchart TD
    A[URL contains file path segment] --> B[Server decodes and normalizes]
    B --> C{Final path inside allowed root?}
    C -->|No check or bad check| D[Traversal escapes directory]
    D --> E[Unauthorized file read or worse]
    C -->|Strict check| F[Request blocked]
```

**Detection clues:** traversal markers, repeated encoded separators, requests for OS files, unexpected static-file 200 responses, and access to files outside published routes.

**Fix pattern:** canonicalize before authorization; compare final resolved path to an allowed root; use file IDs instead of raw paths; deny by default; verify patches because first fixes can be incomplete.

**Sources:**
- https://nvd.nist.gov/vuln/detail/CVE-2021-41773
- https://nvd.nist.gov/vuln/detail/CVE-2021-42013

---

## 6. Module 8 Case: Advanced File Upload Logic Attacks

### Case: CVE-2021-22205, GitLab CE/EE image parser issue

**What happened:** NVD states that GitLab CE/EE did not properly validate image files passed to a file parser, resulting in remote command execution. This is a strong example of why upload security is not just extension checking; the dangerous step may be downstream parsing.

**Vulnerable assumption:**

> “If a file looks like an image and is accepted by the upload form, it is safe for backend parsers.”

### Safe attacker scenario for class

1. The attacker identifies upload features: avatars, attachments, imports, markdown images, issue attachments, or profile images.
2. The attacker maps post-upload processing: metadata extraction, thumbnail generation, archive extraction, document conversion, or antivirus scanning.
3. The attacker checks whether the app validates content before sending it to privileged parsers.
4. In the vulnerable pattern, malformed content reaches a parser that treats file metadata as instructions or unsafe structured data.
5. The upload becomes a server-side parser attack, not just a stored file attack.

**Classroom-safe demo idea:** students upload harmless files with mismatched extension, MIME type, and signature to a toy avatar service. The vulnerable version logs parser errors and trusts extension. The secure version validates signature, rewrites images, stores outside webroot, and runs parsers in a sandbox.

```mermaid
flowchart TD
    A[User uploads file] --> B[Basic upload validation]
    B --> C[File sent to parser or metadata extractor]
    C --> D{Parser isolated and input validated?}
    D -->|No| E[Parser-level compromise risk]
    D -->|Yes| F[Safe processing or rejection]
```

**Detection clues:** upload followed by parser crashes, unusual metadata extraction errors, requests using image routes before authentication, and newly uploaded files that trigger backend process anomalies.

**Fix pattern:** validate extension, MIME, signature, and content; rewrite images; sandbox parsers; store files outside webroot; use least-privilege processing accounts; patch parsing libraries.

**Sources:**
- https://nvd.nist.gov/vuln/detail/CVE-2021-22205
- https://gitlab.com/gitlab-org/cves/-/blob/master/2021/CVE-2021-22205.json

---

## 7. Module 9 Case: MFA Bypass Through Logic Flaws

### Case: CVE-2026-0723, GitLab CE/EE 2FA bypass

**What happened:** NVD describes CVE-2026-0723 as a GitLab CE/EE issue affecting versions before fixed releases 18.6.4, 18.7.2, and 18.8.2. It could allow a person with existing knowledge of a victim’s credential ID to bypass two-factor authentication by submitting forged device responses.

**Vulnerable assumption:**

> “The second-factor device response is valid if the flow reaches the expected handler.”

MFA must be a verified server-side state with strong binding to the user, device, challenge, and session. A handler accepting a forged or weakly validated response breaks that state machine.

### Safe attacker scenario for class

1. The attacker completes or imitates the first-factor stage.
2. The attacker targets the second-factor verification route.
3. The attacker looks for weak binding between device ID, challenge, user identity, and session.
4. In the vulnerable pattern, the server accepts a forged device response or fails to check a critical return value.
5. The attacker reaches the account without a valid second factor.

**Classroom-safe demo idea:** create a toy MFA app where `password_ok=true` and `mfa_verified=true` are separate states. The vulnerable version trusts a submitted `device_ok` field. The fixed version verifies a server-issued challenge bound to the session and user.

```mermaid
flowchart TD
    A[Password step passes] --> B[MFA challenge created]
    B --> C[Device response submitted]
    C --> D{Response bound to user, session, and challenge?}
    D -->|No| E[MFA bypass]
    D -->|Yes| F[mfa_verified set server-side]
```

**Detection clues:** successful logins where MFA verification has missing or abnormal challenge data, device response failures followed by success, use of unknown credential IDs, and account access immediately after incomplete MFA state.

**Fix pattern:** bind MFA challenge to user/session/device; verify all return values; reject unknown credential IDs; require reauthentication for factor changes; add rate limits and alerting.

**Sources:**
- https://nvd.nist.gov/vuln/detail/CVE-2026-0723
- https://about.gitlab.com/releases/2026/01/21/patch-release-gitlab-18-8-2-released/

---

## 8. Module 9 Case: Password Reset Chain Attacks

### Case: CVE-2026-23813, HPE Aruba AOS-CX web management interface

**What happened:** NVD describes CVE-2026-23813 as a vulnerability in the web-based management interface of AOS-CX switches that could let an unauthenticated remote actor circumvent authentication controls. In some cases, this could enable resetting the admin password.

**Why it belongs here:** it demonstrates the highest-risk version of password reset logic: recovery or reset operations for an administrative account. Even if the product is a network device, the vulnerable surface is a web management interface and the lesson maps directly to web app recovery flows.

**Vulnerable assumption:**

> “Password reset is just a helper feature.”

Password reset is an authentication ceremony. If it can change an administrator password, it must be protected like login or stronger.

### Safe attacker scenario for class

1. The attacker finds a web management login and recovery/reset flow.
2. The attacker checks whether reset routes require a valid authenticated session, trusted recovery token, or physical/local proof.
3. The attacker tests whether unauthenticated requests can reach reset logic.
4. In the vulnerable pattern, authentication checks are bypassed and reset logic can be triggered.
5. The attacker gains administrative access by changing the password.

**Classroom-safe demo idea:** build a local admin portal with `/forgot-admin-password`. The vulnerable version resets the admin password when given only a username. The fixed version disables remote admin reset or requires a one-time recovery token, rate limits, audit logging, and out-of-band approval.

```mermaid
flowchart TD
    A[Unauthenticated user reaches reset flow] --> B[Reset request targets admin account]
    B --> C{Strong recovery proof required?}
    C -->|No| D[Admin password can be reset]
    D --> E[Account takeover]
    C -->|Yes| F[Reset denied or requires verified recovery]
```

**Detection clues:** reset attempts against admin accounts, reset endpoints hit before login, sudden admin password changes, new sessions immediately after reset, and management interface access from unusual networks.

**Fix pattern:** require strong proof for reset, disable remote admin recovery where possible, enforce rate limits, log and alert on admin recovery, invalidate old sessions, and restrict management interfaces to trusted networks.

**Sources:**
- https://nvd.nist.gov/vuln/detail/CVE-2026-23813
- https://support.hpe.com/hpesc/public/docDisplay?docId=hpesbnw05027en_us&docLocale=en_US

---

## 9. Module 9 Case: SSO/OAuth/OIDC Token Binding Failure

### Case: CVE-2025-55241, Microsoft Entra ID Actor Tokens / Azure AD Graph

**What happened:** Microsoft assigned CVE-2025-55241 to a critical Entra ID issue. Public research by Dirk-jan Mollema describes a failure involving undocumented Actor tokens and the legacy Azure AD Graph API not properly validating the originating tenant, allowing cross-tenant access. The researcher states that the issue could have allowed impersonation of users, including Global Admins, in other tenants, and Microsoft fixed it after responsible disclosure.

**Vulnerable assumption:**

> “A token accepted by this API must belong to the correct tenant, issuer, audience, and security context.”

OAuth/OIDC and cloud identity systems fail when token binding is incomplete. A token is not trustworthy just because it is shaped like a token or comes from a familiar ecosystem.

### Safe attacker scenario for class

1. The attacker studies identity flows and token trust boundaries.
2. The attacker looks for legacy APIs or compatibility paths that accept tokens differently from modern APIs.
3. The attacker checks whether issuer, audience, tenant, subject, and delegation claims are all validated together.
4. In the vulnerable pattern, a token from one context is accepted in another context.
5. The attacker impersonates a user or administrator across the wrong boundary.

**Classroom-safe demo idea:** use a local OAuth/OIDC toy client with two tenants: `tenant-a` and `tenant-b`. The vulnerable resource server checks only that a token is signed, but not that the issuer and tenant match the requested tenant. The fixed version validates issuer, audience, tenant, nonce/state, token lifetime, and key source.

```mermaid
flowchart TD
    A[Token arrives at resource/API] --> B[Server validates signature]
    B --> C{Issuer, audience, tenant, and subject all bound?}
    C -->|No| D[Token accepted across wrong boundary]
    D --> E[Cross-tenant or cross-client impersonation]
    C -->|Yes| F[Token accepted only in intended context]
```

**Detection clues:** legacy identity APIs used unexpectedly, token acceptance without matching issuer/audience/tenant, impossible cross-tenant operations, administrative actions attributed to unusual service principals, and missing telemetry around token creation.

**Fix pattern:** validate `iss`, `aud`, tenant, subject, token type, nonce/state, PKCE where applicable, and key source; retire legacy identity endpoints; use sender-constrained tokens where possible; log token exchange and privileged API activity.

**Sources:**
- https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-55241
- https://dirkjanm.io/obtaining-global-admin-in-every-entra-id-tenant-with-actor-tokens/

---

## Case-Study Mind Map

```mermaid
mindmap
  root((Real-World State Attacks))
    Module 7 Business Logic
      Race Conditions
        PortSwigger hidden sub-states
        TOCTOU
        duplicate success
      Session Manipulation
        Adobe Commerce CVE-2025-54236
        session takeover risk
        API validation failure
      Workflow Bypass
        Confluence CVE-2023-22515
        setup endpoint exposure
        unauthorized admin
    Module 8 Data and Files
      Deserialization
        Struts CVE-2017-9805
        unsafe XStream
        type filtering missing
      Path Traversal
        Apache CVE-2021-41773
        incomplete fix CVE-2021-42013
        canonicalization failure
      Upload Logic
        GitLab CVE-2021-22205
        image parser
        post-upload processing
    Module 9 Authentication
      MFA
        GitLab CVE-2026-0723
        forged device response
        weak challenge binding
      Password Reset
        HPE CVE-2026-23813
        admin reset risk
        recovery proof missing
      SSO/OAuth
        Entra CVE-2025-55241
        actor tokens
        tenant validation failure
```

---

## Instructor Script: How to Explain These Without Unsafe Payloads

Use this structure for every case:

1. **Name the broken assumption.** Example: “The server assumed setup endpoints were unreachable after installation.”
2. **Show the attacker’s question.** Example: “Can I reach a later state without the earlier state?”
3. **Explain the state transition.** Example: “Unauthenticated → setup-like state → admin creation.”
4. **Describe impact at business level.** Example: “Unauthorized admin account and full instance access.”
5. **Give a safe lab translation.** Example: “Toy app with setup mode flag.”
6. **End with controls and detections.** Example: “Disable setup routes, monitor admin creation, patch affected versions.”

Avoid:

- Exact exploit strings for real products.
- Public target scanning instructions.
- Copy-paste request payloads.
- Steps that help bypass live authentication or recover real accounts.

Prefer:

- Diagrams.
- State-machine reasoning.
- Sanitized request names.
- Local toy-app demonstrations.
- Defender logs and patch validation.

