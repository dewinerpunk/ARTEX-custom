---
phase: "exploit"
name: h1-rce-chains
description: RCE and deserialization chains from disclosed reports.
---

# h1-rce-chains — HackerOne disclosed-report techniques (self-contained)

# RCE and Deserialization Chains

Corpus: 86 reports under the narrow `Deserialization / Unrestricted Upload / Remote Code` labels
(plus the code-injection reports in `references/injection.md`) - 15.1% paid, median $1,500, max
$5,000, and severity is top-heavy: 40 Critical, 20 High. 908 reports corpus-wide reference a CVE,
which is the dominant shape of this class.

## What the paid reports look like
- **Dependency CVEs, proven with a callback.** Log4Shell on a customer host: `interactsh`/
  collaborator callback plus the payload in the query string and ~30 headers (1425474, $1,000).
  The callback IS the proof; scanners alone are not.
- **Precondition chains, ranked honestly.** Apache Tomcat RCE needed four conditions (writes on the
  default servlet, partial PUT, file-based session persistence in the default location, plus a
  deserialization-gadget library) - the report lists them explicitly (3031518, $4,323).
- **Configuration surfaces that turn into execution.** Kafka Connect: a SQLite JDBC sink wrote a
  database file to the server, an HTTP sink reached `localhost`, and an unprotected Jolokia on
  `localhost:6725` exposed `jvmtiAgentLoad` (1547877, $5,000); the same product's SASL JAAS
  `JndiLoginModule` config gave LDAP-based RCE (1529790, $5,000).
- **Safe-load bypasses.** rubygems.org monkey-patched `YAML.load` to `Psych.safe_load`, but a
  second `YAML.load` call in the gem-push path was left unguarded (274990, $1,500).
- **Report + patch = CVE.** A Kredis JSON deserialization report with the patch and Rails security
  discussion, credited as CVE-2023-27531 (2071554, $4,660).

## Testing recipe
1. Inventory deserialization sinks: YAML/JSON/pickle/Java native, cookie or session stores
  (framework sessions are often `Marshal`/`pickle` underneath), cache backends (Redis/Memcached),
   message queues, and any "import project/file" feature.
2. Test the upload path for reachability, not just filter bypass: can the uploaded artifact be
   executed, included, loaded as a plugin/agent, or read back with a path you control?
3. For dependency CVEs: enumerate versions from headers, static files, error pages, and package
   manifests, then prove with a side-effect callback (`collaborator`/`interactsh`) rather than a
   banner string.
4. For chains, write the precondition list first; if it needs four toggles the severity is Medium,
   not Critical, and saying so builds triager trust (see 3031518).
5. Where you can, land the fix: a patch in the report both increases the reward and gets you the
   CVE credit.

## Severity guide
Deserialization reachable by an unauthenticated attacker: Critical. Authenticated or
configuration-dependent chains: High per precondition count. Upload that leads to execution: High
until you show it, then Critical. Scanner output with no callback: informational.

## Query recipes
    python3 <skill_dir>/scripts/h1_corpus_query.py --grep "deserializ" --min-votes 15
    python3 <skill_dir>/scripts/h1_corpus_query.py --grep "log4shell|log4j|CVE-2021-44228" --limit 15
    python3 <skill_dir>/scripts/h1_corpus_query.py --weakness "Unrestricted Upload" --limit 15

## Pitfalls
- Never execute beyond a benign marker; a callback hostname and `id` output is the accepted proof
  standard - no shell, no persistence, no data exfiltration.
- Version-only guesses from headers may be wrong after a proxy; confirm with two independent
  signals before filing.
- "Vulnerable dependency present" without a reachable path is normally closed; show the request
  that reaches it.
- Same CVE on many hosts counts once per program; check the program's existing reports.

