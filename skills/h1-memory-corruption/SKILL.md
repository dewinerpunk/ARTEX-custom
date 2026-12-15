---
phase: "assess"
name: h1-memory-corruption
description: Memory corruption and C/C++ exploitation approaches from disclosed reports.
---

# h1-memory-corruption — HackerOne disclosed-report techniques (self-contained)

# Memory Corruption (C/C++ and Low-Level Targets)

Corpus: 706 reports - **30.6% paid, the second-highest pay rate**; median $800, mean $1,773,
max $12,500. This slice is dominated by source-code and product programs: ibb 321, curl 127,
shopify-scripts 65, valve 25, torproject 15, plus hardware/console programs (playstation, nintendo,
ps4, vlc_h1c, putty_h1c, vlcc). Harder than web work, but far less crowded.

## Corpus signals (share of 678 memory reports)
- `reproduc|poc|crash` 55.6% and `heap|stack` 46.6% - the report IS the reproducer.
- Code/quotes 49.6%, a patch/commit/PR 31.4%, `asan|sanitizer|valgrind|msan` 29.2%,
  `cve-\d{4}` 15.2%, `gdb|valgrind` 14.3%, `fuzz|afl|libfuzzer` 9.0%.
- 2,150 of all 12,559 reports are against `SOURCE_CODE` assets, so reading the source is normal
  here, not optional.

## What accepted reports look like
- File-format parsers are the sweet spot: a malformed MKV gave an access violation with the
  crash file's MD5 and the fuzzer's exploitability verdict (503208 VLC, $1,135); a crafted
  `playlist.txt` reached a stack overflow in `GameUI.dll` leading to code execution (504951
  Valve, $1,000); a malformed NAV map file controlled EIP (542180, $10,000).
- Protocol parsers next: a short-length ssh1 `servkey`/`hostkey` caused a heap overflow in
  `ssh1_login_process_queue` (630462 PuTTY, $3,645), with the report naming the function and
  showing how the crafted packet was compiled.
- Named function + line + root cause beats a bare crash: "incorrect calculation of buffer size in
  the `rist` module ... `rtcp_input()` copies into `new_sender_name`" (489102 VLC, $2,817).
- Kernel/privileged bugs pay the most when you show the primitive, not the panic: a missing lock
  in `IPV6_2292PKTOPTIONS` allowed a UAF racing `struct ip6_pktopts` into arbitrary kernel read/
  write from the WebKit sandbox (826026 PlayStation, $10,000).

## Workflow
1. Pick the target from the program list where source is in scope (ibb, curl, nodejs-ecosystem,
   shotify-scripts, vendor hardware programs). Read the parser/renderer modules - not the whole
   project.
2. Fuzz the input surface the product actually consumes: media files, save games, map/playlist
   files, network packets, archive formats, sockets. Build with ASAN/UBSAN and use the sanitizer
   report as your first triage signal (29.2% of this corpus cites one).
3. Minimise to a small reproducer and record the exact bytes, the version/commit, the build flags,
   and the crash output. Attach the file and the exact steps.
4. Analyse exploitability: which register/pointer is controlled, is the write reachable, is the
   allocator behaviour reproducible. State the primitive (OOB read, controlled write, UAF) and
   how far you got (crash only, control-flow, R/W).
5. Ship the fix with the report when you can: 31.4% of these reports mention a patch, and it is
   the reliable path to acceptance and to a CVE of your own (2071554 is a report + patch + CVE
   chain across several programs).

## Severity guide
Crash-only, unreachable: Low. OOB read/info leak: Medium. Controlled write or UAF with a path to
control flow: High. Kernel/privilege escalation or pre-sandbox reachable RCE: Critical. Vendor
programs here routinely pay $1,000-10,000 for High/Critical.

## Query recipes
    python3 <skill_dir>/scripts/h1_corpus_query.py --weakness "Heap Overflow" --min-votes 20
    python3 <skill_dir>/scripts/h1_corpus_query.py --grep "addresssanitizer|asan" --limit 15
    python3 <skill_dir>/scripts/h1_corpus_query.py --grep "use.after.free" --min-votes 20

## Pitfalls
- "Application crashed" is not a vulnerability report; show the memory-safety root cause or the
  triager will ask for a sanitizer trace or a debugger backtrace.
- Reproducing requires the matching build. State the version, arch, and build config - mismatches
  are the top reason a reproducer "doesn't work on our side".
- Do not ship an exploit when a crash plus primitive analysis is enough; vendors often ask for the
  PoC but not for weaponisation.
- Some of these programs (ibb, curl, nodejs) have hundreds of reports in this corpus - check the
  history to see whether your class is already known.

