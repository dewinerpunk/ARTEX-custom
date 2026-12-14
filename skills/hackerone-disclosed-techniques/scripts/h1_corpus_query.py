#!/usr/bin/env python3
"""Query the local corpus of disclosed HackerOne report bodies.

Reads one report at a time and prints compact matches, so the corpus never has to be loaded
into the agent's context. Python 3 stdlib only.

Corpus: $H1_BODIES or ~/Desktop/learn/hackerone_report_bodies.json
        {"<id>": {report object}} - the write-up is `vulnerability_information`.

Examples:
  h1_corpus_query.py --stats
  h1_corpus_query.py --grep "postMessage" --limit 10
  h1_corpus_query.py --weakness SSRF --min-votes 20 --excerpt 800
  h1_corpus_query.py --grep "onerror=" --weakness "Cross-site Scripting" --json
Exit: 0 = matches found, 1 = none, 2 = corpus missing.
"""
import argparse
import json
import os
import re
import statistics
import sys
from collections import Counter

DEFAULT_CORPUS = os.path.expanduser("~/Desktop/learn/hackerone_report_bodies.json")

CLASSES = {
    "xss": ["Cross-site Scripting"],
    "access-control": ["Improper Access Control", "Insecure Direct Object Reference",
                       "Improper Authorization", "Privilege Escalation"],
    "info-disclosure": ["Information Disclosure", "Information Exposure", "Privacy Violation",
                       "Insecure Storage"],
    "business-logic": ["Business Logic", "Violation of Secure Design",
                       "Uncontrolled Resource Consumption"],
    "auth-session": ["Improper Authentication", "Authentication Attempts", "Session Expiration",
                     "Insufficiently Protected Credentials", "Cleartext Storage"],
    "client-side": ["Cross-Site Request Forgery", "UI Redressing"],
    "injection": ["SQL Injection", "Command Injection", "Code Injection",
                  "Improper Input Validation"],
    "ssrf": ["Server-Side Request Forgery"],
    "rce-chains": ["Deserialization", "Unrestricted Upload", "Remote Code", "XML External"],
    "memory-corruption": ["Memory Corruption", "Use After Free", "Buffer Overflow",
                          "Buffer Over-read", "Heap Overflow", "Out-of-bounds", "NULL Pointer",
                          "Stack Overflow", "Double Free"],
    "protocol-and-parsing": ["HTTP Request Smuggling", "Path Traversal", "Open Redirect", "CRLF"],
    "crypto-transport": ["Cryptographic", "Certificate Validation", "Cleartext Transmission",
                         "Insufficient Entropy", "Weak"],
}


def load(path):
    if not os.path.exists(path):
        sys.stderr.write(f"corpus not found: {path}\n")
        sys.exit(2)
    with open(path) as fh:
        return json.load(fh)


def weakness_of(rec):
    return (rec.get("weakness") or {}).get("name") or ""


def severity_of(rec):
    return (rec.get("severity") or {}).get("rating")


def bounty_of(rec):
    try:
        return float(rec.get("bounty_amount"))
    except (TypeError, ValueError):
        return 0.0


def excerpt(text, pattern, width):
    text = re.sub(r"\n{2,}", "\n", text or "").strip()
    if not pattern:
        return text[:width]
    m = re.search(pattern, text, re.I)
    if not m:
        return text[:width]
    start = max(0, m.start() - width // 3)
    return ("..." if start else "") + text[start:start + width]


def do_stats(d):
    n = len(d)
    wk, sev, teams, assets = Counter(), Counter(), Counter(), Counter()
    btotal, bcount, blens = 0.0, 0, []
    by_sev = {}
    for rec in d.values():
        if weakness_of(rec):
            wk[weakness_of(rec)] += 1
        if severity_of(rec):
            sev[severity_of(rec)] += 1
        teams[(rec.get("team") or {}).get("handle")] += 1
        assets[(rec.get("structured_scope") or {}).get("asset_type")] += 1
        if (rec.get("vulnerability_information") or "").strip():
            blens.append(len(rec["vulnerability_information"]))
        b = bounty_of(rec)
        if b:
            btotal += b
            bcount += 1
            by_sev.setdefault(severity_of(rec), []).append(b)
    print(f"corpus {n} reports | with write-up {len(blens)}")
    if blens:
        print(f"body length: median {int(statistics.median(blens))} mean {int(statistics.mean(blens))}")
    print(f"severity: {dict(sev.most_common())}")
    print(f"asset types: {dict(assets.most_common(8))}")
    print(f"recorded bounties: {bcount} total ${btotal:,.0f} mean ${btotal/max(bcount,1):,.0f}")
    for s, vals in sorted(by_sev.items(), key=lambda kv: -len(kv[1])):
        print(f"  paid severity={s}: n={len(vals)} median ${int(statistics.median(vals))} "
              f"mean ${int(statistics.mean(vals))} max ${int(max(vals))}")
    print("\nclass counts (a report counts in every class it matches):")
    for name, ws in CLASSES.items():
        c = sum(1 for rec in d.values()
                if any(w.lower() in weakness_of(rec).lower() for w in ws))
        paid = sum(1 for rec in d.values()
                   if bounty_of(rec) and any(w.lower() in weakness_of(rec).lower() for w in ws))
        rate = paid / c * 100 if c else 0
        print(f"  {name:22s} {c:5d}  paid {paid:4d} ({rate:4.1f}%)")
    print(f"\ntop weaknesses: {dict(wk.most_common(15))}")
    print(f"top programs:   {dict(teams.most_common(12))}")


def main():
    ap = argparse.ArgumentParser(description="Query the local disclosed-report corpus.")
    ap.add_argument("--corpus", default=os.environ.get("H1_BODIES", DEFAULT_CORPUS))
    ap.add_argument("--grep", help="regex over title + write-up (case-insensitive)")
    ap.add_argument("--title", help="regex over the title only")
    ap.add_argument("--weakness", action="append", default=[],
                    help="substring of weakness.name (repeatable, OR-ed)")
    ap.add_argument("--team", help="exact program handle")
    ap.add_argument("--id", type=int, help="exact report id")
    ap.add_argument("--min-votes", type=int, default=0)
    ap.add_argument("--min-bounty", type=float, default=0)
    ap.add_argument("--severity", help="none|low|medium|high|critical")
    ap.add_argument("--limit", type=int, default=10)
    ap.add_argument("--excerpt", type=int, default=400, help="chars per match")
    ap.add_argument("--sort", choices=["votes", "bounty", "date", "id"], default="votes")
    ap.add_argument("--json", action="store_true", help="print matches as JSON")
    ap.add_argument("--stats", action="store_true", help="corpus statistics")
    ap.add_argument("--list-classes", action="store_true", help="class -> weakness labels")
    args = ap.parse_args()

    if args.list_classes:
        for name, ws in CLASSES.items():
            print(f"{name}: {', '.join(ws)}")
        return 0

    d = load(args.corpus)
    if args.stats:
        do_stats(d)
        return 0

    pat = re.compile(args.grep, re.I) if args.grep else None
    tpat = re.compile(args.title, re.I) if args.title else None
    hits = []
    for rid, rec in d.items():
        if args.id is not None and int(rid) != args.id:
            continue
        if args.team and (rec.get("team") or {}).get("handle") != args.team:
            continue
        if args.severity and severity_of(rec) != args.severity:
            continue
        if (rec.get("vote_count") or 0) < args.min_votes:
            continue
        if bounty_of(rec) < args.min_bounty:
            continue
        if args.weakness and not any(w.lower() in weakness_of(rec).lower() for w in args.weakness):
            continue
        body = rec.get("vulnerability_information") or ""
        if tpat and not tpat.search(rec.get("title") or ""):
            continue
        if pat and not (pat.search(body) or pat.search(rec.get("title") or "")):
            continue
        hits.append(rec)

    key = {"votes": lambda r: r.get("vote_count") or 0,
           "bounty": bounty_of,
           "date": lambda r: r.get("disclosed_at") or "",
           "id": lambda r: r.get("id") or 0}[args.sort]
    hits.sort(key=key, reverse=(args.sort != "id"))
    hits = hits[:args.limit]

    if args.json:
        print(json.dumps([{"id": r.get("id"), "url": r.get("url"), "title": r.get("title"),
                           "weakness": weakness_of(r), "severity": severity_of(r),
                           "bounty": r.get("bounty_amount"), "votes": r.get("vote_count"),
                           "team": (r.get("team") or {}).get("handle"),
                           "body": r.get("vulnerability_information")} for r in hits],
                         ensure_ascii=False, indent=1))
        return 0 if hits else 1

    print(f"{len(hits)} match(es) shown")
    for r in hits:
        print(f"\n== {r.get('url')} | team={(r.get('team') or {}).get('handle')} "
              f"| sev={severity_of(r)} | bounty={r.get('bounty_amount')} "
              f"| votes={r.get('vote_count')} | {weakness_of(r)}")
        print(f"   {r.get('title')}")
        print(excerpt(r.get("vulnerability_information"), args.grep, args.excerpt))
    return 0 if hits else 1


if __name__ == "__main__":
    sys.exit(main())
