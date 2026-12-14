#!/usr/bin/env python3
"""Method-override / auth-middleware-ordering control harness (Python 3 stdlib only).

Runs the probe set that decides whether an HTTP method override actually changed routing, or the
endpoint simply accepts the verb you sent. Invoke through the `terminal` tool:

    python3 <skill_dir>/scripts/method_override_probe.py \\
      --url 'https://host/api/front/models/25810850/thumbs?uniq=abc123' \\
      --cookie 'session=...' \\
      --data '{"thumb":"base","csrfToken":"...","csrfTimestamp":"..."}' \\
      --header 'Host: de.example.com'

Then repeat with your OWN object id in --url and diff the two verdict blocks: identical success for
own and foreign id is the BOLA; the override is only the reach.

The verdict is deliberately conservative - a passing override without a failing plain-POST control is
reported as INERT, not as a bypass. Never point this at a target you are not authorized to test.
"""

import argparse
import json
import sys
import urllib.error
import urllib.request

HEADER_OVERRIDE = "X-HTTP-Method-Override"


def probe(name, method, url, headers, body=None):
    data = body.encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    for k, v in headers.items():
        req.add_header(k, v)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return name, r.status, dict(r.headers), r.read(4000).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return name, e.code, dict(e.headers), e.read(4000).decode("utf-8", "replace")
    except Exception as e:  # noqa: BLE001 - network failure is a result too
        return name, None, {}, f"<transport error: {e}>"


def norm(body):
    return " ".join(body.split())[:120]


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--url", required=True, help="full URL including query string")
    p.add_argument("--cookie", default=None, help="Cookie header value (your own session only)")
    p.add_argument("--data", default='{"thumb":"base"}', help="JSON body used for the write/read probes")
    p.add_argument("--header", action="append", default=[], metavar="'K: V'", help="extra header, repeatable")
    p.add_argument("--override-value", default="GET", help="value for the override header / _method (default GET)")
    p.add_argument("--no-csrf", action="store_true", help="skip the empty-body CSRF probe")
    args = p.parse_args()

    base = {}
    if args.cookie:
        base["Cookie"] = args.cookie
    for h in args.header:
        k, _, v = h.partition(":")
        base[k.strip()] = v.strip()
    base.setdefault("Accept", "application/json")

    sep = "&" if "?" in args.url else "?"
    results = [
        probe("P1 GET (no override)", "GET", args.url, dict(base)),
        probe("P2 POST (no override) <- CONTROL", "POST", args.url, dict(base), args.data),
        probe(f"P3 POST + header {HEADER_OVERRIDE}: {args.override_value}", "POST", args.url,
              {**base, HEADER_OVERRIDE: args.override_value}, args.data),
        probe(f"P4 POST + query _method={args.override_value}", "POST",
              f"{args.url}{sep}_method={args.override_value}", dict(base), args.data),
    ]
    if not args.no_csrf:
        results.append(probe("P5 POST empty body (validation oracle)", "POST", args.url, dict(base), "{}"))

    print(f"target: {args.url}")
    print(f"{'probe':46} {'code':>5} {'allow':>14}  body[:120]")
    for name, code, hdrs, body in results:
        allow = hdrs.get("Allow", hdrs.get("allow", "-"))
        print(f"{name:46} {str(code):>5} {allow:>14}  {norm(body)}")

    by = {n: (c, norm(b), h) for n, c, h, b in results}
    get_code = by["P1 GET (no override)"][0]
    ctrl = by["P2 POST (no override) <- CONTROL"]
    ovr = results[2]
    allow = (ovr[2].get("Allow") or ovr[2].get("allow") or "-")
    blob = " ".join(b for _, _, _, b in results)

    print("\n--- verdict ---")
    if allow != "-":
        print(f"Allow header: {allow} - a 405 is only meaningful against this list.")
    if "csrf" in blob.lower():
        print("CSRF error text present: the endpoint expects a session (session-bound, not public).")
    if ctrl[0] == ovr[1] and ctrl[1] == norm(ovr[3]):
        print("INERT: plain POST and the override return the same status+body -> the override changed")
        print("       nothing. NOT an auth bypass.")
        if ctrl[0] is not None and ctrl[0] < 400:
            print(f"       Reason: the route accepts POST on its own (control -> {ctrl[0]}). If the")
            print("       endpoint itself has no ownership check, test the object swap (own id vs")
            print("       foreign id) - that is a BOLA, not a method-override bypass.")
        else:
            print(f"       Reason: every verb tried was rejected (control -> {ctrl[0]}), so the")
            print("       override never reached a handler. Read the Allow header above, then recreate")
            print("       the request exactly as the app's own browser capture sends it (route, argument")
            print("       encoding, content type) before concluding anything.")
    elif ovr[1] and ovr[1] < 400 and get_code == 405:
        print("CANDIDATE: override succeeded where plain GET returned 405 - but confirm the control")
        print("           (P2) differs from P3, then prove authorization with a foreign object id and a")
        print("           session-less replay before writing it up.")
    else:
        print("INCONCLUSIVE: no clean route-routing difference. Check the Allow header, the argument")
        print("              encoding, and whether a validation error (P5) shows the controller ran.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
