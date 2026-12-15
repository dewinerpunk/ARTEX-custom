---
phase: "assess→exploit"
name: h1-auth-session
description: Authentication, session and 2FA flaws and account-takeover chains from disclosed reports.
---

# h1-auth-session — HackerOne disclosed-report techniques (self-contained)

# Authentication, Sessions, MFA, OAuth

Corpus: 901 reports - 18.4% paid, median $500, mean $1,450, max $20,000. Severity mix: 323
unrated, medium 227, low 123, high 114, critical 68. Top programs: nextcloud 66, shopify 59,
deptofdefense 54, uber 40, security 38. The Critical tail here is account takeover.

## Signals inside the corpus (share of the 901)
- `password|credential` 35.8%, `jwt|token|bearer|session` 31.4% - token handling is the center.
- `cookie|session` 23.3%, `verif|activation` 15.0%, `account takeover|ato` 12.1%.
- `reset|forgot|recover` 11.3%, `oauth|sso|saml|callback` 9.9%, `2fa|otp|totp|mfa` 6.9%,
  `redirect_uri|return_url|next=` 1.8%, `remember me` 2.0%.

## What the paid reports look like
- **MFA enforced in the wrong place.** Sending a manipulated body to
  `auth.grammarly.com//v3/api/login` completed login while MFA was on (665722, $2,500). The
  double slash and the parameter tamper are the whole trick: the mobile/legacy endpoint did
  not require the second factor.
- **Each factor has a bypass.** Android app biometric login was skipped whenever the app was
  already open and a deeplink was fired (`DeepLinkActivity`, 637194, $500). Deeplinks, push
  notifications, intents, and OAuth callbacks all re-enter the app below the auth gate.
- **Session and token leakage.** A Jira integration plugin exposed the JWT to users who should
  never see it (1103582, $3,000); a support/sales call feature let a team member invite himself
  into a private ongoing call (184698, $1,000).
- **Auth applied to the wrong resource.** A theme-preview link required no auth and ignored the
  shop's password protection, exposing protected content (421859, $3,000).
- **Verification without possession.** Verifying an email address the attacker does not control
  (574962, $560, from the access-control sample set) - the counter/one-time-value is guessable
  or reusable.

## Testing recipe
1. Map every entry point that ends in an authenticated state: web login, app login, SSO/SAML,
   OAuth callback, magic link, OTP, password reset, invite accept, "remember me", deeplink,
   and any embed/widget that forwards auth.
2. For each, ask: what proves identity here? Then remove/replace/replay it - reuse a used code,
   swap the session for another user's, drop the MFA step, replay an old `state`, edit the
   `redirect_uri`, send a null/empty factor.
3. Compare transports: the mobile endpoint usually lags the web one on fixes (`/v3/api/login`
   style paths, different param names, extra `undefined` fields).
4. Check the second-order risks: session not invalidated on logout/password change, long-lived
   tokens, tokens in URLs/logs/`localStorage`, permissive CORS on auth endpoints.
5. Chain to ATO explicitly: which victim action, what access, what data.

## Severity guide
Login with someone else's credentials = Critical (ATO). MFA bypass = High/Critical when it
needs only the password. Session fixation/not-invalidated = Medium/High. Weak password policy,
user enumeration, login rate-limit gaps = Low (but 89 reports here carry the auth-attempt
label - batch them, don't send them alone).

## Query recipes
    python3 <skill_dir>/scripts/h1_corpus_query.py --weakness "Improper Authentication" --grep "otp|2fa|mfa" --limit 15
    python3 <skill_dir>/scripts/h1_corpus_query.py --grep "redirect_uri|oauth" --weakness "Improper Authentication" --limit 15
    python3 <skill_dir>/scripts/h1_corpus_query.py --grep "deeplink|intent|deep link" --limit 15

## Pitfalls
- Do not touch other people's accounts to prove takeover; use two accounts you own.
- "No rate limit on login" alone is rarely paid in this corpus - pair it with a weak policy or
  enumerate+brute-force feasibility.
- Email/user enumeration is usually informational unless the program's scope says otherwise.
- Token leakage is only a finding if you show who else can read it and what the token grants.

