---
phase: "assess→exploit"
name: power-pages-object-auth
description: "Invoke this skill when an in-scope target is a Microsoft Power Pages / Dynamics 365 portal (ASP.NET WebForms under the hood: /_layout/tokenhtml, /_services/entity-grid-data.json, /Account/Login, EntityForm pages with ?id=<GUID>). Covers signing in as a portal user when the plain form post keeps failing, reading entity records, and testing record-level authorization (BOLA/IDOR) on EntityForm read and save routes."
---

# Power Pages / Dynamics portal — object-level authorization

Portals built on Power Pages (formerly Power Apps Portals / ADX Studio) share one shape. Once you
recognise it, the auth mechanics stop being guesswork and the access-control questions become
mechanical. Everything below was verified live on an authorized engagement; the exact host and
account names are left out on purpose.

## 1. Sign-in: the token that is not on the login page

A plain `POST /SignIn` with the form's own `__RequestVerificationToken` returns **HTTP 500 / 200
"Invalid sign-in attempt"** even with correct credentials, because the antiforgery cookie is not
minted by `GET /Account/Login`. Get the token from the portal's layout endpoint instead:

```
GET  /Account/Login              # establishes ASP.NET_SessionId
GET  /_layout/tokenhtml          # 200, ~170B: <input ... name="__RequestVerificationToken" value="...">
                                 # and it sets the __RequestVerificationToken cookie
POST /SignIn                     # form-urlencoded:
     Username=<login id>&Password=<pw>&RememberMe=false&__RequestVerificationToken=<token>
```

The login form labels `Username` as **mobile number** in many Iranian portals; it may or may not
accept the email. Try the value the label names first, then the email.

Success = `Set-Cookie: .AspNet.ApplicationCookie` and a `GET /profile/` returning 200 with the
account's email. Failure = 500 with an `Error ID # <guid>` body, or 200 with "Invalid sign-in
attempt". Both are almost always the missing/rotted antiforgery token, not bad credentials — prove a
wrong password once as a control before concluding anything about the account.

## 2. Entities, lists and the antiforgery header

- Entity list data: `POST /_services/entity-grid-data.json/<view-guid>` with
  `{"base64SecureConfiguration":"<from the page>","page":1,"pageSize":10,"columnFilters":[],...}`
  and headers `__RequestVerificationToken: <token>`, `X-Requested-With: XMLHttpRequest`,
  `Content-Type: application/json`. The `base64SecureConfiguration` and the view GUID both come from
  the page that renders the grid; a stale one returns an error document.
- The token for those calls also comes from `GET /_layout/tokenhtml`.
- List endpoints are usually correctly scoped server-side (a `FilterPortalUserAttributeName` filter
  returns only the caller's rows). A list that is scoped proves nothing about the **record** route.

## 3. The record form is the interesting surface

An EntityForm page renders one record:
`/some-route/?id=<record-guid>` → `EntityFormView_EntityID` hidden input = the record it will show
and save. Two independent questions, always test both:

1. **Is it gated at all?** Fetch it with an *empty cookie jar*. A 200 that renders the record (owner
   email, case id, field values) is an unauthenticated disclosure; a 302 to `/en-US/SignIn` is a gate.
   Sibling routes often differ: one alias of the same form may be gated and another not. Probe every
   alias you can name (`/contracts-list/`, `/profile/...`, `/select-.../`, `/registration-.../`).
2. **Is it ownership-gated?** With a second account's session, request the first account's GUID.
   `EntityFormView_EntityID` = the victim's GUID and the victim's values in the fields = BOLA.

Controls that make the finding unarguable: a random GUID (renders an empty shell — proves the server
resolves by id), the caller's own GUID (proves the route works and is not simply echoing), and the
byte-count/sha difference between the two.

## 4. Saving through a WebForms EntityForm

A save is not a JSON PUT. It is a full-page postback:

- Take **every** input of the record page (including `__VIEWSTATE`, `__VIEWSTATEGENERATOR`,
  `__VIEWSTATEENCRYPTED`) as it is, change only your target field, and POST it back to the form's own
  `action` attribute.
- **Submit the button as a name+value pair** (`NextButton=ثبت`). `__EVENTTARGET=<button name>` alone is
  *not* a click: the server re-renders and silently discards the change. This is the single most
  common reason a write "does not work".
- The wizard advances one step per successful save. The page you get next is the following step, not
  an error. To go back, post the previous button as a name+value pair (`PreviousButton=برگشت`); the
  `?stepid=<guid>` query parameter names the step *definition* (shared by every record at that step)
  but is not by itself an override — the record's step cursor moves through these button postbacks.
- Persistence is proven only by a **re-read from the victim's own session**, and a control that the
  attacker's own record did not change.
- Always restore the original value afterwards (`--keep-canary` style flags are for demos, not for a
  live engagement) and record the baseline you captured.

## 5. Escalation rungs worth trying, in this order

- Data fields on the step you reach (brand/store/company text) — usually accepted.
- Status/approval columns by mass assignment (`new_merchantstatus`, `new_caseid`, hidden
  `EntityFormView_EntityState`/`EntityStatus`) — commonly ignored: a 302 that changes nothing is a
  negative, record it as one.
- Financial fields rendered on a later step — check whether the block is an ownership check or only
  form validation (a validator that rejects every date format is *not* authorization).
- Anonymous write on the un-gated read route — often the route ignores POST entirely; prove it with
  the record's value unchanged in a re-read, then say so instead of implying write.

## 6. Reporting shape that survives triage

Prove it live, in one command, on the day: sign in twice, then the read pair (victim/own), the
random-GUID control, the cross-merchant read, and the write-canary round trip with the restore. Save
every exchange with status, byte count and sha256. Name the fields the object *carries*, not only the
ones your minimal test record populated — a triager who sees a full field inventory cannot call the
exposure "only an email".
