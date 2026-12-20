---
'ePDS': patch
---

The PDS's "Something went wrong" sign-in page now has a way back to the app.

**Affects:** End users, Operators

**End users:** when the PDS cannot continue a sign-in and has no address to send you back to the app (the request expired, or the link is incomplete), it used to show "Something went wrong ... invalid_request" with "Try again" and "Go back", which led nowhere. It now says the sign-in request has expired or can no longer be used, and offers "Return to <app>" (the app's home page) when it can tell which app you came from.

**Operators:** pds-core replaces upstream's stock error page on `GET /oauth/authorize` (any 4xx page that upstream renders for an authorization request it cannot redirect) with ePDS's own error page, served with its own `Content-Security-Policy`. Redirects to a client, the consent and account pages, and 5xx pages are untouched. The app is taken from the stored authorization request, else from `client_id` on the URL, and only when that client publishes metadata.
