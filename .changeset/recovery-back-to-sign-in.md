---
'ePDS': patch
---

"Back to sign in" on the Account Recovery pages works again for people who are already signed in somewhere.

**Affects:** End users, Operators

**End users:** if this browser already had a session with the PDS, clicking "Back to sign in" on the Account Recovery page (before or after asking for a code) ended on the PDS's own "Something went wrong ... invalid_request" page, with no way back to the app. It now returns to the app's sign-in step like any other visit.

**Operators:** the login page's hand-off to pds-core for an existing device session now adds the `client_id` when the link carries only a `request_uri`, taking it from the stored authorization request or, failing that, the flow's own record. pds-core's `/oauth/authorize` refuses a request without `client_id`.
