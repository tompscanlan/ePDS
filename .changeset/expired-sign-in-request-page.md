---
'ePDS': patch
---

An expired sign-in now says so, with a button back to the app.

**Affects:** End users, Operators

**End users:** opening the sign-in page for a request that has expired (the app's sign-in was left for more than five minutes, or the request was already used), for example with "Back to sign in" from Account Recovery, used to end on the PDS's "Something went wrong" page, or on an email step whose code could never finish the sign-in. You now see "Sign-in request expired", a plain sentence, and a "Return to <app>" button that goes to the app's home page so you can start again.

**Operators:** the login page asks pds-core whether the request still exists, using the lookup it already makes (`/_internal/par-login-hint` now also returns `found`). Deploy pds-core first: an older pds-core does not send `found`, and the login page then behaves as before. A failed lookup also changes nothing. A pds-core store error on that lookup now answers 503 instead of an empty 200.
