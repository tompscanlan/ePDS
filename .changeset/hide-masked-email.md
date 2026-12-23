---
'ePDS': minor
---

Operators can keep every part of a member's email off the page that asks for the code.

**Affects:** End users, Operators

**End users:** anyone who knows your handle can start signing in with it. On servers that turn this on, the
page then says "We sent an 8-digit code to the email on this account" and shows no part of your address,
where it showed up to two letters and the domain before. If you type your email yourself, the page looks as it did.

**Operators:** set `EPDS_SHOW_MASKED_EMAIL=false` on the auth service. It covers sign-ins where the app
passes a handle or a DID. Unset, the partly hidden address is shown as before. A value that is not clearly
yes or no stops the auth service at startup.
