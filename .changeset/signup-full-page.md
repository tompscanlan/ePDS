---
'ePDS': minor
---

New people are told when sign-up is full, and whom to write to.

**Affects:** End users, Operators

**End users:** when the server has no places left for new accounts, the last step now says "Sign-up
is full for now" with an address to write to, instead of "Account creation failed. Please try
again." Signing in to an account you already have works as before.

**Operators:** set `EPDS_INVITE_CONTACT_EMAIL` on pds-core to the address people should write to. The
page shows only when `EPDS_INVITE_CODE` has no uses left. A disabled or unknown code, and any other
failure, keeps the old message, and so does everything while the setting is unset. A full sign-up is
answered with 403 instead of 500 and logged as a warning.
