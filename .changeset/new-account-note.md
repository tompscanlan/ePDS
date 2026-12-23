---
'ePDS': minor
---

The "Choose your handle" page can tell people who already have an account to go back and use its email.

**Affects:** End users, Operators

**End users:** signing in with an email that has no account opens the page that makes a new one. On
servers that turn this on, the page now says so, and "Use a different email" takes you back to the
email step of the same sign-in.

**Operators:** set `EPDS_NEW_ACCOUNT_NOTE` on the auth service to the sentence you want people to
read, for example "Already have an Acme account? If you continue here, you will make a second, new
account." The link comes with it. Unset, the page is as it was. Sign-ins that skip the handle picker
(`epds_handle_mode: random`) make the account without this page, so they do not show it.
