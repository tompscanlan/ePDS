---
'ePDS': patch
---

Apps that open sign-up at the PDS now get their user back after the email code.

**Affects:** End users, Client app developers

**End users:** when an app sent you to sign up (for example a "Sign in with email" or "Create account" button that starts at this PDS), you entered your email and code, and then saw the PDS's own "Choose a username" sign-up form with no way back to the app. You now go on to the app's consent screen, or straight back to the app, as with any other sign-in.

**Client app developers:** a pushed authorization request with `prompt=create` (Initiating User Registration via OpenID Connect) now works. ePDS's email sign-in makes the account when the address has none, so after the code it drops `create` from the stored request, as it already drops `login`. Other `prompt` values are kept.
