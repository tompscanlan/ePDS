---
'ePDS': patch
---

Plainer words on the pages a new account goes through.

**Affects:** End users, Client app developers

**End users:** when the app you came from asked to create an account, the email page now says
"Create your account" instead of "Sign in", with a line for anyone who already has one ("Already
have one? Use its email to sign in."). It works the same either way: an email that already has an
account just signs in. The handle page now says what a handle is in plain words: "This is the name
people see and find you by, here and in other Atmosphere apps."

**Client app developers:** start the sign-in with `prompt=create` (your OAuth library's sign-up
option) to get the sign-up title. Nothing else changes.
