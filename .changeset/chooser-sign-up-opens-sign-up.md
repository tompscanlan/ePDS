---
'ePDS': patch
---

"Sign up" on the account chooser now opens the email page titled "Create your account".

**Affects:** End users

**End users:** on the page that lets you pick an account you already signed in with, "Need an account? Sign up" used to land on a page titled "Sign in", the same as "Another account". It now opens the email page in its sign-up mode: titled "Create your account", with a line for people who already have one. It is the same email step either way, and it still does not reuse the account you were signed in with.

**Operators:** pds-core's link carries a new private query parameter, `epds_entry=signup`, next to the existing `prompt=login` and `epds_skip_par_hint=1`. auth-service reads it only to choose the page's wording; any other value is ignored. Deploy auth-service and pds-core together: an older auth-service ignores the parameter and shows "Sign in".
