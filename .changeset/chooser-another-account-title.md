---
'ePDS': patch
---

"Another account" on the account chooser now opens the email page titled "Sign in with another account".

**Affects:** End users

**End users:** on the page that lets you pick an account you already signed in with, "Another account" used to land on a page titled plain "Sign in", which read like being asked to log in again. That page is now titled "Sign in with another account" when you get there from "Another account". Every other way to the page still says "Sign in".

**Operators:** pds-core's "Another account" link now also carries the private query parameter `epds_entry=another-account`, which auth-service reads only to choose the page's wording (see the "Sign up" change). It outranks a client's `prompt=create` for the title, because the person has just said they are signing in. Deploy auth-service and pds-core together.
