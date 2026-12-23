---
'ePDS': minor
---

Operators can offer Google, OpenStreetMap and GitHub sign-in to people who come from apps that do not list them.

**Affects:** End users, Client app developers, Operators

**End users:** if you sign in with Google or GitHub, the button can now also be there when you come
from an app that was not made for this server.

**Client app developers:** nothing changes if your client metadata has `epds_social_providers`. If it
has none, the server's operator may now choose buttons for your sign-in page. List the ones you want,
or `[]` for none, to decide yourself.

**Operators:** set `EPDS_DEFAULT_SOCIAL_PROVIDERS` on the auth service, for example `google,github`.
It counts only for apps whose metadata has no `epds_social_providers`, and only for providers you
have configured. Unset, those apps get no social button, as before.
