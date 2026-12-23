---
'ePDS': minor
---

Operators can offer Google, OpenStreetMap and GitHub sign-in to people who come from apps that do not list them.

**Affects:** End users, Client app developers, Operators

**End users:** if you sign in with Google or GitHub, the button can now also be there when you come
from an app that was not made for this server. If you typed your handle at the app, it is on the page
that asks for your code, and signs you in to the account with that handle. If you pick a Google or
GitHub account that belongs to someone else, the page says it does not match, and no new account is
made.

**Client app developers:** nothing changes if your client metadata has `epds_social_providers`. If it
has none, the server's operator may now choose buttons for your sign-in page. List the ones you want,
or `[]` for none, to decide yourself.

**Operators:** set `EPDS_DEFAULT_SOCIAL_PROVIDERS` on the auth service, for example `google,github`.
It counts only for apps whose metadata has no `epds_social_providers`, and only for providers you
have configured. While it is set, the page that asks for the code offers the buttons too when the app
passed a handle (`login_hint`), whether the app has its own list or not. Unset, those apps get no
social button and the code page has none, as before.
