---
'ePDS': minor
---

The sign-in page can show the server's own name and logo for apps that have no logo.

**Affects:** End users, Client app developers, Operators

**End users:** coming from an app without a logo, the sign-in page can now show who runs the server
you are signing in to, instead of the Certified logo.

**Client app developers:** nothing changes for an app with a `logo_uri`: its own logo is shown. To
replace the operator's logo with yours, add `logo_uri` to your client metadata.

**Operators:** the auth service now reads `PDS_SERVICE_NAME` and `PDS_LOGO_URL`, which the stock PDS
already uses for its own pages. If both services read the same environment file and you set them
there before, the sign-in page changes with this release. Unset, it shows the Certified logo as
before.
