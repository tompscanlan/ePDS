---
'ePDS': minor
---

Operators can now turn off the "Powered by Certified" footer on the sign-in pages.

**Affects:** End users, Operators

**End users:** nothing changes unless the operator turns the footer off, in which case the sign-in, recovery, handle, account and error pages end at the card, without the "Powered by Certified" link.

**Operators:** a new auth-service setting, `EPDS_SHOW_POWERED_BY`. The default is on (`true`, also when unset or empty), so existing deployments look the same. Set it to `false` to leave the footer out of every auth-service page, markup and styles alike. `1`/`0`, `yes`/`no` and `on`/`off` also work; any other value stops the auth service at startup, so a typo cannot leave the footer on. pds-core's pages and the emails carry no such mark and are unaffected. Documented in `docs/configuration.md`, `.env.example` and `packages/auth-service/.env.example`.
