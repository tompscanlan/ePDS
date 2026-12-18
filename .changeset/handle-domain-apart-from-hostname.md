---
'ePDS': minor
---

New accounts can now get handles under your own domain, even when the server runs at a different address.

**Affects:** End users, Operators

**End users:** On a server set up this way, the handle you pick at sign-up ends in the operator's handle domain (for example `alice.example.com`), not in the server's own address (`alice.pds.example.com`).

**Operators:**

- ePDS now reads the stock PDS setting `PDS_SERVICE_HANDLE_DOMAINS` (comma-separated, each entry starting with a dot). New accounts get handles under its first entry: the handle picker, random handles and the account settings page all use it. Set it to the same value on pds-core and auth-service.
- Unset, nothing changes: handles stay `<name>.PDS_HOSTNAME`.
- Before this, a server with `PDS_HOSTNAME=pds.example.com` and `PDS_SERVICE_HANDLE_DOMAINS=.example.com` (a common layout for a stock PDS, and one that existing accounts may already use) could sign existing accounts in, but every sign-up failed: ePDS offered `<name>.pds.example.com`, which the PDS refuses, and the picker showed "not available" for every handle.
- pds-core logs a warning at startup if the handle domain is not one of the PDS's `serviceHandleDomains`, since every new account would then be refused.
- An entry without a leading dot stops both services at startup, as the stock PDS does.
