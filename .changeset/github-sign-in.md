---
'ePDS': minor
---

People can sign in with GitHub, and connect it during their first GitHub sign-in.

**Affects:** End users, Client app developers, Operators

**End users:** Apps that offer it show "Sign in with GitHub". The first time, it says the GitHub account isn't connected yet and asks for your email. Enter it and the code we send, and you are told that someone tried to sign in with GitHub as _name_ in this browser a few minutes ago, and asked "Connect that GitHub account to _email_?". If it was not you, choose Skip (the main button) and you sign in without it. Choose Connect and your GitHub account is connected to that account in the same visit (you may be sent back to GitHub once more, which is usually instant). From then on one click signs you in to the same account. GitHub never creates an account by itself, and we never use the email GitHub has on file: your account's email is the one you proved with the code. You can also connect or disconnect GitHub under Account Settings → GitHub.

**Client app developers:** Add `"github"` to `epds_social_providers` in your client metadata, or start it from your own page with `epds_social_provider=github` on `/oauth/authorize`. Nothing changes for apps that do not list it. A person who stops at the email step has no account created.

**Operators:** Set `GITHUB_CLIENT_ID` and `GITHUB_CLIENT_SECRET` (both, or neither) to enable it, using a GitHub OAuth App (not a GitHub App) with the callback URL `https://<AUTH_HOSTNAME>/api/auth/callback/github`. ePDS asks GitHub for no scopes. ePDS stores none of the provider's tokens for GitHub or OpenStreetMap: a better-auth database hook clears the access, refresh and ID tokens before the account row is written (Google is unchanged). The `auth_flow` table gains columns for the pending connect (migrations v11 and v12, applied on start). OpenStreetMap and GitHub are now handled as a list of connect-only providers: while either is configured, better-auth's explicit `/link-social` endpoint accepts only those providers. See `docs/configuration.md`.
