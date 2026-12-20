/**
 * GitHub sign-in, configured through better-auth's built-in `github`
 * provider as a connect-only provider (see lib/connect-only-providers.ts).
 *
 * GitHub is not allowed to claim an account by email. The "verified" flag
 * on a GitHub address can be stale, and ePDS keys every PDS account by an
 * email somebody proved with an emailed code. So a GitHub identity is only
 * ever a second way into an account that already proved its address:
 *
 * - The identity key is GitHub's numeric user id (better-auth stores
 *   `profile.id` as the account's `accountId`). It survives a change of
 *   username. A returning sign-in finds its user by
 *   `(providerId, accountId)`, never by email.
 * - {@link mapGithubProfileToUser} replaces whatever email GitHub reports
 *   with a random placeholder in the reserved `.invalid` TLD (RFC 2606),
 *   fresh on every sign-in and marked unverified. The key above is computed
 *   from the raw profile, so the placeholder does not change it.
 * - `disableSignUp` makes an unconnected sign-in fail with
 *   `signup_disabled` before any user is created.
 * - ePDS needs no GitHub permission: the default scopes (`read:user`,
 *   `user:email`) are switched off, which leaves a token that can read only
 *   public data, enough for the numeric id from `GET /user`. GitHub's email
 *   is never requested, used or stored.
 * - No token is kept. better-auth writes the access token GitHub returns
 *   onto the account row, at connect time and at every sign-in, and has no
 *   option to skip it, so `databaseHooks.account` in better-auth.ts clears
 *   it (see `dropConnectOnlyTokens`). ePDS never uses it after the sign-in.
 *
 * The identity is connected from a session that proved its email by code:
 * from account settings, or in the same visit as a first GitHub click
 * (lib/connect-intent.ts).
 */
import { randomUUID } from 'node:crypto'
import type { GithubOptions } from 'better-auth/social-providers'
import { noteProviderIdentity } from './provider-identity.js'

/** better-auth provider id; also the callback path segment. */
export const GITHUB_PROVIDER_ID = 'github'

/** The origin of GitHub's authorization server. */
export const GITHUB_ORIGIN = 'https://github.com'

/** Domain of the placeholder addresses; `.invalid` can never resolve. */
export const GITHUB_PLACEHOLDER_EMAIL_DOMAIN = 'users.github.invalid'

/** GitHub's numeric user id as digits, or undefined. */
function githubUserId(id: unknown): string | undefined {
  const value = typeof id === 'number' ? String(id) : id
  return typeof value === 'string' && /^\d{1,20}$/.test(value)
    ? value
    : undefined
}

/**
 * A fresh, unpredictable placeholder address for a GitHub sign-in, or
 * undefined when the profile has no usable user id. Without an address
 * better-auth ends the sign-in with `email_not_found`.
 */
export function githubPlaceholderEmail(id: unknown): string | undefined {
  if (!githubUserId(id)) return undefined
  return `${randomUUID()}@${GITHUB_PLACEHOLDER_EMAIL_DOMAIN}`
}

/**
 * The user id and instance host of a stored GitHub account key. GitHub has
 * one instance, so the key is the id alone.
 */
export function parseGithubAccountId(accountId: string): {
  userId: string
  host: string | null
} {
  return { userId: accountId, host: null }
}

/** The longest login shown back to a person: GitHub's own limit is 39. */
const MAX_LOGIN_LENGTH = 100

/**
 * better-auth `mapProfileToUser` for GitHub: never a real or verified
 * email (see the module comment), and the GitHub username as the display
 * name. It also leaves the account's id and login for the callback's
 * `after` hook (lib/provider-identity.ts), which has no other way to see
 * them.
 */
export function mapGithubProfileToUser(profile: {
  id?: unknown
  login?: unknown
}): { email: string | undefined; emailVerified: false; name: string } {
  const accountId = githubUserId(profile.id)
  if (accountId) {
    noteProviderIdentity({
      providerId: GITHUB_PROVIDER_ID,
      accountId,
      login:
        typeof profile.login === 'string' && profile.login
          ? profile.login.slice(0, MAX_LOGIN_LENGTH)
          : null,
    })
  }
  return {
    email: githubPlaceholderEmail(profile.id),
    emailVerified: false,
    name: typeof profile.login === 'string' ? profile.login : '',
  }
}

/**
 * The better-auth `github` provider options, or null unless both
 * `GITHUB_CLIENT_ID` and `GITHUB_CLIENT_SECRET` are set.
 */
export function buildGithubOptions(
  env: NodeJS.ProcessEnv = process.env,
): GithubOptions | null {
  const clientId = env.GITHUB_CLIENT_ID
  const clientSecret = env.GITHUB_CLIENT_SECRET
  if (!clientId || !clientSecret) return null
  return {
    clientId,
    clientSecret,
    // No scopes at all: not `read:user`, not `user:email`. A token without
    // scopes reads public data only, which includes the numeric id.
    disableDefaultScope: true,
    disableSignUp: true,
    // Always show GitHub's account picker. Otherwise GitHub silently reuses
    // whichever account the browser is signed in to, which may not be the
    // one the person meant (a shared computer). "Forces the account picker to
    // appear if set to `select_account`": GitHub's "Authorizing OAuth apps",
    // parameter `prompt` of GET https://github.com/login/oauth/authorize.
    prompt: 'select_account',
    mapProfileToUser: mapGithubProfileToUser,
  }
}
