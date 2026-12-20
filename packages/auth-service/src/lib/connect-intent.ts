/**
 * Connecting a connect-only provider (GitHub) during sign-in.
 *
 * A first-time GitHub click ends with `signup_disabled`: that GitHub
 * identity is not connected to any account, and a GitHub login never makes
 * or finds one by email. The person goes back to the login page, enters an
 * email and proves it with a code, and GitHub is then connected to that
 * account in the same visit. This module is the two ends of that hand-over;
 * lib/connect-only-providers.ts says which providers take part.
 *
 * 1. {@link recordRefusedSignIn}, from better-auth's `after` hook on the
 *    provider callback: when the callback refused the sign-in with
 *    `signup_disabled`, note on the browser's auth flow that GitHub is
 *    waiting to be connected. Only that callback writes it, and only after
 *    better-auth accepted the browser's OAuth state cookie and the provider's
 *    code: a URL someone sends a victim cannot set it.
 * 2. {@link startPendingConnect}, from /auth/complete once a session exists:
 *    take the note off the flow (so it runs once and cannot loop) and start
 *    better-auth's explicit link for the signed-in user, which sends the
 *    browser to GitHub again.
 *
 * What the note holds is the provider's name and nothing else. No GitHub
 * identity is carried from the first round trip to the second. The identity
 * that gets connected is whoever this browser authorizes at GitHub in the
 * second round trip, linked to the user of this browser's session, under a
 * fresh OAuth state cookie that better-auth ties to that session. So an
 * attacker who started a flow, or who got a victim to finish one, can at
 * most make the victim's browser connect the victim's own GitHub to the
 * victim's own account.
 */
import type { EpdsDb } from '@certified-app/shared'
import { createLogger } from '@certified-app/shared'
import type { ConnectOnlyProvider } from './connect-only-providers.js'
import { providerAuthorizationUrl } from './start-social-sign-in.js'

const logger = createLogger('auth:connect-intent')

/** The error better-auth redirects with when a sign-in has no account to find. */
export const SIGNUP_DISABLED = 'signup_disabled'

/**
 * Query parameter on /auth/complete that marks the return from a failed
 * connect round trip (the link's `errorCallbackURL`). The person has proved
 * their email by then, so /auth/complete signs them in as usual.
 */
export const CONNECT_RETURN_PARAM = 'epds_connect'
export const CONNECT_FAILED = 'failed'

/** The `Location` of a better-auth redirect (an `APIError` it threw), if any. */
function redirectLocation(returned: unknown): string | null {
  const headers = (returned as { headers?: unknown } | null | undefined)
    ?.headers
  if (headers instanceof Headers) return headers.get('location')
  if (headers && typeof headers === 'object') {
    for (const [name, value] of Object.entries(headers)) {
      if (name.toLowerCase() === 'location' && typeof value === 'string') {
        return value
      }
    }
  }
  return null
}

/**
 * The provider whose callback `returned` refused for lack of a connected
 * account, if it is one that connects during sign-in. `returned` is what
 * the callback endpoint threw: a redirect to the `errorCallbackURL` with
 * `?error=signup_disabled`.
 */
export function refusedConnectProvider(
  providerId: unknown,
  returned: unknown,
  configured: readonly ConnectOnlyProvider[],
): ConnectOnlyProvider | null {
  const provider = configured.find(
    (p) => p.id === providerId && p.connectDuringSignIn,
  )
  const location = redirectLocation(returned)
  if (!provider || !location) return null
  try {
    const error = new URL(location, 'https://auth.invalid').searchParams.get(
      'error',
    )
    return error === SIGNUP_DISABLED ? provider : null
  } catch {
    return null
  }
}

/**
 * Note on the browser's auth flow (`flowId`, from its cookie) that the
 * provider whose callback just returned is waiting to be connected. Never
 * throws: the redirect to the login page must still happen.
 */
export function recordRefusedSignIn(args: {
  db: Pick<EpdsDb, 'setAuthFlowConnectProvider'>
  flowId: string | null | undefined
  providerId: unknown
  returned: unknown
  configured: readonly ConnectOnlyProvider[]
}): void {
  const { db, flowId, providerId, returned, configured } = args
  try {
    const provider = refusedConnectProvider(providerId, returned, configured)
    if (!provider || !flowId) return
    if (db.setAuthFlowConnectProvider(flowId, provider.id)) {
      logger.info(
        { flowId, provider: provider.id },
        'Sign-in not connected yet: will connect it after the email code',
      )
    }
  } catch (err) {
    logger.error({ err }, 'Failed to note the pending connect on the auth flow')
  }
}

/** The part of better-auth's API the connect step uses. */
interface ConnectAuth {
  api: {
    listUserAccounts: (opts: { headers: Headers }) => Promise<unknown>
    linkSocialAccount: (opts: {
      body: {
        provider: string
        callbackURL: string
        errorCallbackURL: string
        disableRedirect: true
      }
      headers: Headers
      returnHeaders: true
    }) => Promise<{ headers: Headers; response?: { url?: unknown } | null }>
  }
}

export interface ConnectStart {
  /** The provider's authorization URL to redirect the browser to. */
  url: string
  /** Set-Cookie values better-auth issued for this link. */
  cookies: string[]
}

/**
 * If the flow has a pending connect, take it off the flow and start the
 * link for the signed-in user (the session `headers` carry). Resolves to
 * where to send the browser, or null to carry on signing in without a
 * connect: nothing was pending, or it was dropped, or it could not start.
 * A person who proved their email by code is never stopped by a connect
 * that does not happen.
 *
 * It is dropped when the account already has a connection to this
 * provider: that is a different identity from the one that was not found
 * (the same one would have signed in), and a second one would turn a
 * second person's GitHub into a way into this account. A GitHub identity
 * connected to some other account fails at the provider's return instead,
 * where better-auth refuses to move it (account_already_linked_to_different_user).
 */
export async function startPendingConnect(args: {
  auth: ConnectAuth
  db: Pick<EpdsDb, 'claimAuthFlowConnectProvider'>
  flowId: string
  headers: Headers
  configured: readonly ConnectOnlyProvider[]
}): Promise<ConnectStart | null> {
  const { auth, db, flowId, headers, configured } = args
  const providerId = db.claimAuthFlowConnectProvider(flowId)
  if (!providerId) return null

  const provider = configured.find(
    (p) => p.id === providerId && p.connectDuringSignIn,
  )
  if (!provider) {
    logger.warn(
      { flowId, providerId },
      'Dropping a connect for a provider that is not available',
    )
    return null
  }

  try {
    const accounts = await auth.api.listUserAccounts({ headers })
    if (
      !Array.isArray(accounts) ||
      accounts.some(
        (a) => (a as { providerId?: unknown }).providerId === provider.id,
      )
    ) {
      logger.info(
        { flowId, provider: provider.id },
        'Dropping the connect: this account already has one for the provider',
      )
      return null
    }
    const { headers: linkHeaders, response } = await auth.api.linkSocialAccount(
      {
        body: {
          provider: provider.id,
          callbackURL: '/auth/complete',
          errorCallbackURL: `/auth/complete?${CONNECT_RETURN_PARAM}=${CONNECT_FAILED}`,
          disableRedirect: true,
        },
        headers,
        returnHeaders: true,
      },
    )
    const url = providerAuthorizationUrl(provider.id, response?.url)
    if (!url) {
      logger.error(
        { flowId, provider: provider.id },
        'Link returned no provider URL',
      )
      return null
    }
    logger.info(
      { flowId, provider: provider.id },
      'Connecting: sending the browser back to the provider',
    )
    return { url, cookies: linkHeaders.getSetCookie() }
  } catch (err) {
    logger.error(
      { err, flowId, provider: provider.id },
      'Failed to start the connect',
    )
    return null
  }
}
