/**
 * Connecting a connect-only provider (GitHub) during sign-in.
 *
 * A first-time GitHub click ends with `signup_disabled`: that GitHub
 * identity is not connected to any account, and a GitHub login never makes
 * or finds one by email. The person goes back to the login page, enters an
 * email and proves it with a code, and GitHub is then connected to that
 * account in the same visit, if they say so. This module is the steps of
 * that hand-over; lib/connect-only-providers.ts says which providers take
 * part.
 *
 * 1. {@link recordRefusedSignIn}, from better-auth's `after` hook on the
 *    provider callback: when the callback refused the sign-in with
 *    `signup_disabled`, note on the browser's auth flow which GitHub account
 *    was refused (its id, and its login to show back) and when. Only that
 *    callback writes it, and only after better-auth accepted the browser's
 *    OAuth state cookie and the provider's code: a URL someone sends a
 *    victim cannot set it.
 * 2. /auth/complete, once a session exists and only if that session is the
 *    one an emailed code created on this very flow after the note was made
 *    ({@link sessionProvedInThisFlow}), does not act on the note by
 *    itself. The note can be left by one person on a page that another
 *    finishes (a shared computer), so it lapses after
 *    {@link CONNECT_MARKER_MAX_AGE_MS}, and the person is asked first:
 *    "Connect GitHub account <login> to <email>?", answered by a POST
 *    behind the usual CSRF check.
 * 3. {@link startConfirmedConnect}, on "Connect": mark the note in flight
 *    (so it runs once and cannot loop) and start better-auth's explicit link
 *    for the signed-in user, which sends the browser to GitHub again.
 * 4. At that second round trip better-auth links whichever GitHub account
 *    the browser proves, to the user of this browser's session, under a
 *    fresh OAuth state cookie it ties to that session. A hook in
 *    better-auth.ts refuses to link any account but the one the person was
 *    shown (the id on the note), and records a mismatch for /auth/complete
 *    to report.
 */
import type { AuthFlowConnect, EpdsDb } from '@certified-app/shared'
import { createLogger } from '@certified-app/shared'
import type { ConnectOnlyProvider } from './connect-only-providers.js'
import type { ProviderIdentity } from './provider-identity.js'
import { providerAuthorizationUrl } from './start-social-sign-in.js'

const logger = createLogger('auth:connect-intent')

/**
 * How long a refused GitHub click stays good for connecting: the person must
 * prove their email and say yes within this time of the click.
 */
export const CONNECT_MARKER_MAX_AGE_MS = 10 * 60 * 1000

/**
 * How long, from the note, a connect can still be running at the provider:
 * it can start up to {@link CONNECT_MARKER_MAX_AGE_MS} after the note, and
 * better-auth's OAuth state for the trip lasts 10 minutes more. Past this no
 * return from the provider can be accepted, so an `in-flight` note is dead.
 */
export const CONNECT_IN_FLIGHT_MAX_AGE_MS = 2 * CONNECT_MARKER_MAX_AGE_MS

/**
 * Whether the connect is `in-flight` and a return from the provider can still
 * come back for it. /auth/complete must leave such a note (and the flow that
 * holds it) alone: it is what refuses an account other than the one shown.
 */
export function connectStillRunning(
  connect: Pick<AuthFlowConnect, 'state' | 'at'> | null | undefined,
  now: number = Date.now(),
): boolean {
  return (
    connect?.state === 'in-flight' &&
    now - connect.at <= CONNECT_IN_FLIGHT_MAX_AGE_MS
  )
}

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
 * account `identity` just refused by the provider's callback is waiting to
 * be connected. Never throws: the redirect to the login page must still
 * happen. Without an identity (the provider's profile gave no usable id)
 * nothing is noted, and the person is told to connect in account settings
 * instead.
 */
export function recordRefusedSignIn(args: {
  db: Pick<EpdsDb, 'setAuthFlowConnect'>
  flowId: string | null | undefined
  providerId: unknown
  returned: unknown
  configured: readonly ConnectOnlyProvider[]
  identity: ProviderIdentity | undefined
}): void {
  const { db, flowId, providerId, returned, configured, identity } = args
  try {
    const provider = refusedConnectProvider(providerId, returned, configured)
    if (!provider || !flowId || identity?.providerId !== provider.id) return
    if (
      db.setAuthFlowConnect(flowId, {
        provider: provider.id,
        accountId: identity.accountId,
        login: identity.login,
      })
    ) {
      logger.info(
        { flowId, provider: provider.id },
        'Sign-in not connected yet: will offer to connect it after the email code',
      )
    }
  } catch (err) {
    logger.error({ err }, 'Failed to note the pending connect on the auth flow')
  }
}

/**
 * Whether `session` is the one the person proved their email with in this
 * flow, after the pending connect was noted: the session an emailed code
 * created on this flow (better-auth.ts records it from the sign-in
 * endpoint's `after` hook), made after the note.
 *
 * Both comparisons are strict. The times are milliseconds (the note and the
 * code session are `Date.now()`, and the session's `createdAt` is stored as an
 * ISO string with milliseconds), and a person cannot read a code, type it and
 * submit it within the millisecond of their GitHub click, so a session made
 * in the very same millisecond as the note is not one a person proved.
 *
 * A session that was already in the browser (up to 7 days old), or one made
 * by another method on the same page (a Google sign-in), is not that, and a
 * connect is not acted on for it: the note was left by an earlier click, and
 * nothing proves this person is the one who made it.
 */
export function sessionProvedInThisFlow(args: {
  connect: Pick<AuthFlowConnect, 'at'>
  codeSession: { sessionId: string; at: number } | null
  session: { id?: unknown; createdAt?: unknown } | null | undefined
}): boolean {
  const { connect, codeSession, session } = args
  if (!codeSession || !session || typeof session.id !== 'string') return false
  if (session.id !== codeSession.sessionId) return false
  const created = new Date(
    session.createdAt as Date | string | number,
  ).getTime()
  return (
    Number.isFinite(created) &&
    created > connect.at &&
    codeSession.at > connect.at
  )
}

/**
 * The connect to offer on this flow, with its provider: one that is still
 * `pending`, no older than {@link CONNECT_MARKER_MAX_AGE_MS}, for a provider
 * that is configured and connects during sign-in. Null otherwise.
 */
export function offerableConnect(
  connect: AuthFlowConnect | null | undefined,
  configured: readonly ConnectOnlyProvider[],
  now: number = Date.now(),
): { connect: AuthFlowConnect; provider: ConnectOnlyProvider } | null {
  if (connect?.state !== 'pending') return null
  if (now - connect.at > CONNECT_MARKER_MAX_AGE_MS) return null
  const provider = configured.find(
    (p) => p.id === connect.provider && p.connectDuringSignIn,
  )
  return provider ? { connect, provider } : null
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

/**
 * Whether the signed-in user (the session `headers` carry) already has a
 * connection to `providerId`: true or false, or null when that could not be
 * told, which callers treat like true rather than guess.
 */
export async function hasProviderAccount(
  auth: { api: Pick<ConnectAuth['api'], 'listUserAccounts'> },
  headers: Headers,
  providerId: string,
): Promise<boolean | null> {
  try {
    const accounts = await auth.api.listUserAccounts({ headers })
    if (!Array.isArray(accounts)) return null
    return accounts.some(
      (a) => (a as { providerId?: unknown }).providerId === providerId,
    )
  } catch (err) {
    logger.error({ err, providerId }, 'Failed to list the account connections')
    return null
  }
}

export interface ConnectStart {
  /** The provider's authorization URL to redirect the browser to. */
  url: string
  /** Set-Cookie values better-auth issued for this link. */
  cookies: string[]
}

/**
 * The person said yes to the connect pending on the flow: mark it in flight
 * and start the link for the signed-in user (the session `headers` carry).
 * Resolves to where to send the browser, or null to carry on signing in
 * without a connect: nothing was pending or it had lapsed, it could not
 * start, or the account already has one (the note is cleared then). A person
 * who proved their email by code is never stopped by a connect that does not
 * happen.
 *
 * It is dropped when the account already has a connection to this
 * provider: that is a different identity from the one that was not found
 * (the same one would have signed in), and a second one would turn a
 * second person's GitHub into a way into this account. A GitHub identity
 * connected to some other account fails at the provider's return instead,
 * where better-auth refuses to move it (account_already_linked_to_different_user).
 */
export async function startConfirmedConnect(args: {
  auth: ConnectAuth
  db: Pick<EpdsDb, 'beginAuthFlowConnect' | 'clearAuthFlowConnect'>
  flowId: string
  headers: Headers
  configured: readonly ConnectOnlyProvider[]
}): Promise<ConnectStart | null> {
  const { auth, db, flowId, headers, configured } = args
  const begun = db.beginAuthFlowConnect(flowId, CONNECT_MARKER_MAX_AGE_MS)
  if (!begun) return null

  const provider = configured.find(
    (p) => p.id === begun.provider && p.connectDuringSignIn,
  )
  if (!provider) {
    logger.warn(
      { flowId, providerId: begun.provider },
      'Dropping a connect for a provider that is not available',
    )
    db.clearAuthFlowConnect(flowId)
    return null
  }

  try {
    if ((await hasProviderAccount(auth, headers, provider.id)) !== false) {
      logger.info(
        { flowId, provider: provider.id },
        'Dropping the connect: this account already has one for the provider',
      )
      db.clearAuthFlowConnect(flowId)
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
      db.clearAuthFlowConnect(flowId)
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
    db.clearAuthFlowConnect(flowId)
    return null
  }
}
