/**
 * GET /auth/complete
 *
 * Bridge route: called by better-auth after successful authentication
 * (this is the `callbackURL` passed to better-auth sign-in methods).
 *
 * Translates a better-auth session into an HMAC-signed redirect to
 * pds-core's /oauth/epds-callback, threading the AT Protocol request_uri
 * through the flow via the auth_flow table.
 *
 * Flow:
 *   1. Read epds_auth_flow cookie → get flow_id
 *   2. Look up auth_flow row → get request_uri, client_id
 *   2a. The return from a connect that was started in this flow and did not
 *       complete (cancelled, refused, or another account than the one shown)
 *       → a one-line notice with a Continue button, then sign-in goes on
 *   2b. Social sign-in failed or was cancelled (?error=, this route is also
 *       the social buttons' errorCallbackURL) → back to the login page for
 *       this flow with a fixed message (lib/social-sign-in-error.ts)
 *   3. Get better-auth session → extract verified email
 *   3a. Session email not verified (a social sign-in whose provider did not
 *       vouch for it) → back to the login page; it neither creates an
 *       account nor signs into the one that owns the address
 *   3b. A social sign-in that the provider's callback refused for lack of a
 *       connected account left a pending connect on the flow (see
 *       lib/connect-intent.ts). It is never acted on silently: the person is
 *       asked "Connect GitHub account <login> to <email>?" (a page that posts
 *       to POST /auth/complete/connect). Connect sends the browser back to
 *       the provider to prove the account; Skip drops it. The return lands
 *       here again.
 *   4. Check if this is a new user (no PDS account for email)
 *   4a. Started from the code step (KNOWN_ACCOUNT_PARAM), and not the account
 *       this sign-in is for → back to the code step with a message
 *   5a. New user, handle_mode='random' → HMAC-signed redirect to pds-core (random handle generated server-side)
 *   5b. New user, handle_mode=null|'picker'|'picker-with-random' → redirect to /auth/choose-handle
 *   5c. Existing user → build HMAC-signed redirect to pds-core /oauth/epds-callback
 *   6. Delete auth_flow row + clear cookie (only for 5c path)
 *
 * Note: consent is handled by the stock @atproto/oauth-provider middleware
 * after pds-core's epds-callback redirects through /oauth/authorize.
 */
import { type Router, type Request, type Response } from 'express'
import { fromNodeHeaders } from 'better-auth/node'
import {
  createLogger,
  signCallback,
  type AuthFlowConnect,
  type CallbackParams,
} from '@certified-app/shared'
import { createAsyncRouter } from '../lib/async-router.js'
import { asRequestString } from '../lib/validation.js'
import type { AuthServiceContext } from '../context.js'
import { cleanExit } from '../lib/clean-exit.js'
import { configuredConnectOnlyProviders } from '../better-auth.js'
import { connectOnlyProvider } from '../lib/connect-only-providers.js'
import {
  CONNECT_FAILED,
  CONNECT_RETURN_PARAM,
  connectStillRunning,
  hasProviderAccount,
  offerableConnect,
  sessionProvedInThisFlow,
  startConfirmedConnect,
} from '../lib/connect-intent.js'
import {
  CONNECT_CONFIRM_PATH,
  renderConnectConfirmPage,
  renderConnectNoticePage,
} from '../lib/connect-pages.js'
import { getDidByEmail } from '../lib/get-did-by-email.js'
import { pingParRequest } from '../lib/ping-par-request.js'
import { requireInternalEnv } from '../lib/require-internal-env.js'
import { resolveRecoveryEmail } from '../lib/resolve-recovery-email.js'
import {
  SOCIAL_PROVIDER_PARAM,
  isKnownAccount,
  loginPageUrlWithError,
  socialSignInErrorCode,
} from '../lib/social-sign-in-error.js'
import { hasVerifiedEmail } from '../lib/verified-email.js'

const logger = createLogger('auth:complete')

const AUTH_FLOW_COOKIE = 'epds_auth_flow'

/**
 * Build the HMAC-signed `/oauth/epds-callback` redirect URL the
 * /auth/complete route emits to bridge the user from auth-service to
 * pds-core once the OTP / handle steps are done. Carries `client_id`
 * alongside the rest of the signed params so pds-core's catch block
 * can mount a clean-exit redirect to the client even when the PAR
 * row has died and Step 2 itself throws (the row is gone before its
 * `.parameters.client_id` can be read). client_id is signed too, so
 * an attacker cannot tamper to redirect at a different client.
 *
 * `handle` is intentionally omitted on the random-mode path: an
 * absent `handle` in the signed payload (serialised as '' by
 * signCallback's `?? ''` sentinel) is the agreed signal to pds-core
 * that it should call generateRandomHandle() instead of using a
 * caller-supplied value. Both signCallback and verifyCallback use
 * the same `params.handle ?? ''` shape; the sentinel is pinned by
 * tests in packages/shared/src/__tests__/crypto.test.ts.
 *
 * `epds_handle_mode` is signed too rather than appended afterwards, so
 * the browser cannot flip the chooser/consent presentation mode on the
 * hop to pds-core without invalidating the signature.
 *
 * Exported so it can be unit-tested without standing up the full
 * /auth/complete route.
 */
export function buildEpdsCallbackUrl(args: {
  flowRequestUri: string
  flowClientId: string | null
  email: string
  isNewAccount: boolean
  flowHandleMode?: string | null
  /**
   * Whether this sign-in actually proved control of `email` — read
   * from the better-auth session, which sets it when the emailed
   * one-time code is verified. pds-core records email confirmation
   * from this and nothing else, so it must reflect what the
   * authenticating flow really established, not what the current
   * flow happens to be. See CallbackParams.email_verified.
   */
  emailVerified: boolean
  pdsPublicUrl: string
  epdsCallbackSecret: string
}): string {
  const callbackParams: CallbackParams = {
    request_uri: args.flowRequestUri,
    email: args.email,
    approved: '1',
    new_account: args.isNewAccount ? '1' : '0',
    email_verified: args.emailVerified ? '1' : '0',
  }
  if (args.flowClientId) callbackParams.client_id = args.flowClientId
  if (args.flowHandleMode) callbackParams.epds_handle_mode = args.flowHandleMode
  const { sig, ts } = signCallback(callbackParams, args.epdsCallbackSecret)
  const params = new URLSearchParams({ ...callbackParams, ts, sig })
  return `${args.pdsPublicUrl}/oauth/epds-callback?${params.toString()}`
}

async function resolveCompleteIdentity(
  email: string,
  flowId: string,
  ctx: AuthServiceContext,
  pdsUrl: string,
  internalSecret: string,
): Promise<{ email: string; did: string | null; viaRecovery: boolean }> {
  const did = await getDidByEmail(email, pdsUrl, internalSecret)
  if (did) return { email, did, viaRecovery: false }

  // Recovery path: session email is a backup email, not a primary. Resolve
  // the backup-email -> DID mapping (auth-service-owned) and then DID ->
  // primary email via pds-core's internal API, so the downstream callback
  // signs the user's real account email, not the recovery address.
  const recovered = await resolveRecoveryEmail(
    email,
    ctx,
    pdsUrl,
    internalSecret,
  )
  if (!recovered) return { email, did: null, viaRecovery: false }

  logger.info(
    { flowId, did: recovered.did },
    'Recovery: translated backup email to primary email via DID',
  )
  // Reported so the caller can withhold the email-verified claim: the
  // returned address is the account's primary, which this sign-in proved
  // nothing about.
  return { email: recovered.email, did: recovered.did, viaRecovery: true }
}

export function createCompleteRouter(
  ctx: AuthServiceContext,
  // eslint-disable-next-line @typescript-eslint/no-explicit-any -- better-auth instance has no exported type
  auth: any,
): Router {
  const router = createAsyncRouter()

  const { pdsUrl, internalSecret } = requireInternalEnv()

  /**
   * Clean-exit shorthands for the three cleanExit() shapes this route
   * uses. Lifted out of the handler to keep its branch density below
   * Sonar's cognitive-complexity gate; the bodies are still trivial
   * enough to inline-read at the call sites.
   */
  const exitWithSignInTimeout = (res: Response): Promise<void> =>
    cleanExit({
      res,
      clientId: null,
      pdsUrl,
      code: 'access_denied',
      description:
        'Your sign-in took too long to complete. Please start sign-in again.',
    })

  const exitWithServerError = (
    res: Response,
    clientId: string | null,
  ): Promise<void> =>
    cleanExit({
      res,
      clientId,
      pdsUrl,
      code: 'server_error',
      description:
        'Authentication failed because of a server error. Please try again.',
      fallbackStatus: 500,
    })

  /**
   * New-user random-mode bridge: skip the handle picker, ping the
   * PAR to reset the inactivity timer (non-fatal — pds-core will
   * surface any expiry it sees), and redirect to /oauth/epds-callback.
   * Lifted out of the handler to keep its branch count down.
   */
  async function redirectNewUserRandomMode(
    res: Response,
    flow: {
      requestUri: string
      clientId: string | null
      handleMode: string | null
    },
    email: string,
    flowId: string,
    emailVerified: boolean,
  ): Promise<void> {
    const ping = await pingParRequest(flow.requestUri, pdsUrl, internalSecret)
    if (!ping.ok) {
      logger.warn(
        { status: ping.status, err: ping.err, requestUri: flow.requestUri },
        'PAR ping returned non-OK on random mode complete — proceeding anyway',
      )
    }
    let url: string
    try {
      url = buildEpdsCallbackUrl({
        flowRequestUri: flow.requestUri,
        flowClientId: flow.clientId,
        email,
        isNewAccount: true,
        flowHandleMode: flow.handleMode,
        emailVerified,
        pdsPublicUrl: ctx.config.pdsPublicUrl,
        epdsCallbackSecret: ctx.config.epdsCallbackSecret,
      })
    } catch (err) {
      logger.error({ err, flowId }, 'Failed to sign epds-callback redirect')
      await exitWithServerError(res, flow.clientId)
      return
    }
    logger.info(
      { email, flowId },
      'New user (random mode): skipping handle picker, redirecting to epds-callback',
    )
    res.redirect(303, url)
  }

  /**
   * The better-auth session of this request, if it has a verified email.
   * Otherwise answers the request (back to authorize, the login page, or a
   * clean exit) and resolves to null.
   */
  async function requireVerifiedSession(
    req: Request,
    res: Response,
    flow: { requestUri: string; clientId: string | null },
    flowId: string,
  ): Promise<{
    sessionEmail: string
    session: { id?: unknown; createdAt?: unknown }
  } | null> {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any -- better-auth session type not exported
    let session: any
    try {
      session = await auth.api.getSession({
        headers: fromNodeHeaders(req.headers),
      })
    } catch (err) {
      logger.error({ err }, 'Failed to get better-auth session')
      // Internal failure rather than a user-paced timeout — server_error
      // per RFC 6749 §4.1.2.1. Flow has a clientId so the user gets
      // bounced cleanly back to the OAuth client.
      await exitWithServerError(res, flow.clientId)
      return null
    }

    if (!session?.user?.email) {
      logger.warn(
        { flowId },
        'No authenticated session found on /auth/complete',
      )
      // Redirect back to auth flow with error — user needs to authenticate
      const authUrl =
        `/oauth/authorize?request_uri=${encodeURIComponent(flow.requestUri)}` +
        (flow.clientId ? `&client_id=${encodeURIComponent(flow.clientId)}` : '')
      res.redirect(303, authUrl)
      return null
    }

    const sessionEmail = session.user.email.toLowerCase()

    // Whether this sign-in proved control of the address the user
    // actually authenticated with. better-auth sets emailVerified when
    // the emailed one-time code is verified, so it is the authoritative
    // answer for `sessionEmail`.
    //
    // The email is the only key from a sign-in to a PDS account, so an
    // address nobody proved control of must not create an account or
    // sign into the one that has it. Email OTP sessions are always
    // verified, and better-auth.ts refuses to create unverified users;
    // this keeps the route safe on its own if either ever changes.
    if (!hasVerifiedEmail(session.user)) {
      logger.warn(
        { email: sessionEmail, flowId },
        'Refusing /auth/complete: session email is not verified',
      )
      res.redirect(303, loginPageUrlWithError(flow, 'email_unverified'))
      return null
    }
    return { sessionEmail, session: session.session }
  }

  /**
   * The pending connect to ask about, if this request may act on it: it is
   * pending and fresh, for an available provider, and the session is the
   * one an emailed code created on this flow after the note was made.
   * Otherwise null, and the caller drops the note.
   */
  function offerFor(
    flow: {
      connect: AuthFlowConnect | null
      codeSession: { sessionId: string; at: number } | null
    },
    session: { id?: unknown; createdAt?: unknown },
  ) {
    const offer = offerableConnect(
      flow.connect,
      configuredConnectOnlyProviders(),
    )
    if (
      !offer ||
      !sessionProvedInThisFlow({
        connect: offer.connect,
        codeSession: flow.codeSession,
        session,
      })
    ) {
      return null
    }
    return offer
  }

  router.get('/auth/complete', async (req: Request, res: Response) => {
    // Step 1: Get flow_id from cookie
    const flowId = asRequestString(req.cookies[AUTH_FLOW_COOKIE])
    if (!flowId) {
      logger.warn('No epds_auth_flow cookie found on /auth/complete')
      // No clientId in scope (no cookie → no flow → no client), so the
      // helper falls through to the styled Start Over page with no
      // button. The user has no recoverable context here; this is the
      // best we can do.
      await exitWithSignInTimeout(res)
      return
    }

    // Step 2: Look up auth_flow row
    const flow = ctx.db.getAuthFlow(flowId)
    if (!flow) {
      logger.warn({ flowId }, 'auth_flow not found or expired')
      res.clearCookie(AUTH_FLOW_COOKIE)
      await exitWithSignInTimeout(res)
      return
    }

    // The return from a connect that did not complete (cancelled at the
    // provider, or the identity belongs to another account) also comes back
    // with ?error=, but the person has already proved their email by code:
    // sign them in as usual, without the connection.
    //
    // The parameter is only a claim in a URL anyone can type, so it counts
    // only when this flow has a connect in flight (or one that ended in a
    // mismatch), which the browser's own start of the connect recorded.
    const connectFailed =
      req.query[CONNECT_RETURN_PARAM] === CONNECT_FAILED &&
      (flow.connect?.state === 'in-flight' ||
        flow.connect?.state === 'mismatch')
    if (connectFailed) {
      const mismatch = flow.connect?.state === 'mismatch'
      const name =
        connectOnlyProvider(flow.connect?.provider)?.name ?? 'The account'
      logger.info(
        { flowId, error: req.query.error, mismatch },
        'Connect did not complete: signing in without it',
      )
      // Say so before carrying on: the next hop is the app, which has no
      // place for a notice. Continue goes on to /auth/complete, which signs
      // the person in as usual (nothing is pending any more).
      ctx.db.clearAuthFlowConnect(flowId)
      res.set('Cache-Control', 'no-store')
      res.type('html').send(
        renderConnectNoticePage({
          title: 'Not connected',
          message: mismatch
            ? 'That is not the account we asked about, so it was not connected. You can connect an account later in account settings.'
            : `${name} was not connected. You can connect it later in account settings.`,
          continueHref: '/auth/complete',
        }),
      )
      return
    }

    // Step 2b: a social sign-in that was cancelled or refused comes back
    // here via errorCallbackURL with ?error=<code>. Return to the login
    // page for this flow before reading any session: a session left in
    // this browser by an earlier sign-in must not be used instead.
    if (req.query.error !== undefined) {
      const code = socialSignInErrorCode(req.query.error)
      logger.info(
        { flowId, error: req.query.error, code },
        'Social sign-in did not complete: returning to the login page',
      )
      res.redirect(
        303,
        loginPageUrlWithError(
          flow,
          code,
          req.query[SOCIAL_PROVIDER_PARAM],
          isKnownAccount(req.query),
        ),
      )
      return
    }

    // Step 3: the better-auth session, with its verified email.
    const found = await requireVerifiedSession(req, res, flow, flowId)
    if (!found) return
    const { sessionEmail } = found

    // Step 3b: a pending connect on this flow. It only exists after a
    // provider callback in this browser was refused for lack of a connected
    // account. It is never acted on silently: the person is asked first, and
    // what they answer goes to POST /auth/complete/connect.
    if (flow.connect) {
      const offer = offerFor(flow, found.session)
      // An account that already has this provider connected has nothing to
      // add (and one that cannot be told is not asked either).
      if (
        offer &&
        (await hasProviderAccount(
          auth,
          fromNodeHeaders(req.headers),
          offer.provider.id,
        )) === false
      ) {
        res.set('Cache-Control', 'no-store')
        res.type('html').send(
          renderConnectConfirmPage({
            providerName: offer.provider.name,
            login: offer.connect.login,
            at: offer.connect.at,
            email: sessionEmail,
            csrfToken: (res.locals.csrfToken as string | undefined) ?? '',
          }),
        )
        return
      }
      // A connect that is running at the provider stays as it is until the
      // provider answers: a second request here (a double click, Back, a
      // second tab) is not that answer, and clearing the note, or the flow
      // below, would leave the return unchecked against the account that was
      // shown. Only an account that has the provider connected now is the
      // answer, and then the note has done its work.
      if (
        connectStillRunning(flow.connect) &&
        (await hasProviderAccount(
          auth,
          fromNodeHeaders(req.headers),
          flow.connect.provider,
        )) !== true
      ) {
        logger.info(
          { flowId, provider: flow.connect.provider },
          'A connect is still in flight: not signing in yet',
        )
        res.set('Cache-Control', 'no-store')
        res.type('html').send(
          renderConnectNoticePage({
            title: 'Connecting',
            message: `${
              connectOnlyProvider(flow.connect.provider)?.name ?? 'The account'
            } is still being connected. Finish at the provider, or continue in a few minutes.`,
            continueHref: '/auth/complete',
          }),
        )
        return
      }
      // Anything else has done its work or cannot be trusted: the return from
      // the provider (the account was connected), a note that lapsed, a
      // provider that is not available any more, or a session that was not
      // proved by a code in this flow (one already in the browser, or a
      // Google sign-in on the same page).
      logger.info(
        { flowId, provider: flow.connect.provider, state: flow.connect.state },
        'Clearing the pending connect',
      )
      ctx.db.clearAuthFlowConnect(flowId)
    }

    // Step 4: Check whether this is a new user (no PDS account for email).
    const { email, did, viaRecovery } = await resolveCompleteIdentity(
      sessionEmail,
      flowId,
      ctx,
      pdsUrl,
      internalSecret,
    )

    // Step 4a: a social sign-in started from the code step is for the account
    // whose handle the person gave at the app. Another account is not signed
    // in to, and above all none is made: back to the code step, which says so.
    if (
      isKnownAccount(req.query) &&
      email.toLowerCase() !==
        ctx.db.getAuthFlowLoginHintEmail(flowId)?.toLowerCase()
    ) {
      logger.info(
        { flowId, hasAccount: did !== null },
        'Social sign-in is for another account than the one this sign-in is for: returning to the code step',
      )
      res.redirect(
        303,
        loginPageUrlWithError(
          flow,
          'other_account',
          req.query[SOCIAL_PROVIDER_PARAM],
          true,
        ),
      )
      return
    }

    // The session's own address is verified (Step 3a). Recovery rebinds
    // `email` from the proved backup address to the account's primary.
    // The user proved control of the backup, not the primary, so
    // recovering access is not evidence about the address being signed
    // here — withhold the claim.
    const emailVerified = !viaRecovery

    const isNewAccount = !did

    if (isNewAccount && flow.handleMode === 'random') {
      // Step 5a: skip the handle picker, let pds-core call
      // generateRandomHandle() (signalled by the absent `handle`
      // field in the signed callback).
      await redirectNewUserRandomMode(res, flow, email, flowId, emailVerified)
      return
    }

    if (isNewAccount) {
      // Step 5b (new user, picker/picker-with-random/null mode): Redirect to handle picker.
      // Default (null) preserves existing behavior — picker is always shown.
      // Do NOT delete auth_flow or clear cookie here — TTL cleanup handles expiry.
      // If pds-core redirects back with ?error=handle_taken, the user can retry.
      logger.info(
        { email, flowId, handleMode: flow.handleMode },
        'New user: redirecting to choose-handle',
      )
      res.redirect(303, '/auth/choose-handle')
      return
    }

    // Step 5c (existing user): Build HMAC-signed redirect to pds-core /oauth/epds-callback.
    // Consent is handled by the stock @atproto/oauth-provider middleware —
    // pds-core's epds-callback redirects through /oauth/authorize which shows
    // the upstream consent UI with actual OAuth scopes if needed.
    // Build the URL before cleanup: signCallback throws on values it
    // refuses to sign, and the flow must stay resumable in that case.
    let redirectUrl: string
    try {
      redirectUrl = buildEpdsCallbackUrl({
        flowRequestUri: flow.requestUri,
        flowClientId: flow.clientId,
        email,
        isNewAccount: false,
        flowHandleMode: flow.handleMode,
        emailVerified,
        pdsPublicUrl: ctx.config.pdsPublicUrl,
        epdsCallbackSecret: ctx.config.epdsCallbackSecret,
      })
    } catch (err) {
      logger.error({ err, flowId }, 'Failed to sign epds-callback redirect')
      await exitWithServerError(res, flow.clientId)
      return
    }
    ctx.db.deleteAuthFlow(flowId)
    res.clearCookie(AUTH_FLOW_COOKIE)
    logger.info(
      { email, flowId, isNewAccount },
      'Bridge: redirecting to epds-callback',
    )
    res.redirect(303, redirectUrl)
  })

  /**
   * The answer to "Connect GitHub account <login> to <email>?". Connect marks
   * the pending connect in flight and sends the browser to the provider to
   * prove the account; Skip drops it. Either way a missing, lapsed or
   * already-used connect just carries on signing in. CSRF is checked by the
   * app-wide middleware before this runs.
   */
  router.post(CONNECT_CONFIRM_PATH, async (req: Request, res: Response) => {
    const flowId = asRequestString(req.cookies[AUTH_FLOW_COOKIE])
    const flow = flowId ? ctx.db.getAuthFlow(flowId) : undefined
    if (!flowId || !flow) {
      logger.warn('No live auth flow on the connect answer')
      await exitWithSignInTimeout(res)
      return
    }
    const found = await requireVerifiedSession(req, res, flow, flowId)
    if (!found) return

    if (
      (req.body as { choice?: unknown } | undefined)?.choice === 'connect' &&
      offerFor(flow, found.session)
    ) {
      const connect = await startConfirmedConnect({
        auth,
        db: ctx.db,
        flowId,
        headers: fromNodeHeaders(req.headers),
        configured: configuredConnectOnlyProviders(),
      })
      if (connect) {
        res.append('Set-Cookie', connect.cookies)
        res.redirect(303, connect.url)
        return
      }
    } else {
      logger.info(
        { flowId },
        'Connect skipped or not allowed: signing in without it',
      )
      // Only a note nobody has acted on: one already in flight must stay, for
      // a repeated POST must not let the provider's answer go unchecked.
      if (flow.connect?.state === 'pending') ctx.db.clearAuthFlowConnect(flowId)
    }
    res.redirect(303, '/auth/complete')
  })

  return router
}
