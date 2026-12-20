/**
 * Better Auth configuration for the auth service.
 *
 * This module creates and exports a better-auth instance configured with:
 * - Email OTP plugin (for future migration from custom OTP implementation)
 * - Google sign-in (only when its env vars are set)
 * - Connect-only providers (see lib/connect-only-providers.ts), each only
 *   when its env vars are set: OpenStreetMap through the generic OAuth
 *   plugin (lib/openstreetmap.ts), GitHub as a built-in social provider
 *   (lib/github.ts)
 * - Session lifetime from env vars
 * - An `after` hook that surfaces OTP verification failures in our logs,
 *   with the user's email attached (see logOtpVerificationFailure below)
 *
 * The instance is mounted at /api/auth/* alongside the existing custom routes.
 */
import type { EpdsDb } from '@certified-app/shared'
import { createLogger } from '@certified-app/shared'
import { betterAuth } from 'better-auth'
import { APIError, createAuthMiddleware } from 'better-auth/api'
import { generateRandomString } from 'better-auth/crypto'
import { getMigrations } from 'better-auth/db/migration'
import { emailOTP, genericOAuth } from 'better-auth/plugins'
import type { GenericOAuthConfig } from 'better-auth/plugins'
import type { GithubOptions, GoogleOptions } from 'better-auth/social-providers'
import Database from 'better-sqlite3'
import type { EmailSender } from './email/sender.js'
import {
  flowCookieValues,
  flowEmailPlugin,
  readFlowCookie,
} from './lib/flow-email-plugin.js'
import { getDidByEmail } from './lib/get-did-by-email.js'
import { mapGoogleProfileToUser } from './lib/google-email-verified.js'
import { recordRefusedSignIn } from './lib/connect-intent.js'
import {
  providerIdentityFor,
  withProviderIdentityStore,
} from './lib/provider-identity.js'
import {
  CONNECT_ONLY_PROVIDERS,
  connectOnlyProvider,
  type ConnectOnlyProvider,
} from './lib/connect-only-providers.js'
import { buildGithubOptions } from './lib/github.js'
import { buildOpenStreetMapConfig } from './lib/openstreetmap.js'
import { ensurePdsUrl } from './lib/pds-url.js'
import { hasVerifiedEmail } from './lib/verified-email.js'

// Declaration emit (TS2742) needs 'zod' resolvable from this package, because
// better-auth 1.7's inferred return type mentions zod/v4/core. The direct
// 'zod' dependency in package.json provides that; no import is needed.
export type BetterAuthInstance = ReturnType<typeof createBetterAuth>

/** The logger type used across this module — avoids a direct pino dependency. */
type BetterAuthLogger = ReturnType<typeof createLogger>

const logger = createLogger('auth:better-auth')

/**
 * Map a better-auth OTP reason string to a self-contained log message.
 *
 * better-auth's own messages ("OTP expired", "Invalid OTP", "Too many
 * attempts") are terse and, out of context, ambiguous — "Too many attempts"
 * alone doesn't say attempts at what. We map each to a message that stands on
 * its own in a log line, sharing an "OTP verification failed:" prefix so the
 * whole class is greppable while each reason stays distinct at a glance.
 *
 * Mapping here (rather than logging better-auth's string verbatim) also
 * decouples our logs from better-auth's exact wording: if a future version
 * renames a reason, our log messages don't silently change.
 *
 * Note on "Invalid OTP": better-auth throws it both for a wrong code and for
 * no pending code at all, so the message says "invalid or unrecognized" rather
 * than implying only a typo. The two cases remain indistinguishable in the log.
 * "Too many attempts" additionally leaves the code consumed (better-auth 1.7
 * dist/plugins/email-otp/routes.mjs, atomicVerifyOTP), which the message
 * reflects.
 */
const OTP_FAILURE_MESSAGES: Record<string, string> = {
  'OTP expired': 'OTP verification failed: code expired',
  'Invalid OTP': 'OTP verification failed: invalid or unrecognized code',
  'Too many attempts':
    'OTP verification failed: too many attempts, code invalidated',
}

const OTP_FAILURE_FALLBACK = 'OTP verification failed'

/**
 * Surface a better-auth OTP verification failure in our own logs, with the
 * user's email attached.
 *
 * The main OAuth login flow posts straight from the browser to
 * /api/auth/sign-in/email-otp, handled by better-auth's node handler. On
 * verification failure better-auth throws a 4xx `APIError` whose message is the
 * exact reason — "OTP expired", "Invalid OTP" or "Too many attempts". These are
 * the only signal distinguishing a genuinely-late email (expired) from a user
 * retyping a stale code (invalid), so we log them to make the split countable
 * over time. Expired / invalid codes are routine user error and log at `info`;
 * a 403 (too many attempts) can signal brute-forcing and logs at `warn`. Both
 * levels are visible at prod's default `info` level.
 *
 * Unlike better-auth's instance-wide `onAPIError` hook, this runs from an
 * `after` middleware that receives the per-request endpoint context, so the
 * request body — and hence `email` — is available. Fields are ordered for a
 * developer debugging a specific failure: email (who) first, then statusCode
 * (a quick 400/403 split), then path. The reason lives in the message, so it is
 * not duplicated as a field. The `err` object is deliberately omitted: for 4xx
 * client errors the mapped message already captures the cause, and the full
 * APIError (with stack) is noise in Railway's logfmt rendering.
 *
 * Only 4xx `APIError`s are logged. 3xx redirects (status "FOUND") are filtered
 * by better-auth before the after hook runs, and 5xx errors are already logged
 * by better-auth's own error handler; both are skipped to avoid double-logging.
 * Non-`APIError` values (e.g. a successful response) are ignored.
 */
export function logOtpVerificationFailure(
  error: unknown,
  email: unknown,
  path: string,
  log: BetterAuthLogger,
): void {
  if (!(error instanceof APIError)) return

  const statusCode = error.statusCode
  if (statusCode < 400 || statusCode >= 500) return

  const reason = error.body?.message ?? error.message
  // Unmapped reasons keep the shared "OTP verification failed:" prefix (so the
  // whole class stays greppable) and append the raw reason for context.
  const message =
    OTP_FAILURE_MESSAGES[reason] ?? `${OTP_FAILURE_FALLBACK}: ${reason}`

  // Expired / invalid codes are routine user error, so they log at `info`.
  // A 403 (too many attempts) is the one outcome that can signal brute-forcing
  // rather than a fumble, so it warrants `warn`.
  const level = statusCode === 403 ? 'warn' : 'info'

  log[level](
    {
      email: typeof email === 'string' ? email : undefined,
      statusCode,
      path,
    },
    message,
  )
}

/**
 * OTP *verification* endpoints whose 4xx failures we log with the user's email.
 *
 * This is an explicit allowlist rather than a `/email-otp/*` prefix match,
 * because that prefix also covers the OTP *send* endpoints
 * (`/email-otp/send-verification-otp`, `/email-otp/request-password-reset`),
 * whose failures are not verification failures and would be mislabelled.
 */
const OTP_VERIFY_PATHS = new Set([
  '/sign-in/email-otp',
  '/email-otp/check-verification-otp',
  '/email-otp/verify-email',
  '/email-otp/reset-password',
])

export function isOtpVerifyPath(path: string): boolean {
  return OTP_VERIFY_PATHS.has(path)
}

/** The social providers passed to better-auth, keyed by provider id. */
export interface SocialProvidersConfig {
  google?: GoogleOptions
  /** Connect-only (lib/github.ts). */
  github?: GithubOptions
}

/**
 * Build the social providers config from env vars.
 * Only includes providers where both client ID and secret are set.
 *
 * Google's `email_verified` claim is not used as-is: `mapProfileToUser`
 * replaces it with a strict check that also requires Google to be
 * authoritative for the address (see lib/google-email-verified.ts).
 */
export function buildSocialProviders(
  env: NodeJS.ProcessEnv = process.env,
): SocialProvidersConfig {
  const providers: SocialProvidersConfig = {}

  const googleId = env.GOOGLE_CLIENT_ID
  const googleSecret = env.GOOGLE_CLIENT_SECRET
  if (googleId && googleSecret) {
    providers.google = {
      clientId: googleId,
      clientSecret: googleSecret,
      // Always show Google's account chooser. Otherwise Google silently
      // reuses whichever account the browser is signed in to, which may
      // not be the one the user meant to sign in with.
      prompt: 'select_account',
      mapProfileToUser: mapGoogleProfileToUser,
    }
  }

  const github = buildGithubOptions(env)
  if (github) {
    providers.github = github
  } else if (env.GITHUB_CLIENT_ID || env.GITHUB_CLIENT_SECRET) {
    logger.warn(
      'GitHub sign-in is off: set both GITHUB_CLIENT_ID and GITHUB_CLIENT_SECRET to enable it',
    )
  }

  return providers
}

/**
 * Social providers that were configured — exported for use by the login
 * page. createBetterAuth refills this object in place, so importers always
 * see the providers of the running instance.
 */
export const socialProviders: SocialProvidersConfig = {}

/**
 * The message better-auth reports when {@link refuseUnverifiedUser} refuses
 * a user. Its OAuth callback turns it into `?error=email_not_verified` (plus
 * an `error_description`) on the errorCallbackURL; its ID-token sign-in
 * rejects the request with an error response.
 */
export const EMAIL_NOT_VERIFIED = 'email not verified'

/** The `?error=` value of that redirect. */
export const EMAIL_NOT_VERIFIED_CODE = 'email_not_verified'

/**
 * better-auth `databaseHooks.user.create.before`: never create a user whose
 * email address is not verified.
 *
 * Email OTP always creates verified users (the code proves the address), so
 * in practice this refuses social sign-ins whose provider does not vouch
 * for the email. Such a sign-in must not leave a user behind: an email-OTP
 * sign-in for that address later marks the existing user verified
 * (better-auth email-otp; checked against 1.7.26), while the social
 * identity stays linked to it, so whoever controls the social account
 * would from then on sign in as the person who proved the address by
 * email.
 */
export function refuseUnverifiedUser(user: {
  emailVerified?: unknown
}): Promise<void> {
  if (hasVerifiedEmail(user)) return Promise.resolve()
  return Promise.reject(
    // better-auth 1.7 only turns a hook's APIError into an error redirect
    // when it carries a `code`; without one the callback answers 403.
    new APIError('FORBIDDEN', {
      message: EMAIL_NOT_VERIFIED,
      code: EMAIL_NOT_VERIFIED_CODE,
    }),
  )
}

/** The `databaseHooks` ePDS passes to better-auth. */
export const databaseHooks = {
  user: {
    create: { before: refuseUnverifiedUser },
  },
}

/** The part of better-auth's endpoint context the account hooks read. */
interface HookContext {
  headers?: Headers | null
}

/**
 * The auth flow of the request's browser: the `epds_auth_flow` cookie, read
 * the way /auth/complete reads it, or null when it is absent or sent twice.
 * better-auth's own `getCookie` takes the last of two and cookie-parser the
 * first, so a request with two flow cookies could be noted on one flow and
 * completed on another: act on neither.
 */
export function flowIdOf(
  ctx: { headers?: Headers | null } | null | undefined,
): string | null {
  const header = ctx?.headers?.get('cookie')
  return header ? readFlowCookie(header) : null
}

/**
 * What a connect-only provider's account row keeps instead of the tokens
 * better-auth gets from it.
 */
const NO_PROVIDER_TOKENS = {
  accessToken: null,
  refreshToken: null,
  idToken: null,
} as const

/**
 * better-auth `databaseHooks.account.create.before` and `update.before`,
 * for a connect-only provider: store none of the provider's tokens.
 *
 * ePDS uses a connect-only provider for one thing, to learn the provider's
 * stable user id during the round trip, and never calls the provider again,
 * so the access, refresh and ID tokens better-auth would write onto the
 * account row (when it is linked, and again at every sign-in) are credentials
 * kept for nothing. The id the account is found by is the row's `accountId`,
 * not a token. Other providers (Google) are left as they are.
 */
export function dropConnectOnlyTokens(account: {
  providerId?: unknown
}): { data: typeof NO_PROVIDER_TOKENS } | undefined {
  return connectOnlyProvider(account.providerId)
    ? { data: NO_PROVIDER_TOKENS }
    : undefined
}

/**
 * better-auth `databaseHooks.account.create.before`: while a person is
 * connecting a GitHub account during sign-in, link only the account they
 * were asked about.
 *
 * The auth flow of the browser holds a connect `in-flight` (see
 * lib/connect-intent.ts) with the id of the account that was shown in
 * "Connect GitHub account <login> to <email>?". The second round trip to
 * the provider proves whichever account the browser is signed in to there,
 * which can be another one (a shared computer, a provider that remembers
 * somebody else). Anything but the shown account is refused: nothing is
 * linked, and the flow is marked `mismatch` for /auth/complete to report.
 * Linking from account settings has no connect in flight and is untouched.
 *
 * It does not fail closed when the note is missing: a link made from account
 * settings looks the same to this hook (no flow, or a flow with no note), and
 * must keep working. So /auth/complete keeps the note, and the flow, for as
 * long as a return from the provider can still come back (lib/connect-intent.ts
 * connectStillRunning), and this hook only has to read it.
 */
export function refuseOtherConnectIdentity(
  db: Pick<EpdsDb, 'getAuthFlow' | 'markAuthFlowConnectMismatch'>,
  account: { providerId?: unknown; accountId?: unknown },
  ctx: HookContext | null | undefined,
): Promise<false | undefined> {
  // Two flow cookies leave it unclear which flow /auth/complete will finish.
  // The note on neither can be trusted to check against, so a connect-only
  // provider is not linked at all on such a request (a link from account
  // settings in a browser with a doubled cookie fails, and works once the
  // extra cookie is gone).
  const header = ctx?.headers?.get('cookie')
  if (
    header &&
    connectOnlyProvider(account.providerId) &&
    flowCookieValues(header).length > 1
  ) {
    logger.warn(
      { provider: account.providerId },
      'Refusing to connect: the request carries more than one auth flow cookie',
    )
    return Promise.resolve(false)
  }
  const flowId = flowIdOf(ctx)
  const connect = flowId ? db.getAuthFlow(flowId)?.connect : undefined
  if (
    !flowId ||
    connect?.state !== 'in-flight' ||
    connect.provider !== account.providerId ||
    connect.accountId === account.accountId
  ) {
    return Promise.resolve(undefined)
  }
  logger.warn(
    { flowId, provider: connect.provider },
    'Refusing to connect a different account than the one shown',
  )
  db.markAuthFlowConnectMismatch(flowId)
  return Promise.resolve(false)
}

/**
 * Note on the browser's auth flow the session an emailed code just created
 * there. Never throws: the sign-in must go through.
 */
export function recordCodeSession(
  db: Pick<EpdsDb, 'recordAuthFlowCodeSession'>,
  flowId: string | null | undefined,
  context: { newSession?: { session?: { id?: unknown } } | null },
): void {
  try {
    const sessionId = context.newSession?.session?.id
    if (flowId && typeof sessionId === 'string') {
      db.recordAuthFlowCodeSession(flowId, sessionId)
    }
  } catch (err) {
    logger.error({ err }, 'Failed to note the code session on the auth flow')
  }
}

/**
 * Generic OAuth providers that were configured — exported for use by the
 * login page and account settings. createBetterAuth refills this object in
 * place, like {@link socialProviders}.
 */
export const genericOAuthProviders: { openstreetmap?: GenericOAuthConfig } = {}

/**
 * The connect-only providers (lib/connect-only-providers.ts) that are
 * configured on the running instance: present in {@link socialProviders} or
 * {@link genericOAuthProviders}.
 */
export function configuredConnectOnlyProviders(): ConnectOnlyProvider[] {
  return CONNECT_ONLY_PROVIDERS.filter(
    (p) => p.id in socialProviders || p.id in genericOAuthProviders,
  )
}

/**
 * better-auth `account.accountLinking` options. With no connect-only
 * provider configured they are better-auth's defaults (undefined).
 *
 * With some configured, a signed-in user may connect such an identity. A
 * connect-only provider neither vouches for an email nor shares one that
 * would equal the user's (each gives better-auth a placeholder `.invalid`
 * address), and better-auth only links an identity whose provider is
 * trusted or vouches for the email, and whose email equals the user's. So
 * linking needs:
 *
 * - `trustedProviders`: the connect-only provider ids. This also lets
 *   better-auth link such an identity implicitly to a user with the same
 *   email at sign-in, but the placeholder address can never be a user's: no
 *   email code can reach `.invalid`, it is random on every sign-in, and the
 *   user-creation guard refuses it unverified.
 * - `allowDifferentEmails: true`. better-auth reads it only when a
 *   signed-in user links an identity explicitly (/link-social), and
 *   {@link refuseNonConnectOnlyLink} keeps that endpoint to the connect-only
 *   providers, so Google linking is unchanged.
 * - `allowUnlinkingAll: true`, so the user can disconnect it again. Email-code
 *   sign-in needs no better-auth account row, so an account with no linked
 *   identity can still sign in.
 */
export function connectOnlyAccountLinking(connectOnlyIds: readonly string[]):
  | {
      trustedProviders: string[]
      allowDifferentEmails: true
      allowUnlinkingAll: true
    }
  | undefined {
  if (connectOnlyIds.length === 0) return undefined
  return {
    trustedProviders: [...connectOnlyIds],
    allowDifferentEmails: true,
    allowUnlinkingAll: true,
  }
}

/** The code of the error {@link refuseNonConnectOnlyLink} answers with. */
export const LINK_PROVIDER_NOT_ALLOWED = 'link_provider_not_allowed'

/**
 * better-auth `before` hook check: while connect-only linking relaxes the
 * email match (see {@link connectOnlyAccountLinking}), only a connect-only
 * provider may be linked explicitly. ePDS offers no other explicit linking,
 * so this refuses nothing the UI uses.
 */
export function refuseNonConnectOnlyLink(
  connectOnlyIds: readonly string[],
  path: string,
  body: unknown,
): void {
  if (connectOnlyIds.length === 0 || path !== '/link-social') return
  const provider = (body as { provider?: unknown } | undefined)?.provider
  if (typeof provider === 'string' && connectOnlyIds.includes(provider)) return
  throw new APIError('FORBIDDEN', {
    message: 'Only a connect-only provider can be linked to an account',
    code: LINK_PROVIDER_NOT_ALLOWED,
  })
}

/**
 * Create a better-auth instance wired to the given EmailSender and EpdsDb.
 *
 * Called once during app startup from index.ts.
 * Returns `unknown` to avoid leaking the better-sqlite3 type into declaration files;
 * callers cast to the actual type via the `BetterAuthInstance` helper below.
 *
 * The `db` parameter is used to look up `auth_flow` rows during OTP sending
 * so that client branding can be applied based on the active OAuth flow.
 */
/**
 * Run better-auth migrations at startup — creates user, session, account,
 * and verification tables if they don't exist yet. Safe to call on every
 * startup (no-ops when tables are already present).
 *
 * The otpLength parameter is accepted for API consistency but does not affect
 * the schema — better-auth stores OTP codes as hashed strings regardless of
 * length, so the column definition is the same for any valid otpLength.
 */
export async function runBetterAuthMigrations(
  dbLocation: string,
  authHostname: string,
  otpLength: number,
  otpCharset: 'numeric' | 'alphanumeric' = 'numeric',
): Promise<void> {
  const betterAuthDb = new Database(dbLocation)
  const tempAuth = betterAuth({
    secret: process.env.AUTH_SESSION_SECRET,
    database: betterAuthDb,
    baseURL: `https://${authHostname}`,
    basePath: '/api/auth',
    plugins: [
      emailOTP({
        otpLength,
        expiresIn: 600,
        allowedAttempts: 5,
        storeOTP: 'hashed',
        ...(otpCharset === 'alphanumeric'
          ? { generateOTP: () => generateRandomString(otpLength, 'A-Z', '0-9') }
          : {}),
        async sendVerificationOTP() {},
      }),
    ],
  })
  const { toBeCreated, toBeAdded, runMigrations } = await getMigrations(
    tempAuth.options,
  )
  if (toBeCreated.length > 0 || toBeAdded.length > 0) {
    logger.info(
      {
        toBeCreated: toBeCreated.map((t) => t.table),
        toBeAdded: toBeAdded.map((t) => t.table),
      },
      'Running better-auth migrations',
    )
    await runMigrations()
    logger.info('better-auth migrations complete')
  } else {
    logger.info('better-auth schema up to date, no migrations needed')
  }
  betterAuthDb.close()
}

export function createBetterAuth(
  emailSender: EmailSender,
  db: EpdsDb,
  otpLength: number,
  otpCharset: 'numeric' | 'alphanumeric' = 'numeric',
) {
  const dbLocation = process.env.DB_LOCATION ?? './data/epds.sqlite'
  const authHostname = process.env.AUTH_HOSTNAME ?? 'auth.localhost'
  const pdsName = process.env.SMTP_FROM_NAME ?? 'ePDS'
  const pdsDomain = process.env.PDS_HOSTNAME ?? 'localhost'

  // Session lifetime from env (in seconds, default 7 days / 1 day update age)
  const sessionExpiresIn = parseInt(
    process.env.SESSION_EXPIRES_IN ?? String(7 * 24 * 60 * 60),
    10,
  )
  const sessionUpdateAge = parseInt(
    process.env.SESSION_UPDATE_AGE ?? String(24 * 60 * 60),
    10,
  )

  delete socialProviders.google
  delete socialProviders.github
  Object.assign(socialProviders, buildSocialProviders())

  delete genericOAuthProviders.openstreetmap
  const osmConfig = buildOpenStreetMapConfig()
  if (osmConfig) genericOAuthProviders.openstreetmap = osmConfig
  const connectOnlyIds = configuredConnectOnlyProviders().map((p) => p.id)
  const accountLinking = connectOnlyAccountLinking(connectOnlyIds)

  const betterAuthDb = new Database(dbLocation)

  const instance = betterAuth({
    // Use AUTH_SESSION_SECRET so better-auth doesn't fall back to its
    // default secret (which throws in production).
    secret: process.env.AUTH_SESSION_SECRET,
    // TS4058: BetterSqlite3.Database leaks into the inferred return type when
    // passed directly; casting to `any` breaks the inference chain so declaration
    // emit succeeds without casting the entire createBetterAuth return value.
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    database: betterAuthDb as any,
    baseURL: `https://${authHostname}`,
    basePath: '/api/auth',

    // A social callback whose state cookie is missing or mismatched cannot
    // read the errorCallbackURL stored in that state, so better-auth falls
    // back to this URL (with ?error=state_mismatch). Without it the browser
    // lands on better-auth's bare /api/auth/error page; /auth/complete
    // instead returns it to the login page with a message.
    onAPIError: { errorURL: '/auth/complete' },

    // Surface OTP verification failures ("OTP expired" vs "Invalid OTP" vs
    // "Too many attempts") in our pino logs, with the user's email attached.
    //
    // This uses an `after` middleware rather than the instance-wide
    // `onAPIError` hook because only the per-request endpoint context exposes
    // the request body (and hence the email). The after hook runs, then
    // better-auth re-throws the APIError, so the HTTP response is unchanged.
    // See logOtpVerificationFailure above.
    hooks: {
      // Keeps explicit linking to the connect-only providers while their
      // relaxed linking options are on (see connectOnlyAccountLinking).
      before: createAuthMiddleware((ctx) => {
        refuseNonConnectOnlyLink(connectOnlyIds, ctx.path, ctx.body)
        return Promise.resolve()
      }),
      // createAuthMiddleware's handler type requires a Promise return. Our
      // logging is synchronous, so the callback stays non-async and returns a
      // resolved promise rather than suppressing the require-await lint.
      after: createAuthMiddleware((ctx) => {
        if (isOtpVerifyPath(ctx.path)) {
          logOtpVerificationFailure(
            ctx.context.returned,
            ctx.body?.email,
            ctx.path,
            logger,
          )
        }
        // An emailed code that signed someone in on this auth flow: note
        // which session it made, so that /auth/complete can tell it from a
        // session that was already in the browser (lib/connect-intent.ts).
        if (ctx.path === '/sign-in/email-otp') {
          recordCodeSession(db, flowIdOf(ctx), ctx.context)
        }
        // A connect-only provider's callback that found no connected
        // account: note on this browser's auth flow that it is waiting to be
        // connected after the email code (lib/connect-intent.ts).
        if (ctx.path === '/callback/:id') {
          recordRefusedSignIn({
            db,
            flowId: flowIdOf(ctx),
            providerId: ctx.params?.id,
            returned: ctx.context.returned,
            configured: configuredConnectOnlyProviders(),
            identity: providerIdentityFor(ctx.params?.id),
          })
        }
        return Promise.resolve()
      }),
    },

    session: {
      expiresIn: sessionExpiresIn,
      updateAge: sessionUpdateAge,
    },

    databaseHooks: {
      ...databaseHooks,
      account: {
        create: {
          before: async (account, ctx) =>
            (await refuseOtherConnectIdentity(db, account, ctx)) ??
            dropConnectOnlyTokens(account),
        },
        update: {
          before: (data) => Promise.resolve(dropConnectOnlyTokens(data)),
        },
      },
    },

    socialProviders,

    ...(accountLinking ? { account: { accountLinking } } : {}),

    plugins: [
      // OpenStreetMap, when configured (lib/openstreetmap.ts). The plugin
      // registers it as a social provider, so it uses the same
      // /sign-in/social and /callback/:id endpoints as Google.
      ...(osmConfig ? [genericOAuth({ config: [osmConfig] })] : []),
      // Substitutes the auth_flow's stored email into the OTP endpoints'
      // request body when the login page sends `useFlowEmail` instead of
      // an address. Must be registered here (the instance mounted at
      // /api/auth/*); the migrations-only instance serves no routes.
      flowEmailPlugin(db),
      emailOTP({
        otpLength,
        expiresIn: 600,
        allowedAttempts: 5,
        storeOTP: 'hashed',
        ...(otpCharset === 'alphanumeric'
          ? { generateOTP: () => generateRandomString(otpLength, 'A-Z', '0-9') }
          : {}),

        /**
         * Wire OTP sending to the existing EmailSender.
         *
         * Resolves client branding by reading the epds_auth_flow cookie from
         * the request context (if present) and looking up the auth_flow row to
         * get the client_id. Falls back to the default PDS template when no
         * client context is available (e.g. account settings login).
         *
         * Not awaited to avoid timing side-channels (fire and forget).
         */
        async sendVerificationOTP({ email, otp }, ctx) {
          // Determine whether this is a first-time sign-up or a returning user
          // by checking if a PDS account already exists for this email.
          const pdsUrl = ensurePdsUrl(
            process.env.PDS_INTERNAL_URL,
            `https://${process.env.PDS_HOSTNAME ?? 'localhost'}`,
          )
          const internalSecret = process.env.EPDS_INTERNAL_SECRET ?? ''
          const did = await getDidByEmail(email, pdsUrl, internalSecret)
          const isNewUser = !did

          // Try to resolve client_id from the active auth_flow via cookie
          let clientId: string | undefined
          try {
            const flowId = flowIdOf(ctx)
            if (flowId) {
              const flow = db.getAuthFlow(flowId)
              if (flow?.clientId) {
                clientId = flow.clientId
              }
            }
          } catch (err) {
            // Non-fatal: cookie or DB lookup failure just means no branding
            logger.warn(
              { err, email },
              'Failed to resolve auth_flow for client branding',
            )
          }

          emailSender
            .sendOtpCode({
              to: email,
              code: otp,
              clientAppName: pdsName,
              clientId,
              pdsName,
              pdsDomain,
              isNewUser,
            })
            .catch((err: unknown) => {
              // Log and swallow — caller does not await this.
              // `EmailSender.timedSendMail` stamps the SMTP handoff
              // duration onto the error so this single line carries it.
              const elapsedMs =
                err instanceof Error
                  ? (err as Error & { elapsedMs?: number }).elapsedMs
                  : undefined
              logger.error(
                { err, email, isNewUser, elapsedMs },
                'better-auth: failed to send OTP email',
              )
            })
        },
      }),
    ],
  })

  // Every request runs with a store for the provider's profile mapper to
  // leave the account it authenticated in, which the callback's `after` hook
  // reads (lib/provider-identity.ts).
  const handle = instance.handler
  instance.handler = (request) =>
    withProviderIdentityStore(() => handle(request))
  return instance
}
