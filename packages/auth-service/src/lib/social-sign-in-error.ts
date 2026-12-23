/**
 * Errors from a social (e.g. Google) sign-in, carried back to the
 * login page.
 *
 * The login page's social buttons pass `errorCallbackURL: '/auth/complete'`
 * to better-auth, so a sign-in that is cancelled at the provider or refused
 * by better-auth lands on /auth/complete with `?error=<code>` instead of on
 * better-auth's bare /api/auth/error page. /auth/complete reduces the code
 * to one of a few {@link SocialSignInErrorCode}s and sends the user back to
 * the login page for the same flow with `epds_social_error=<code>`, where
 * it is shown as a fixed message. The button also puts its provider in
 * the errorCallbackURL (`epds_social_provider`), so the message can name
 * it; only names from {@link PROVIDER_NAMES} are ever shown. Nothing else
 * from the query string is reflected into the page.
 */

import {
  CONNECT_ONLY_PROVIDERS,
  connectOnlyProvider,
} from './connect-only-providers.js'

/** Query parameter that carries the error back to GET /oauth/authorize. */
export const SOCIAL_ERROR_PARAM = 'epds_social_error'

/**
 * Query parameter that carries the provider through the same round trip.
 * On a request without {@link SOCIAL_ERROR_PARAM} it is a client's request
 * to start that provider's sign-in straight away (see login-page.ts).
 */
export const SOCIAL_PROVIDER_PARAM = 'epds_social_provider'

/**
 * Marks a social sign-in started from the code step, where the account is
 * already known: the person gave their handle at the app, and the flow holds
 * that account's email (`auth_flow.login_hint_email`). The button puts it in
 * both callback URLs. /auth/complete then signs in to that account or to
 * none, and an error returns to the code step instead of the email step.
 *
 * It is not a security check: the browser could drop it, and would then get
 * an ordinary social sign-in, as from the email step. It keeps someone who
 * picks the wrong Google account from ending up with a second account here.
 */
export const KNOWN_ACCOUNT_PARAM = 'epds_known_account'

export function isKnownAccount(query: Record<string, unknown>): boolean {
  return query[KNOWN_ACCOUNT_PARAM] === '1'
}

/** Display names for the social providers the login page can offer. */
const PROVIDER_NAMES: Record<string, string> = {
  google: 'Google',
  ...Object.fromEntries(CONNECT_ONLY_PROVIDERS.map((p) => [p.id, p.name])),
}

function providerName(provider: unknown): string | null {
  return typeof provider === 'string' && Object.hasOwn(PROVIDER_NAMES, provider)
    ? PROVIDER_NAMES[provider]
    : null
}

export type SocialSignInErrorCode =
  | 'cancelled'
  | 'email_unverified'
  | 'no_email'
  | 'not_connected'
  | 'other_account'
  | 'failed'

// `name` is the provider's display name, or null when it is not known.
// `connectsNow` is whether the person can connect it in this visit, by
// entering their email and a code (see lib/connect-intent.ts).
// `other_account` is only sent from the code step (see KNOWN_ACCOUNT_PARAM).
const MESSAGES: Record<
  SocialSignInErrorCode,
  (name: string | null, connectsNow: boolean) => string
> = {
  cancelled: () =>
    'Sign-in was cancelled. You can try again, or sign in with your email instead.',
  email_unverified: (name) =>
    `${name ?? 'That account'} could not confirm that this email address is yours. Please sign in with a code sent to your email instead.`,
  no_email: (name) =>
    `${name ?? 'That account'} did not share an email address. Please sign in with your email instead.`,
  not_connected: (name, connectsNow) => {
    const subject = name ? `This ${name} account` : 'That account'
    return connectsNow
      ? `${subject} isn't connected yet. Enter your email and we'll send you a code.`
      : `${subject} isn't connected to an account here yet. Sign in with your email once, then connect it in your account settings.`
  },
  other_account: (name) =>
    `${name ? `This ${name}` : 'That'} account does not match the account you are signing in to. Please sign in with your email instead.`,
  failed: (name) =>
    `Could not sign in with ${name ?? 'that account'}. Please try again, or sign in with your email instead.`,
}

// The same, on the code step: the email is known and its code is sent, so
// the way on is the code rather than the email.
const CODE_STEP_MESSAGES: typeof MESSAGES = {
  cancelled: () =>
    'Sign-in was cancelled. You can try again, or enter the code we sent you.',
  email_unverified: (name) =>
    `${name ?? 'That account'} could not confirm that this email address is yours. Please enter the code we sent you.`,
  no_email: (name) =>
    `${name ?? 'That account'} did not share an email address. Please enter the code we sent you.`,
  not_connected: (name, connectsNow) => {
    const subject = name ? `This ${name} account` : 'That account'
    return connectsNow
      ? `${subject} isn't connected yet. Enter the code we sent you to connect it.`
      : `${subject} isn't connected to an account here yet. Enter the code we sent you, then connect it in your account settings.`
  },
  other_account: (name) =>
    `${name ? `This ${name}` : 'That'} account does not match the account you are signing in to. Try another one, or enter the code we sent you.`,
  failed: (name) =>
    `Could not sign in with ${name ?? 'that account'}. Please try again, or enter the code we sent you.`,
}

/**
 * Reduce an error code from better-auth's OAuth callback (or the provider,
 * which better-auth passes through) to a {@link SocialSignInErrorCode}.
 *
 * - `access_denied`: the user cancelled at the provider.
 * - `account_not_linked`: the email belongs to an existing user and the
 *   provider did not prove control of it (see lib/google-email-verified.ts).
 * - `email_not_verified`: the user-creation guard in better-auth.ts
 *   (refuseUnverifiedUser) refused an email the provider did not prove.
 * - `email_not_found`: the provider returned no email address.
 * - `signup_disabled`: a connect-only provider (see
 *   lib/connect-only-providers.ts) is not connected to an account yet.
 *   Some can be connected in the same visit once the person has proved
 *   their email by code (lib/connect-intent.ts); for the others the message
 *   sends them to account settings.
 */
export function socialSignInErrorCode(
  betterAuthError: unknown,
): SocialSignInErrorCode {
  switch (betterAuthError) {
    case 'access_denied':
      return 'cancelled'
    case 'account_not_linked':
    case 'email_not_verified':
      return 'email_unverified'
    case 'email_not_found':
      return 'no_email'
    case 'signup_disabled':
      return 'not_connected'
    default:
      return 'failed'
  }
}

/**
 * The message for an `epds_social_error` value, naming the provider when
 * it is a known one, or null if the code is unknown. `onCodeStep` words it
 * for a page that asks for the emailed code instead of the email.
 */
export function socialSignInErrorMessage(
  code: unknown,
  provider?: unknown,
  onCodeStep = false,
): string | null {
  const messages = onCodeStep ? CODE_STEP_MESSAGES : MESSAGES
  return typeof code === 'string' && Object.hasOwn(messages, code)
    ? messages[code as SocialSignInErrorCode](
        providerName(provider),
        connectOnlyProvider(provider)?.connectDuringSignIn === true,
      )
    : null
}

/**
 * The login page URL for an existing flow, carrying `code`. Mirrors the
 * redirect /auth/complete already uses when it finds no session.
 * `knownAccount` returns to the code step (see {@link KNOWN_ACCOUNT_PARAM}).
 */
export function loginPageUrlWithError(
  flow: { requestUri: string; clientId: string | null },
  code: SocialSignInErrorCode,
  provider?: unknown,
  knownAccount = false,
): string {
  const params = new URLSearchParams({ request_uri: flow.requestUri })
  if (flow.clientId) params.set('client_id', flow.clientId)
  params.set(SOCIAL_ERROR_PARAM, code)
  if (providerName(provider)) {
    params.set(SOCIAL_PROVIDER_PARAM, provider as string)
  }
  if (knownAccount) params.set(KNOWN_ACCOUNT_PARAM, '1')
  return `/oauth/authorize?${params.toString()}`
}
