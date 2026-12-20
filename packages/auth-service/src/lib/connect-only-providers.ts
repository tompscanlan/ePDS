/**
 * The connect-only social providers.
 *
 * A connect-only provider is a way back into an account, never a way to make
 * one or to find one by email. ePDS keys every PDS account by an email that
 * somebody proved with an emailed code, and a provider that cannot vouch for
 * an address in a way ePDS accepts (OpenStreetMap shares none; GitHub's
 * "verified" flag can be stale) must not be allowed to claim one. So for
 * each provider listed here:
 *
 * - It is linked to an account only from a session that proved its email by
 *   code (account settings, or the connect step of a sign-in).
 * - A later sign-in is matched only by the provider's own stable user id
 *   (better-auth's `(providerId, accountId)` lookup), never by email: the
 *   email it hands to better-auth is a random placeholder in the reserved
 *   `.invalid` TLD, marked unverified.
 * - `disableSignUp` is set, so an unconnected sign-in ends with
 *   `signup_disabled` before any user exists.
 * - It is listed in better-auth's `trustedProviders` and admitted by the
 *   `/link-social` guard (see `connectOnlyAccountLinking` and
 *   `refuseNonConnectOnlyLink` in better-auth.ts), which is what lets an
 *   explicit link through without the email match better-auth otherwise
 *   demands.
 *
 * To add one: write a module like lib/openstreetmap.ts (configuration, a
 * placeholder-email profile mapper, account-id parsing), add it to
 * {@link CONNECT_ONLY_PROVIDERS}, and register its config in
 * better-auth.ts. The login page, account settings, the origin allowlist,
 * display names and the error text follow from this list.
 */
import {
  GITHUB_ORIGIN,
  GITHUB_PROVIDER_ID,
  parseGithubAccountId,
} from './github.js'
import {
  OSM_PROVIDER_ID,
  osmIssuer,
  parseOsmAccountId,
} from './openstreetmap.js'

/** The ids of {@link CONNECT_ONLY_PROVIDERS}. */
export type ConnectOnlyProviderId =
  | typeof OSM_PROVIDER_ID
  | typeof GITHUB_PROVIDER_ID

export interface ConnectOnlyProvider {
  /** better-auth provider id; also the callback path segment. */
  readonly id: ConnectOnlyProviderId
  /** Display name, as shown to people. */
  readonly name: string
  /**
   * Query key of the fixed notice account settings shows after connecting
   * or disconnecting (`/account?osm=connected`).
   */
  readonly noticeParam: string
  /**
   * Whether a person who clicks this provider on the login page and is not
   * connected yet can connect it in the same visit, after proving their
   * email by code. Otherwise they are told to connect it in account
   * settings.
   */
  readonly connectDuringSignIn: boolean
  /** The origin of the provider's authorization server. */
  origin(env?: NodeJS.ProcessEnv): string
  /**
   * The provider's own user id, and the instance host where the key
   * carries one, of an account key as stored by better-auth.
   */
  parseAccountId(accountId: string): { userId: string; host: string | null }
}

const OPENSTREETMAP: ConnectOnlyProvider = {
  id: OSM_PROVIDER_ID,
  name: 'OpenStreetMap',
  noticeParam: 'osm',
  connectDuringSignIn: false,
  origin: osmIssuer,
  parseAccountId: parseOsmAccountId,
}

const GITHUB: ConnectOnlyProvider = {
  id: GITHUB_PROVIDER_ID,
  name: 'GitHub',
  noticeParam: 'github',
  connectDuringSignIn: true,
  origin: () => GITHUB_ORIGIN,
  parseAccountId: parseGithubAccountId,
}

/** Every connect-only provider ePDS knows, in the order the page offers them. */
export const CONNECT_ONLY_PROVIDERS: readonly ConnectOnlyProvider[] = [
  OPENSTREETMAP,
  GITHUB,
]

/** The connect-only provider with this id, or null for anything else. */
export function connectOnlyProvider(id: unknown): ConnectOnlyProvider | null {
  return CONNECT_ONLY_PROVIDERS.find((p) => p.id === id) ?? null
}
