/**
 * Which social sign-in buttons a client's login page offers.
 *
 * A client lists them in `epds_social_providers`. The operator can name the
 * ones to offer when a client says nothing (EPDS_DEFAULT_SOCIAL_PROVIDERS);
 * without that setting such a client gets none.
 */
import type { ClientMetadata, createLogger } from '@certified-app/shared'
import { genericOAuthProviders, socialProviders } from '../better-auth.js'
import {
  CONNECT_ONLY_PROVIDERS,
  type ConnectOnlyProviderId,
} from './connect-only-providers.js'

/** The social providers the login page knows how to offer. */
export type SocialProviderId = 'google' | ConnectOnlyProviderId
const SOCIAL_PROVIDER_IDS: readonly SocialProviderId[] = [
  'google',
  ...CONNECT_ONLY_PROVIDERS.map((p) => p.id),
]

/** A known social provider id from a query or settings value, or null. */
export function socialProviderId(value: unknown): SocialProviderId | null {
  return SOCIAL_PROVIDER_IDS.find((id) => id === value) ?? null
}

/** Whether the operator configured this provider on this auth service. */
function isConfigured(id: SocialProviderId): boolean {
  return id in socialProviders || id in genericOAuthProviders
}

/**
 * The social providers a client's login page offers: configured on this
 * auth service AND listed in the client's `epds_social_providers`, the same
 * way `epds_handle_login_url` gates the Atmosphere button. Configuring
 * Google on a shared PDS therefore leaves the login page of every other
 * client unchanged.
 *
 * `operatorDefaults` stands in for the list of a client that has none. A
 * client's own list always wins, and an empty one means no buttons. Metadata
 * that could not be fetched, or whose list is not an array (dropped by
 * sanitizeClientMetadata), counts as having none.
 */
export function clientSocialProviders(
  branding: ClientMetadata,
  operatorDefaults: readonly SocialProviderId[] = [],
): SocialProviderId[] {
  const listed: unknown = branding.epds_social_providers
  const requested: readonly unknown[] = Array.isArray(listed)
    ? listed
    : listed === undefined
      ? operatorDefaults
      : []
  return SOCIAL_PROVIDER_IDS.filter(
    (id) => isConfigured(id) && requested.includes(id),
  )
}

type WarnLogger = Pick<ReturnType<typeof createLogger>, 'warn'>

/**
 * Read EPDS_DEFAULT_SOCIAL_PROVIDERS, a comma-separated list. Unset or empty:
 * none. A name this service does not know is logged and skipped.
 */
export function resolveDefaultSocialProviders(
  raw: string | undefined,
  logger: WarnLogger,
): SocialProviderId[] {
  const found: SocialProviderId[] = []
  for (const part of (raw ?? '').split(',')) {
    const name = part.trim().toLowerCase()
    if (!name) continue
    const id = socialProviderId(name)
    if (!id) {
      logger.warn(
        { name, known: SOCIAL_PROVIDER_IDS },
        'Ignoring an unknown provider in EPDS_DEFAULT_SOCIAL_PROVIDERS',
      )
    } else if (!found.includes(id)) {
      found.push(id)
    }
  }
  return found
}

/**
 * Say at startup which default providers will never show because their
 * credentials are missing. Call after createBetterAuth(), which fills in the
 * configured providers.
 */
export function warnUnconfiguredDefaults(
  defaults: readonly SocialProviderId[],
  logger: WarnLogger,
): void {
  const missing = defaults.filter((id) => !isConfigured(id))
  if (missing.length > 0) {
    logger.warn(
      { missing },
      'EPDS_DEFAULT_SOCIAL_PROVIDERS names providers that are not configured: their buttons will not show',
    )
  }
}
