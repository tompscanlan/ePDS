import { createLogger, EpdsDb } from '@certified-app/shared'
import { EmailSender } from './email/sender.js'
import type { SocialProviderId } from './lib/client-social-providers.js'
import type { OperatorBrand } from './lib/operator-brand.js'

export interface AuthServiceConfig {
  hostname: string
  port: number
  sessionSecret: string
  /** Shared HMAC-SHA256 secret for signing epds-callback redirect URLs. */
  epdsCallbackSecret: string
  pdsHostname: string
  /**
   * Domain new accounts' handles are made under (no leading dot): the first
   * of PDS_SERVICE_HANDLE_DOMAINS, else PDS_HOSTNAME. See resolveHandleDomain.
   */
  handleDomain: string
  pdsPublicUrl: string
  email: {
    provider: 'smtp' | 'sendgrid' | 'ses' | 'postmark'
    smtpHost?: string
    smtpPort?: number
    smtpUser?: string
    smtpPass?: string
    from: string
    fromName: string
  }
  dbLocation: string
  otpLength: number
  otpCharset: 'numeric' | 'alphanumeric'
  /** Resend webhook signing secret. When unset, the receiver is disabled. */
  resendWebhookSecret?: string
  /**
   * OAuth client_id URLs trusted for branding injection. Used to gate
   * CSS branding injection AND client-supplied email templates
   * (`email_template_uri`, `email_subject_template`, `client_name`-as-
   * From display name). Untrusted clients always receive the default
   * PDS email templates.
   */
  trustedClients: string[]
  /**
   * Operator-supplied legal URLs surfaced on the login page (and intended
   * to match the same upstream PDS env vars consumed by pds-core). When
   * either is unset the terms line is omitted entirely.
   */
  termsOfServiceUrl?: string
  privacyPolicyUrl?: string
  /**
   * Optional possessive used in the terms line ("By signing in, you
   * agree to <name>'s Terms of Use and Privacy Policy."). When unset the
   * line falls back to "the Terms of Use and Privacy Policy".
   */
  legalEntityName?: string
  /**
   * Show the "Powered by Certified" footer on the auth pages. Default true
   * (also when unset); `EPDS_SHOW_POWERED_BY=false` turns it off.
   */
  showPoweredBy?: boolean
  /**
   * On the code step for a handle or DID, show the account's email partly
   * hidden (`al***@example.com`). Default true (also when unset);
   * `EPDS_SHOW_MASKED_EMAIL=false` leaves every part of it out.
   */
  showMaskedEmail?: boolean
  /**
   * The operator's line for people who already have an account, shown on the
   * handle page together with a "Use a different email" link. Unset: neither
   * is shown.
   */
  newAccountNote?: string
  /**
   * The operator's own name and logo, shown on the login page when the app
   * has no logo. Unset: the Certified logo.
   */
  operator?: OperatorBrand
  /**
   * Social buttons for clients whose metadata has no `epds_social_providers`.
   * Unset or empty: such a client gets none.
   */
  defaultSocialProviders?: readonly SocialProviderId[]
}

const logger = createLogger('auth-service')

export class AuthServiceContext {
  public readonly db: EpdsDb
  public readonly emailSender: EmailSender
  public readonly config: AuthServiceConfig
  private readonly cleanupInterval: ReturnType<typeof setInterval>

  constructor(config: AuthServiceConfig) {
    this.config = config
    this.db = new EpdsDb(config.dbLocation)
    this.emailSender = new EmailSender(config.email, config.trustedClients)

    // Cleanup expired tokens every 5 minutes. unref() so a process that
    // owns this context (e.g. a vitest worker constructing a context per
    // test) isn't held alive by the timer alone — destroy() still
    // explicitly clears it for prompt teardown of the cleanup callback.
    this.cleanupInterval = setInterval(
      () => {
        const flows = this.db.cleanupExpiredAuthFlows()
        if (flows > 0) {
          logger.debug({ flows }, 'Cleaned up expired auth flows')
        }
        this.db.cleanupOldRateLimitEntries()
        this.db.cleanupOldOtpFailures()
      },
      5 * 60 * 1000,
    )
    this.cleanupInterval.unref()
  }

  destroy(): void {
    clearInterval(this.cleanupInterval)
    this.db.close()
  }
}
