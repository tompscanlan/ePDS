/**
 * Tells a full sign-up apart from a failed one.
 *
 * ePDS makes every account with one invite code (EPDS_INVITE_CODE), created
 * with a number of uses. When the last use is gone, trying again cannot help,
 * so "Account creation failed. Please try again." sends people round in
 * circles. An operator who sets EPDS_INVITE_CONTACT_EMAIL gets a page that
 * says sign-up is full and whom to write to.
 *
 * Upstream answers "Provided invite code not available" alike for a code
 * that is used up, disabled or unknown. Only the first means full; the others
 * are a decision or a mistake of the operator's and keep the old message. So
 * the refusal is matched first, then the code's own numbers are read back.
 *
 * Lives in its own module so it can be unit-tested against a fake account
 * manager without booting a real PDS, like the other lib/ modules.
 */
import type { Logger } from 'pino'
import type { DidString } from '@atproto/syntax'
import { renderError } from '@certified-app/shared'
import { isEmailAddress } from './identifier-guards.js'

/**
 * The slice of the PDS-level `AccountManager` this module needs (public
 * methods, catalogued in docs/design/pds-white-boxing.md item 6). The call
 * sites pass `pds.ctx.accountManager`.
 */
export interface InviteReadingAccountManager {
  getInviteCodesUses: (
    codes: string[],
  ) => Promise<Partial<Record<string, { usedBy: string }[]>>>
  getInvitedByForAccounts: (
    dids: DidString[],
  ) => Promise<
    Partial<
      Record<string, { code: string; available: number; uses: unknown[] }>
    >
  >
}

/**
 * True when `err`, or an error it wraps, is upstream's refusal of the invite
 * code. The OAuth store wraps it once or twice, keeping it as `cause`.
 */
export function isInviteCodeRefusal(err: unknown): boolean {
  let current: unknown = err
  // Bounded, since nothing stops a `cause` chain from looping.
  for (let depth = 0; depth < 5 && current instanceof Error; depth++) {
    if (
      (current as { customErrorName?: unknown }).customErrorName ===
      'InvalidInviteCode'
    ) {
      return true
    }
    current = current.cause
  }
  return false
}

/**
 * True when every use of `code` is gone.
 *
 * `AccountManager` has no "read one invite code" method, so this takes a use
 * of the code and asks which code invited that account: the answer carries
 * the code with its number of uses (`available` is the total, not what is
 * left). A code nobody has used has no such account, and is not used up.
 */
export async function isInviteCodeUsedUp(
  accountManager: InviteReadingAccountManager,
  code: string,
): Promise<boolean> {
  const uses = (await accountManager.getInviteCodesUses([code]))[code] ?? []
  const usedBy = uses.at(0)?.usedBy
  if (!usedBy) return false
  const invite = (
    await accountManager.getInvitedByForAccounts([usedBy as DidString])
  )[usedBy]
  return invite?.code === code && invite.available <= invite.uses.length
}

/**
 * Whether a failed account creation should be answered with the "sign-up is
 * full" page. False without a contact address or a code, for any other
 * failure, and when the lookup itself fails: the old message is the fallback.
 */
export async function isSignupFull(opts: {
  accountManager: InviteReadingAccountManager
  err: unknown
  inviteCode: string | undefined
  contactEmail: string | undefined
  logger: Pick<Logger, 'warn' | 'error'>
}): Promise<boolean> {
  const { accountManager, err, inviteCode, contactEmail, logger } = opts
  if (!contactEmail || !inviteCode || !isInviteCodeRefusal(err)) return false
  try {
    if (await isInviteCodeUsedUp(accountManager, inviteCode)) {
      logger.warn(
        'Sign-up refused: every use of EPDS_INVITE_CODE is gone. Showing the sign-up full page',
      )
      return true
    }
  } catch (lookupErr) {
    logger.error(
      { err: lookupErr },
      'Failed to read how many uses EPDS_INVITE_CODE has left',
    )
    return false
  }
  logger.error(
    'Sign-up refused: EPDS_INVITE_CODE is disabled or unknown, not used up',
  )
  return false
}

export function renderSignupFullPage(contactEmail: string): string {
  return renderError(
    `Your account was not created. To ask for a place, write to ${contactEmail}.`,
    { title: 'Sign-up is full for now' },
  )
}

/**
 * Read EPDS_INVITE_CONTACT_EMAIL. Unset or empty: undefined. A value that is
 * not an address is logged and ignored rather than stopping the account
 * server over the wording of one page.
 */
export function resolveInviteContactEmail(
  raw: string | undefined,
  logger: Pick<Logger, 'warn'>,
): string | undefined {
  const value = raw?.trim()
  if (!value) return undefined
  if (isEmailAddress(value) && !/\s/.test(value)) return value
  logger.warn(
    { value },
    'Ignoring EPDS_INVITE_CONTACT_EMAIL: not an email address',
  )
  return undefined
}
