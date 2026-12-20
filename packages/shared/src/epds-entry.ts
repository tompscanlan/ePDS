/**
 * Which control on pds-core's account chooser sent the person to
 * auth-service's email page. An ePDS-private query parameter, like
 * `epds_skip_par_hint`: it only changes how that page words itself (see
 * `renderLoginPage`). It is never a security signal: whether an existing
 * session is reused is still decided by `prompt=login`, which the chooser
 * sets as well, and any value this does not list is ignored.
 */
export const EPDS_ENTRY_PARAM = 'epds_entry'

/** The chooser's "Sign up": the page is titled for making an account. */
export const EPDS_ENTRY_SIGNUP = 'signup'

/** The chooser's "Another account": the page is titled for signing in with one. */
export const EPDS_ENTRY_ANOTHER_ACCOUNT = 'another-account'

export type EpdsEntry =
  | typeof EPDS_ENTRY_SIGNUP
  | typeof EPDS_ENTRY_ANOTHER_ACCOUNT

/** The entry a query value names, or null for anything else. */
export function parseEpdsEntry(raw: unknown): EpdsEntry | null {
  return raw === EPDS_ENTRY_SIGNUP || raw === EPDS_ENTRY_ANOTHER_ACCOUNT
    ? raw
    : null
}
