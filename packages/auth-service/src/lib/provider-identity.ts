/**
 * Who a connect-only provider just authenticated, for the hook that runs
 * after better-auth's provider callback.
 *
 * better-auth's callback endpoint refuses an unconnected sign-in with a bare
 * redirect (`?error=signup_disabled`) and exposes nothing about the account
 * it found at the provider. The `after` hook that notes the pending connect
 * (lib/connect-intent.ts) needs two things from that account: its stable id,
 * to check later that the same account comes back, and its login, to show
 * the person which account they are being asked to connect.
 *
 * The provider's profile mapper sees them and the hook does not, so the
 * mapper leaves them here, in a store that lives for one `auth.handler`
 * call (see {@link withProviderIdentityStore}). Outside such a call nothing
 * is kept.
 */
import { AsyncLocalStorage } from 'node:async_hooks'

export interface ProviderIdentity {
  providerId: string
  /** The provider's stable user id, as better-auth stores it as `accountId`. */
  accountId: string
  /** The name the provider shows for the account, or null. Display only. */
  login: string | null
}

const store = new AsyncLocalStorage<{ identity?: ProviderIdentity }>()

/** Run `fn` with a store for {@link noteProviderIdentity} to write to. */
export function withProviderIdentityStore<T>(fn: () => T): T {
  return store.run({}, fn)
}

/** Remember who the provider just authenticated, for this request only. */
export function noteProviderIdentity(identity: ProviderIdentity): void {
  const current = store.getStore()
  if (current) current.identity = identity
}

/** The identity noted in this request for `providerId`, if any. */
export function providerIdentityFor(
  providerId: unknown,
): ProviderIdentity | undefined {
  const identity = store.getStore()?.identity
  return identity?.providerId === providerId ? identity : undefined
}
