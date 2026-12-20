/**
 * The connect-only provider list (lib/connect-only-providers.ts): each
 * entry must be usable by every place that reads the list, and the
 * helpers must not trust the strings they are given.
 */
import { describe, expect, it } from 'vitest'
import {
  CONNECT_ONLY_PROVIDERS,
  connectOnlyProvider,
} from '../lib/connect-only-providers.js'
import { providerOrigins } from '../lib/start-social-sign-in.js'
import { socialSignInErrorMessage } from '../lib/social-sign-in-error.js'
import {
  configuredConnectOnlyProviders,
  connectOnlyAccountLinking,
  refuseNonConnectOnlyLink,
  LINK_PROVIDER_NOT_ALLOWED,
} from '../better-auth.js'

describe('CONNECT_ONLY_PROVIDERS', () => {
  it('has unique ids and notice parameters', () => {
    const ids = CONNECT_ONLY_PROVIDERS.map((p) => p.id)
    const params = CONNECT_ONLY_PROVIDERS.map((p) => p.noticeParam)
    expect(new Set(ids).size).toBe(ids.length)
    expect(new Set(params).size).toBe(params.length)
  })

  it.each(CONNECT_ONLY_PROVIDERS.map((p) => [p.id, p] as const))(
    'gives %s an https origin, which the origin allowlist offers',
    (id, provider) => {
      const origin = provider.origin({})
      expect(new URL(origin).protocol).toBe('https:')
      expect(new URL(origin).origin).toBe(origin)
      expect(providerOrigins({})[id]).toBe(origin)
    },
  )

  it.each(CONNECT_ONLY_PROVIDERS.map((p) => [p.id, p] as const))(
    'names %s in the sign-in error text',
    (id, provider) => {
      expect(socialSignInErrorMessage('failed', id)).toContain(provider.name)
    },
  )

  it('only finds a provider by an exact id', () => {
    expect(connectOnlyProvider('openstreetmap')?.name).toBe('OpenStreetMap')
    for (const value of [
      'google',
      '',
      'toString',
      '__proto__',
      undefined,
      ['openstreetmap'],
    ]) {
      expect(connectOnlyProvider(value)).toBeNull()
    }
  })
})

describe('the better-auth settings built from the list', () => {
  it('leaves account linking at the defaults when none is configured', () => {
    expect(configuredConnectOnlyProviders()).toEqual([])
    expect(connectOnlyAccountLinking([])).toBeUndefined()
    expect(() => {
      refuseNonConnectOnlyLink([], '/link-social', { provider: 'google' })
    }).not.toThrow()
  })

  it('trusts exactly the configured ids and lets only them link explicitly', () => {
    expect(connectOnlyAccountLinking(['openstreetmap'])).toEqual({
      trustedProviders: ['openstreetmap'],
      allowDifferentEmails: true,
      allowUnlinkingAll: true,
    })
    const link = (provider: unknown) => () => {
      refuseNonConnectOnlyLink(['openstreetmap'], '/link-social', { provider })
    }
    expect(link('openstreetmap')).not.toThrow()
    for (const provider of ['google', '', undefined, ['openstreetmap']]) {
      expect(link(provider)).toThrow(
        expect.objectContaining({
          body: expect.objectContaining({ code: LINK_PROVIDER_NOT_ALLOWED }),
        }),
      )
    }
    // Only the link endpoint is guarded.
    expect(() => {
      refuseNonConnectOnlyLink(['openstreetmap'], '/sign-in/social', {
        provider: 'google',
      })
    }).not.toThrow()
  })
})
