/**
 * EPDS_DEFAULT_SOCIAL_PROVIDERS: the social buttons an app gets when its
 * client metadata has no `epds_social_providers`. The app's own list always
 * wins, a provider without credentials never shows, and with the setting
 * unset such an app gets no button.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { _seedClientMetadataCacheForTest } from '@certified-app/shared'
import {
  clientSocialProviders,
  resolveDefaultSocialProviders,
  warnUnconfiguredDefaults,
} from '../lib/client-social-providers.js'
import {
  startLoginPageApp,
  type LoginPageApp,
  type LoginPageAuth,
} from './__helpers__/login-page-app.js'

vi.mock('../better-auth.js', () => ({
  socialProviders: {
    google: { clientId: 'google-id', clientSecret: 'google-secret' },
    github: { clientId: 'github-id', clientSecret: 'github-secret' },
  },
  // OpenStreetMap is not configured on this service.
  genericOAuthProviders: {},
}))

const DEFAULTS = ['google', 'github', 'openstreetmap'] as const

describe('clientSocialProviders with operator defaults', () => {
  it.each([
    ['says nothing', {}, ['google', 'github']],
    ['lists its own', { epds_social_providers: ['github'] }, ['github']],
    ['lists none', { epds_social_providers: [] }, []],
    [
      'lists only names we do not know',
      { epds_social_providers: ['facebook'] },
      [],
    ],
  ])('an app that %s', (_label, metadata, offered) => {
    expect(clientSocialProviders(metadata, DEFAULTS)).toEqual(offered)
  })

  it('offers nothing to an app that says nothing when none are set', () => {
    expect(clientSocialProviders({})).toEqual([])
    expect(clientSocialProviders({}, [])).toEqual([])
  })
})

describe('resolveDefaultSocialProviders', () => {
  it.each([undefined, '', ' , '])('reads %j as none', (raw) => {
    const warn = vi.fn()
    expect(resolveDefaultSocialProviders(raw, { warn })).toEqual([])
    expect(warn).not.toHaveBeenCalled()
  })

  it('reads a list, whatever its spaces, case and repeats', () => {
    expect(
      resolveDefaultSocialProviders(' Google, github,google ', {
        warn: vi.fn(),
      }),
    ).toEqual(['google', 'github'])
  })

  it('warns about a name it does not know and keeps the rest', () => {
    const warn = vi.fn()
    expect(resolveDefaultSocialProviders('googel,github', { warn })).toEqual([
      'github',
    ])
    expect(warn).toHaveBeenCalledOnce()
    expect(warn.mock.calls[0][0]).toMatchObject({ name: 'googel' })
  })
})

describe('warnUnconfiguredDefaults', () => {
  it('names the defaults that have no credentials', () => {
    const warn = vi.fn()
    warnUnconfiguredDefaults(DEFAULTS, { warn })
    expect(warn).toHaveBeenCalledOnce()
    expect(warn.mock.calls[0][0]).toEqual({ missing: ['openstreetmap'] })
  })

  it('is quiet when all are configured, or none are set', () => {
    const warn = vi.fn()
    warnUnconfiguredDefaults(['google'], { warn })
    warnUnconfiguredDefaults([], { warn })
    expect(warn).not.toHaveBeenCalled()
  })
})

describe('the sign-in page of an app that says nothing', () => {
  const PLAIN = 'https://plain-app.example.com/client-metadata.json'
  const NONE = 'https://none-app.example.com/client-metadata.json'
  const GOOGLE_URL =
    'https://accounts.google.com/o/oauth2/v2/auth?client_id=google-id&state=s'
  const realFetch = globalThis.fetch
  const signInSocial = vi.fn(() =>
    Promise.resolve({
      headers: new Headers(),
      response: { url: GOOGLE_URL, redirect: false },
    }),
  )
  let app: LoginPageApp
  let n = 0

  beforeEach(async () => {
    vi.stubEnv('PDS_INTERNAL_URL', 'http://core.test:3000')
    vi.stubEnv('EPDS_INTERNAL_SECRET', 'test-secret')
    // pds-core is not running here; answer its lookups at once.
    vi.stubGlobal(
      'fetch',
      (input: Parameters<typeof fetch>[0], init?: RequestInit) => {
        const url = input instanceof Request ? input.url : String(input)
        return url.startsWith('http://core.test:3000/')
          ? Promise.resolve(Response.json({ found: true }))
          : realFetch(input, init)
      },
    )
    app = await startLoginPageApp('default-social', {
      api: { signInSocial },
    } as unknown as LoginPageAuth)
    _seedClientMetadataCacheForTest(PLAIN, { client_name: 'Plain App' })
    _seedClientMetadataCacheForTest(NONE, {
      client_name: 'None App',
      epds_social_providers: [],
    })
  })

  afterEach(async () => {
    vi.clearAllMocks()
    vi.unstubAllGlobals()
    vi.unstubAllEnvs()
    await app.close()
  })

  function authorize(clientId: string, extra: Record<string, string> = {}) {
    const query = new URLSearchParams({
      request_uri: `urn:ietf:params:oauth:request_uri:default-${++n}`,
      client_id: clientId,
      ...extra,
    })
    return realFetch(`${app.baseUrl}/oauth/authorize?${query}`, {
      redirect: 'manual',
    })
  }

  it('has the default buttons', async () => {
    app.ctx.config.defaultSocialProviders = ['google', 'github']
    const html = await (await authorize(PLAIN)).text()

    expect(html).toContain('data-social-provider="google"')
    expect(html).toContain('data-social-provider="github"')
  })

  it('has none while the setting is unset, or when the app lists []', async () => {
    expect(await (await authorize(PLAIN)).text()).not.toContain(
      'data-social-provider="',
    )

    app.ctx.config.defaultSocialProviders = ['google', 'github']
    expect(await (await authorize(NONE)).text()).not.toContain(
      'data-social-provider="',
    )
  })

  it("starts a default provider from the app's own link, and only then", async () => {
    const start = { epds_social_provider: 'google' }

    const unset = await authorize(PLAIN, start)
    expect(unset.status).toBe(200)

    app.ctx.config.defaultSocialProviders = ['google']
    const set = await authorize(PLAIN, start)
    expect(set.status).toBe(302)
    expect(set.headers.get('location')).toBe(GOOGLE_URL)

    const refused = await authorize(NONE, start)
    expect(refused.status).toBe(200)
    expect(signInSocial).toHaveBeenCalledOnce()
  })
})
