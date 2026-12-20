/**
 * The two ends of "connect during sign-in" (lib/connect-intent.ts) with
 * better-auth stubbed: when a refused callback leaves a pending connect, and
 * what the connect step does with one. The end-to-end behaviour, against
 * a real better-auth, is in connect-during-sign-in.test.ts.
 */
import { describe, expect, it, vi } from 'vitest'
import {
  CONNECT_FAILED,
  CONNECT_RETURN_PARAM,
  recordRefusedSignIn,
  refusedConnectProvider,
  startPendingConnect,
} from '../lib/connect-intent.js'
import {
  CONNECT_ONLY_PROVIDERS,
  connectOnlyProvider,
} from '../lib/connect-only-providers.js'

const [OSM, GITHUB] = ['openstreetmap', 'github'].map((id) => {
  const provider = connectOnlyProvider(id)
  if (!provider) throw new Error(`no provider ${id}`)
  return provider
})
const ALL = CONNECT_ONLY_PROVIDERS

/** What better-auth throws for a redirect: an error carrying a Location. */
const redirect = (location: string) => ({
  statusCode: 302,
  headers: new Headers({ location }),
})
const REFUSED = redirect(
  '/auth/complete?epds_social_provider=github&error=signup_disabled',
)

describe('refusedConnectProvider', () => {
  it('names the provider whose callback was refused for lack of a connected account', () => {
    expect(refusedConnectProvider('github', REFUSED, ALL)).toBe(GITHUB)
  })

  it('reads a Location given as a plain header object too', () => {
    expect(
      refusedConnectProvider(
        'github',
        { headers: { Location: '/auth/complete?error=signup_disabled' } },
        ALL,
      ),
    ).toBe(GITHUB)
  })

  it.each([
    ['another error', redirect('/auth/complete?error=access_denied')],
    ['a success', redirect('/auth/complete')],
    ['a link failure', redirect('/auth/complete?epds_connect=failed&error=x')],
    ['no redirect', undefined],
    ['a non-redirect error', { statusCode: 400, headers: new Headers() }],
    ['an unparseable location', redirect('http://[bad')],
  ])('names nothing for %s', (_label, returned) => {
    expect(refusedConnectProvider('github', returned, ALL)).toBeNull()
  })

  it('names nothing for a provider that does not connect during sign-in', () => {
    expect(refusedConnectProvider(OSM.id, REFUSED, ALL)).toBeNull()
  })

  it('names nothing for a provider that is not configured, or not a connect-only one', () => {
    expect(refusedConnectProvider('github', REFUSED, [OSM])).toBeNull()
    for (const id of ['google', '', undefined, 'toString']) {
      expect(refusedConnectProvider(id, REFUSED, ALL)).toBeNull()
    }
  })
})

describe('recordRefusedSignIn', () => {
  const db = () => ({ setAuthFlowConnectProvider: vi.fn(() => true) })

  it('notes the provider on the flow', () => {
    const d = db()
    recordRefusedSignIn({
      db: d,
      flowId: 'flow-1',
      providerId: 'github',
      returned: REFUSED,
      configured: ALL,
    })
    expect(d.setAuthFlowConnectProvider).toHaveBeenCalledWith(
      'flow-1',
      'github',
    )
  })

  it.each([null, undefined, ''])(
    'writes nothing without a flow (%j)',
    (flowId) => {
      const d = db()
      recordRefusedSignIn({
        db: d,
        flowId,
        providerId: 'github',
        returned: REFUSED,
        configured: ALL,
      })
      expect(d.setAuthFlowConnectProvider).not.toHaveBeenCalled()
    },
  )

  it('never throws, even when the write does', () => {
    const d = {
      setAuthFlowConnectProvider: vi.fn(() => {
        throw new Error('disk full')
      }),
    }
    expect(() => {
      recordRefusedSignIn({
        db: d,
        flowId: 'flow-1',
        providerId: 'github',
        returned: REFUSED,
        configured: ALL,
      })
    }).not.toThrow()
  })
})

describe('startPendingConnect', () => {
  const GITHUB_URL = 'https://github.com/login/oauth/authorize?state=s'

  function makeAuth(accounts: unknown = []) {
    return {
      api: {
        listUserAccounts: vi.fn(() => Promise.resolve(accounts)),
        linkSocialAccount: vi.fn(() =>
          Promise.resolve({
            headers: new Headers([
              ['set-cookie', 'better-auth.state=st; Path=/'],
            ]),
            response: { url: GITHUB_URL },
          }),
        ),
      },
    }
  }

  const start = (
    auth: ReturnType<typeof makeAuth>,
    pending: string | null = 'github',
    configured = ALL,
  ) =>
    startPendingConnect({
      auth,
      db: { claimAuthFlowConnectProvider: vi.fn(() => pending) },
      flowId: 'flow-1',
      headers: new Headers({ cookie: 'session=1' }),
      configured,
    })

  it('starts the link for the session user and returns the GitHub URL and cookies', async () => {
    const auth = makeAuth()
    expect(await start(auth)).toEqual({
      url: GITHUB_URL,
      cookies: ['better-auth.state=st; Path=/'],
    })
    expect(auth.api.linkSocialAccount).toHaveBeenCalledWith({
      body: {
        provider: 'github',
        callbackURL: '/auth/complete',
        errorCallbackURL: `/auth/complete?${CONNECT_RETURN_PARAM}=${CONNECT_FAILED}`,
        disableRedirect: true,
      },
      headers: expect.any(Headers),
      returnHeaders: true,
    })
  })

  it('does nothing when no connect is pending', async () => {
    const auth = makeAuth()
    expect(await start(auth, null)).toBeNull()
    expect(auth.api.listUserAccounts).not.toHaveBeenCalled()
    expect(auth.api.linkSocialAccount).not.toHaveBeenCalled()
  })

  it.each([
    ['a provider that does not connect during sign-in', 'openstreetmap', ALL],
    ['a provider that is no longer configured', 'github', [OSM]],
    ['an unknown provider', 'facebook', ALL],
  ])('drops a connect for %s', async (_label, pending, configured) => {
    const auth = makeAuth()
    expect(await start(auth, pending, configured)).toBeNull()
    expect(auth.api.linkSocialAccount).not.toHaveBeenCalled()
  })

  it('drops it when the account already has a connection to the provider', async () => {
    const auth = makeAuth([
      { providerId: 'google', accountId: 'g' },
      { providerId: 'github', accountId: '1' },
    ])
    expect(await start(auth)).toBeNull()
    expect(auth.api.linkSocialAccount).not.toHaveBeenCalled()
  })

  it('goes ahead when the account has only other providers', async () => {
    const auth = makeAuth([{ providerId: 'google', accountId: 'g' }])
    expect(await start(auth)).not.toBeNull()
  })

  it.each([
    ['an unreadable account list', () => Promise.resolve('nope')],
    ['a failing account list', () => Promise.reject(new Error('down'))],
  ])('drops it for %s, rather than guess', async (_label, impl) => {
    const auth = makeAuth()
    auth.api.listUserAccounts.mockImplementation(impl)
    expect(await start(auth)).toBeNull()
    expect(auth.api.linkSocialAccount).not.toHaveBeenCalled()
  })

  it.each([
    ['another host', 'https://evil.example/login/oauth/authorize'],
    ['an http URL', 'http://github.com/login/oauth/authorize'],
    ['no URL', undefined],
  ])('does not send the browser to %s', async (_label, url) => {
    const auth = makeAuth()
    auth.api.linkSocialAccount.mockResolvedValueOnce({
      headers: new Headers(),
      response: { url } as { url: string },
    })
    expect(await start(auth)).toBeNull()
  })

  it('carries on without a connect when the link fails to start', async () => {
    const auth = makeAuth()
    auth.api.linkSocialAccount.mockRejectedValueOnce(new Error('boom'))
    expect(await start(auth)).toBeNull()
  })
})
