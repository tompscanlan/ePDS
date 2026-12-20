/**
 * The connect-only provider sections of account settings with GitHub
 * configured, through the real router on an ephemeral Express server with
 * better-auth's API mocked: one section per configured provider, Connect
 * hands the browser to GitHub with better-auth's state cookie, Disconnect
 * unlinks only GitHub's account row, and a provider that is not a
 * configured connect-only one cannot be connected or disconnected.
 */
import type { AddressInfo } from 'node:net'
import cookieParser from 'cookie-parser'
import express from 'express'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { genericOAuthProviders, socialProviders } from '../better-auth.js'
import type { AuthServiceContext } from '../context.js'
import { csrfProtection } from '../middleware/csrf.js'
import { createAccountSettingsRouter } from '../routes/account-settings.js'

vi.mock('../lib/get-did-by-email.js', () => ({
  getDidByEmail: vi.fn(() => Promise.resolve(null)),
}))

const ctx = {
  config: {
    pdsPublicUrl: 'https://pds.example',
    pdsHostname: 'pds.example',
    handleDomain: 'pds.example',
  },
} as unknown as AuthServiceContext

const GITHUB_URL = 'https://github.com/login/oauth/authorize?state=s'
const CSRF = 'a'.repeat(64)

function makeAuth(accounts: unknown[] = []) {
  return {
    api: {
      getSession: vi.fn(() =>
        Promise.resolve({
          user: { id: 'u1', email: 'alice@example.com', emailVerified: true },
          session: { token: 'session-token' },
        }),
      ),
      listSessions: vi.fn(() => Promise.resolve([])),
      listUserAccounts: vi.fn(() => Promise.resolve(accounts)),
      linkSocialAccount: vi.fn(() =>
        Promise.resolve({
          headers: new Headers([
            ['set-cookie', 'better-auth.state=st; Path=/; HttpOnly'],
          ]),
          response: { url: GITHUB_URL, redirect: false },
        }),
      ),
      unlinkAccount: vi.fn(() => Promise.resolve({ status: true })),
    },
  }
}

const LINKED = [
  { id: 'row-g', providerId: 'google', accountId: 'g' },
  { id: 'row-o', providerId: 'openstreetmap', accountId: 'host:77' },
  { id: 'row-1', providerId: 'github', accountId: '583231' },
]

let close: (() => Promise<void>) | undefined

beforeEach(() => {
  socialProviders.github = { clientId: 'gh-id', clientSecret: 'gh-secret' }
})

afterEach(async () => {
  await close?.()
  close = undefined
  delete socialProviders.github
  delete genericOAuthProviders.openstreetmap
})

async function request(
  auth: ReturnType<typeof makeAuth>,
  path: string,
  method: 'GET' | 'POST' = 'GET',
): Promise<globalThis.Response> {
  const app = express()
  app.disable('x-powered-by')
  app.use(cookieParser())
  app.use(express.urlencoded({ extended: false }))
  app.use(csrfProtection())
  app.use(createAccountSettingsRouter(ctx, auth))
  const server = app.listen(0)
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject)
    server.once('listening', () => {
      resolve()
    })
  })
  server.unref()
  close = () =>
    new Promise<void>((resolve) => {
      server.close(() => {
        resolve()
      })
    })
  const port = (server.address() as AddressInfo).port
  return fetch(`http://127.0.0.1:${port}${path}`, {
    method,
    redirect: 'manual',
    headers: { cookie: `epds_csrf=${CSRF}`, 'x-csrf-token': CSRF },
  })
}

describe('GET /account connect-only sections', () => {
  it('has no GitHub section unless GitHub is configured', async () => {
    delete socialProviders.github
    const html = await (await request(makeAuth(), '/account')).text()
    expect(html).not.toContain('<h2>GitHub</h2>')
    expect(html).not.toContain('/account/github/connect')
  })

  it('offers Connect GitHub when no GitHub account is linked', async () => {
    const html = await (await request(makeAuth(), '/account')).text()
    expect(html).toContain('<h2>GitHub</h2>')
    expect(html).toContain('action="/account/github/connect"')
    expect(html).toContain('Connect GitHub')
    expect(html).not.toContain('Disconnect')
  })

  it('shows the linked GitHub id and offers Disconnect, from GitHub’s row only', async () => {
    const html = await (await request(makeAuth(LINKED), '/account')).text()
    expect(html).toContain('Connected as GitHub user <code>583231</code>')
    expect(html).toContain('action="/account/github/disconnect"')
    expect(html).not.toContain('Connected as GitHub user <code>77</code>')
  })

  it('shows one section per configured provider', async () => {
    genericOAuthProviders.openstreetmap = {
      providerId: 'openstreetmap',
      clientId: 'osm-id',
    }
    const html = await (await request(makeAuth(), '/account')).text()
    expect(html).toContain('<h2>OpenStreetMap</h2>')
    expect(html).toContain('<h2>GitHub</h2>')
    expect(html.indexOf('<h2>OpenStreetMap</h2>')).toBeLessThan(
      html.indexOf('<h2>GitHub</h2>'),
    )
  })

  it('shows a fixed notice for a known ?github= and reflects nothing else', async () => {
    const ok = await (
      await request(makeAuth(), '/account?github=connected')
    ).text()
    expect(ok).toContain('<p class="success">GitHub connected.</p>')
    const junk = await (
      await request(makeAuth(), '/account?github=%3Cscript%3Ex%3C/script%3E')
    ).text()
    expect(junk).not.toContain('<script>x')
    expect(junk).not.toContain('class="success"')
    // Another provider's notice key says nothing about GitHub.
    const other = await (
      await request(makeAuth(), '/account?osm=connected')
    ).text()
    expect(other).not.toContain('class="success"')
  })
})

describe('POST /account/github/connect', () => {
  it('starts a link and sends the browser to GitHub with the state cookie', async () => {
    const auth = makeAuth()
    const res = await request(auth, '/account/github/connect', 'POST')
    expect(res.status).toBe(303)
    expect(res.headers.get('location')).toBe(GITHUB_URL)
    expect(res.headers.getSetCookie().join('\n')).toContain(
      'better-auth.state=st',
    )
    expect(auth.api.linkSocialAccount).toHaveBeenCalledWith(
      expect.objectContaining({
        body: {
          provider: 'github',
          callbackURL: '/account?github=connected',
          errorCallbackURL: '/account?github=connect_failed',
          disableRedirect: true,
        },
        returnHeaders: true,
      }),
    )
  })

  it('refuses to follow a URL that is not on github.com', async () => {
    const auth = makeAuth()
    auth.api.linkSocialAccount.mockResolvedValueOnce({
      headers: new Headers(),
      response: { url: 'https://evil.example/login/oauth/authorize' },
    } as never)
    const res = await request(auth, '/account/github/connect', 'POST')
    expect(res.headers.get('location')).toBe('/account?github=connect_failed')
  })

  it('does nothing when GitHub is not configured', async () => {
    delete socialProviders.github
    const auth = makeAuth()
    const res = await request(auth, '/account/github/connect', 'POST')
    expect(res.headers.get('location')).toBe('/account')
    expect(auth.api.linkSocialAccount).not.toHaveBeenCalled()
  })

  it.each(['google', 'facebook', 'toString', '__proto__'])(
    'connects nothing for %s: only a configured connect-only provider can be',
    async (provider) => {
      const auth = makeAuth()
      const res = await request(auth, `/account/${provider}/connect`, 'POST')
      expect(res.headers.get('location')).toBe('/account')
      expect(auth.api.linkSocialAccount).not.toHaveBeenCalled()
    },
  )
})

describe('POST /account/github/disconnect', () => {
  it('unlinks GitHub’s account row and no other', async () => {
    const auth = makeAuth(LINKED)
    const res = await request(auth, '/account/github/disconnect', 'POST')
    expect(res.headers.get('location')).toBe('/account?github=disconnected')
    expect(auth.api.unlinkAccount).toHaveBeenCalledTimes(1)
    expect(auth.api.unlinkAccount).toHaveBeenCalledWith(
      expect.objectContaining({ body: { accountId: 'row-1' } }),
    )
  })

  it('does nothing when no GitHub identity is linked', async () => {
    const auth = makeAuth([LINKED[0], LINKED[1]])
    const res = await request(auth, '/account/github/disconnect', 'POST')
    expect(res.headers.get('location')).toBe('/account')
    expect(auth.api.unlinkAccount).not.toHaveBeenCalled()
  })

  it.each(['google', 'facebook'])(
    'unlinks nothing for %s',
    async (provider) => {
      const auth = makeAuth(LINKED)
      const res = await request(auth, `/account/${provider}/disconnect`, 'POST')
      expect(res.headers.get('location')).toBe('/account')
      expect(auth.api.unlinkAccount).not.toHaveBeenCalled()
    },
  )
})
