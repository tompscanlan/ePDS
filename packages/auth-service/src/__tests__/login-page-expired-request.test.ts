/**
 * GET /oauth/authorize when pds-core no longer holds the request (the PAR
 * request_uri expired after five minutes without a visit, or was used): the
 * person is told so plainly, with a button back to the app, instead of being
 * handed to pds-core's stock "invalid_request" page or shown an email step
 * whose code could never finish the sign-in. A lookup that failed, or an
 * older pds-core that does not say, changes nothing.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { _seedClientMetadataCacheForTest } from '@certified-app/shared'
import {
  startLoginPageApp,
  type LoginPageApp,
} from './__helpers__/login-page-app.js'

const REQUEST_URI = 'urn:ietf:params:oauth:request_uri:expired-request'
const CLIENT_ID = 'https://expired-app.example.com'
const PDS_INTERNAL = 'http://core.test:3000'
const DEVICE_SESSION = { cookie: 'dev-id=dev-1; ses-id=ses-1' }
const GONE = {
  found: false,
  login_hint: null,
  state: null,
  client_id: null,
  issuer: null,
  prompt: null,
}

describe('GET /oauth/authorize for a request pds-core no longer has', () => {
  let app: LoginPageApp
  let parResponse: () => Response
  const realFetch = globalThis.fetch

  beforeEach(async () => {
    vi.stubEnv('PDS_INTERNAL_URL', PDS_INTERNAL)
    vi.stubEnv('EPDS_INTERNAL_SECRET', 'test-secret')
    app = await startLoginPageApp('expired-request')
    _seedClientMetadataCacheForTest(CLIENT_ID, {
      client_name: 'Expired App',
      client_uri: 'https://expired-app.example.com/home',
      redirect_uris: ['https://expired-app.example.com/callback'],
    })
    app.ctx.db.createAuthFlow({
      flowId: 'flow-expired',
      requestUri: REQUEST_URI,
      clientId: CLIENT_ID,
      expiresAt: Date.now() + 60_000,
    })
    parResponse = () => Response.json(GONE)
    vi.stubGlobal(
      'fetch',
      (input: Parameters<typeof fetch>[0], init?: RequestInit) => {
        const url = input instanceof Request ? input.url : String(input)
        return url.startsWith(`${PDS_INTERNAL}/_internal/par-login-hint`)
          ? Promise.resolve(parResponse())
          : realFetch(input, init)
      },
    )
  })

  afterEach(async () => {
    vi.unstubAllGlobals()
    vi.unstubAllEnvs()
    await app.close()
  })

  /** Back to sign in: the request_uri alone, as the recovery pages link it. */
  function backToSignIn(
    headers: Record<string, string> = {},
  ): Promise<globalThis.Response> {
    return realFetch(
      `${app.baseUrl}/oauth/authorize?request_uri=${encodeURIComponent(REQUEST_URI)}`,
      { headers, redirect: 'manual' },
    )
  }

  it('says the request expired and offers the way back to the app', async () => {
    const res = await backToSignIn()
    const html = await res.text()

    expect(res.status).toBe(400)
    expect(res.headers.get('location')).toBeNull()
    expect(res.headers.get('cache-control')).toBe('no-store')
    expect(html).toContain('Sign-in request expired')
    expect(html).toContain('expired or can no longer be used')
    expect(html).toMatch(
      /<a class="start-over" href="https:\/\/expired-app\.example\.com\/home"[^>]*>Return to Expired App<\/a>/,
    )
    // Not the email step.
    expect(html).not.toContain('id="email"')
  })

  it('does the same for a browser with a device session, rather than handing it to pds-core', async () => {
    const res = await backToSignIn(DEVICE_SESSION)

    expect(res.status).toBe(400)
    expect(res.headers.get('location')).toBeNull()
    expect(await res.text()).toContain('Return to Expired App')
  })

  it('still explains it, without a button, when no client is known', async () => {
    const res = await realFetch(
      `${app.baseUrl}/oauth/authorize?request_uri=${encodeURIComponent('urn:ietf:params:oauth:request_uri:unknown')}`,
      { redirect: 'manual' },
    )
    const html = await res.text()

    expect(res.status).toBe(400)
    expect(html).toContain('expired or can no longer be used')
    expect(html).not.toContain('class="start-over"')
  })

  it.each([
    ['an older pds-core that does not say', () => Response.json({})],
    [
      'a request pds-core still has',
      () => Response.json({ ...GONE, found: true, client_id: CLIENT_ID }),
    ],
    ['a lookup that failed', () => new Response('nope', { status: 503 })],
  ])('goes on as before for %s', async (_label, response) => {
    parResponse = response

    const res = await backToSignIn()

    expect(res.status).toBe(200)
    expect(await res.text()).toContain('id="email"')
  })
})
