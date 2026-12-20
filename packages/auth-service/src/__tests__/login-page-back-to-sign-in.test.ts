/**
 * "Back to sign in" on the Account Recovery pages links to
 * /oauth/authorize?request_uri=<uri> with no client_id. A browser that holds
 * a device session is handed on to pds-core's /oauth/authorize, whose stock
 * code rejects a request without client_id and shows its own error page
 * ("Something went wrong ... invalid_request") with no way back to the app.
 * The hand-off therefore has to carry the client the request belongs to.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import {
  startLoginPageApp,
  type LoginPageApp,
} from './__helpers__/login-page-app.js'

const REQUEST_URI = 'urn:ietf:params:oauth:request_uri:back-to-sign-in'
const CLIENT_ID = 'https://app.example.com'
const PDS_INTERNAL = 'http://core.test:3000'
const DEVICE_SESSION = { cookie: 'dev-id=dev-1; ses-id=ses-1' }

describe('GET /oauth/authorize back from Account Recovery', () => {
  let app: LoginPageApp
  let parBody: object | null
  const realFetch = globalThis.fetch

  beforeEach(async () => {
    vi.stubEnv('PDS_INTERNAL_URL', PDS_INTERNAL)
    vi.stubEnv('EPDS_INTERNAL_SECRET', 'test-secret')
    app = await startLoginPageApp('back-to-sign-in')
    parBody = null
    // Only pds-core's lookup is intercepted; the test server is reached
    // through the same global fetch.
    vi.stubGlobal(
      'fetch',
      (input: Parameters<typeof fetch>[0], init?: RequestInit) => {
        const url = input instanceof Request ? input.url : String(input)
        if (!url.startsWith(`${PDS_INTERNAL}/_internal/par-login-hint`)) {
          return realFetch(input, init)
        }
        return parBody === null
          ? Promise.reject(new Error('pds-core unreachable'))
          : Promise.resolve(Response.json(parBody))
      },
    )
  })

  afterEach(async () => {
    vi.unstubAllGlobals()
    vi.unstubAllEnvs()
    await app.close()
  })

  /** The link Account Recovery's "Back to sign in" button uses. */
  function backToSignIn(
    headers: Record<string, string> = {},
    extra = '',
  ): Promise<globalThis.Response> {
    return realFetch(
      `${app.baseUrl}/oauth/authorize?request_uri=${encodeURIComponent(REQUEST_URI)}${extra}`,
      { headers, redirect: 'manual' },
    )
  }

  function seedFlow(clientId: string | null): void {
    app.ctx.db.createAuthFlow({
      flowId: 'flow-back',
      requestUri: REQUEST_URI,
      clientId,
      expiresAt: Date.now() + 60_000,
    })
  }

  it("hands a device session on to pds-core with the flow's client_id", async () => {
    seedFlow(CLIENT_ID)

    const res = await backToSignIn(DEVICE_SESSION)

    expect(res.status).toBe(302)
    const target = new URL(res.headers.get('location') ?? '')
    expect(target.origin).toBe('https://test.local')
    expect(target.pathname).toBe('/oauth/authorize')
    expect(target.searchParams.get('request_uri')).toBe(REQUEST_URI)
    expect(target.searchParams.get('client_id')).toBe(CLIENT_ID)
  })

  it("takes the client_id from the stored request when the flow's row is gone", async () => {
    parBody = {
      login_hint: null,
      state: null,
      client_id: CLIENT_ID,
      issuer: 'https://test.local',
      prompt: null,
    }

    const res = await backToSignIn(DEVICE_SESSION)

    expect(res.status).toBe(302)
    const target = new URL(res.headers.get('location') ?? '')
    expect(target.searchParams.get('client_id')).toBe(CLIENT_ID)
  })

  it('leaves a client_id the caller sent as it was', async () => {
    seedFlow(CLIENT_ID)

    const res = await backToSignIn(
      DEVICE_SESSION,
      `&client_id=${encodeURIComponent('https://other.example.com')}`,
    )

    const target = new URL(res.headers.get('location') ?? '')
    expect(target.searchParams.get('client_id')).toBe(
      'https://other.example.com',
    )
  })

  it('still shows the sign-in page to a browser with no device session', async () => {
    seedFlow(CLIENT_ID)

    const res = await backToSignIn()

    expect(res.status).toBe(200)
    expect(await res.text()).toContain('Test App')
  })
})
