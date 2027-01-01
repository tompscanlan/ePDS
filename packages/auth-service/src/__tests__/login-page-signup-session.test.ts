/**
 * A client that asks for sign-up (prompt=create in its pushed request) gets
 * the email step even in a browser that already holds a device session.
 * Handing that request to pds-core ends on its stock sign-up form, which
 * asks for a handle and an invite code the person does not have. The email
 * step cannot make a duplicate: an email that has an account signs in to it.
 * Ordinary sign-in still reuses the device session.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import {
  startLoginPageApp,
  type LoginPageApp,
} from './__helpers__/login-page-app.js'

const REQUEST_URI = 'urn:ietf:params:oauth:request_uri:signup-session'
const CLIENT_ID = 'https://signup-app.example.com'
const PDS_INTERNAL = 'http://core.test:3000'
const DEVICE_SESSION = { cookie: 'dev-id=dev-1; ses-id=ses-1' }
const testFetch = globalThis.fetch

describe('GET /oauth/authorize for a sign-up in a signed-in browser', () => {
  let app: LoginPageApp
  let parPrompt: string | null
  let lookupFails: boolean

  beforeEach(async () => {
    vi.stubEnv('PDS_INTERNAL_URL', PDS_INTERNAL)
    vi.stubEnv('EPDS_INTERNAL_SECRET', 'test-secret')
    parPrompt = null
    lookupFails = false
    // pds-core is not running here: answer its request lookup at once.
    vi.stubGlobal(
      'fetch',
      (input: Parameters<typeof fetch>[0], init?: RequestInit) => {
        const url = input instanceof Request ? input.url : String(input)
        if (!url.startsWith(PDS_INTERNAL)) return testFetch(input, init)
        if (lookupFails) return Promise.reject(new Error('pds-core is down'))
        return Promise.resolve(
          Response.json({
            found: true,
            login_hint: null,
            state: null,
            client_id: CLIENT_ID,
            issuer: null,
            prompt: parPrompt,
          }),
        )
      },
    )
    app = await startLoginPageApp('signup-session')
  })

  afterEach(async () => {
    vi.unstubAllGlobals()
    vi.unstubAllEnvs()
    await app.close()
  })

  async function authorize(
    extra: Record<string, string> = {},
    headers: Record<string, string> = DEVICE_SESSION,
  ): Promise<{ status: number; html: string; location: string | null }> {
    const params = new URLSearchParams({
      request_uri: REQUEST_URI,
      client_id: CLIENT_ID,
      ...extra,
    })
    const res = await testFetch(`${app.baseUrl}/oauth/authorize?${params}`, {
      headers,
      redirect: 'manual',
    })
    return {
      status: res.status,
      html: await res.text(),
      location: res.headers.get('location'),
    }
  }

  it('shows the email step, not pds-core, when the client asked for sign-up', async () => {
    parPrompt = 'create'

    const { status, html, location } = await authorize()

    expect(status).toBe(200)
    expect(location).toBeNull()
    expect(html).toContain('<h1 id="heading">Create your account</h1>')
    expect(html).toContain('Already have one? Use its email to sign in.')
    expect(html).toContain('id="email"')
  })

  it('does the same when create is one of several prompt values', async () => {
    parPrompt = 'create consent'

    const { status, html } = await authorize()

    expect(status).toBe(200)
    expect(html).toContain('<h1 id="heading">Create your account</h1>')
  })

  it('shows the email step for a link back that carries only the request', async () => {
    // Account Recovery's "Back to sign in" has no client_id in its address.
    parPrompt = 'create'

    const res = await testFetch(
      `${app.baseUrl}/oauth/authorize?${new URLSearchParams({
        request_uri: REQUEST_URI,
      })}`,
      { headers: DEVICE_SESSION, redirect: 'manual' },
    )

    expect(res.status).toBe(200)
    expect(await res.text()).toContain('Create your account')
  })

  it('shows the email step when only half of the device cookies is left', async () => {
    parPrompt = 'create'

    const { status, html } = await authorize({}, { cookie: 'dev-id=dev-1' })

    expect(status).toBe(200)
    expect(html).toContain('<h1 id="heading">Create your account</h1>')
  })

  it('still hands an ordinary sign-in to pds-core', async () => {
    const { status, location } = await authorize()

    expect(status).toBe(302)
    expect(location).toContain('https://test.local/oauth/authorize')
  })

  it('still hands a sign-in with other prompt values to pds-core', async () => {
    parPrompt = 'consent'

    const { status, location } = await authorize()

    expect(status).toBe(302)
    expect(location).toContain('https://test.local/oauth/authorize')
  })

  it('does not take a create in the address for the client asking', async () => {
    // Only the pushed request counts: anyone can add ?prompt=create.
    const { status, location } = await authorize({ prompt: 'create' })

    expect(status).toBe(302)
    expect(location).toContain('https://test.local/oauth/authorize')
  })

  it('reuses the session as before when pds-core cannot be asked', async () => {
    lookupFails = true

    const { status } = await authorize()

    expect(status).toBe(302)
  })

  it('shows the email step to a browser with no device session, as before', async () => {
    parPrompt = 'create'

    const { status, html } = await authorize({}, {})

    expect(status).toBe(200)
    expect(html).toContain('<h1 id="heading">Create your account</h1>')
  })
})
