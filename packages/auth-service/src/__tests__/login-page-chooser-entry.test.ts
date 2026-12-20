/**
 * The account chooser's links reach the email page marked with the
 * ePDS-private `epds_entry` parameter, so the page can say what the person
 * chose: "Sign up" opens the page in its sign-up mode ("Create your
 * account"), "Another account" titles it "Sign in with another account". The
 * parameter only changes wording: session reuse is still
 * decided by prompt=login, and a value the page does not know is ignored.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import {
  startLoginPageApp,
  type LoginPageApp,
} from './__helpers__/login-page-app.js'

const REQUEST_URI = 'urn:ietf:params:oauth:request_uri:chooser-entry'
const CLIENT_ID = 'https://entry-app.example.com'
const PDS_INTERNAL = 'http://core.test:3000'
const DEVICE_SESSION = { cookie: 'dev-id=dev-1; ses-id=ses-1' }
const testFetch = globalThis.fetch

describe('GET /oauth/authorize from the account chooser', () => {
  let app: LoginPageApp
  let parPrompt: string | null

  beforeEach(async () => {
    vi.stubEnv('PDS_INTERNAL_URL', PDS_INTERNAL)
    vi.stubEnv('EPDS_INTERNAL_SECRET', 'test-secret')
    parPrompt = null
    // pds-core is not running here: answer its request lookup at once.
    vi.stubGlobal(
      'fetch',
      (input: Parameters<typeof fetch>[0], init?: RequestInit) => {
        const url = input instanceof Request ? input.url : String(input)
        return url.startsWith(PDS_INTERNAL)
          ? Promise.resolve(
              Response.json({
                found: true,
                login_hint: null,
                state: null,
                client_id: CLIENT_ID,
                issuer: null,
                prompt: parPrompt,
              }),
            )
          : testFetch(input, init)
      },
    )
    app = await startLoginPageApp('chooser-entry')
  })

  afterEach(async () => {
    vi.unstubAllGlobals()
    vi.unstubAllEnvs()
    await app.close()
  })

  /** The chooser's rebind URL: prompt=login, the skip flag, plus `extra`. */
  async function authorize(
    extra: Record<string, string>,
    headers: Record<string, string> = {},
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
  const REBIND = { prompt: 'login', epds_skip_par_hint: '1' }

  it('titles the email page "Create your account" for the chooser Sign up', async () => {
    const { status, html } = await authorize(
      { ...REBIND, epds_entry: 'signup' },
      DEVICE_SESSION,
    )

    expect(status).toBe(200)
    expect(html).toContain('<h1 id="heading">Create your account</h1>')
    expect(html).toContain('Already have one? Use its email to sign in.')
    expect(html).toContain('id="email"')
  })

  it('titles the email page "Sign in with another account" for the chooser Another account', async () => {
    const { status, html } = await authorize(
      { ...REBIND, epds_entry: 'another-account' },
      DEVICE_SESSION,
    )

    expect(status).toBe(200)
    expect(html).toContain('<h1 id="heading">Sign in with another account</h1>')
    expect(html).not.toContain('Already have one?')
    expect(html).toContain('id="email"')
  })

  it('puts what the person clicked ahead of a client that asks for sign-up', async () => {
    parPrompt = 'create'

    const { html } = await authorize({
      ...REBIND,
      epds_entry: 'another-account',
    })

    expect(html).toContain('<h1 id="heading">Sign in with another account</h1>')
    expect(html).not.toContain('Already have one?')
  })

  it('does not weaken session reuse for Another account either', async () => {
    const { status, location } = await authorize(
      { epds_entry: 'another-account' },
      DEVICE_SESSION,
    )

    expect(status).toBe(302)
    expect(location).not.toContain(app.baseUrl)
  })

  it('keeps "Sign in" for every other entry', async () => {
    const { html } = await authorize(REBIND, DEVICE_SESSION)

    expect(html).toContain('<h1 id="heading">Sign in</h1>')
    expect(html).not.toContain('Already have one?')
  })

  it('ignores a value it does not know', async () => {
    for (const epds_entry of ['', 'admin', 'SIGNUP', 'signup,signup']) {
      const { status, html } = await authorize({ ...REBIND, epds_entry })

      expect(status).toBe(200)
      expect(html).toContain('<h1 id="heading">Sign in</h1>')
    }
  })

  it('still follows a client that asks for sign-up itself (prompt=create)', async () => {
    parPrompt = 'create'

    const { html } = await authorize(REBIND)

    expect(html).toContain('<h1 id="heading">Create your account</h1>')
  })

  it('does not weaken session reuse: the mark alone still hands a device session to pds-core', async () => {
    const { status, location } = await authorize(
      { epds_entry: 'signup' },
      DEVICE_SESSION,
    )

    expect(status).toBe(302)
    expect(location).toContain('/oauth/authorize')
    expect(location).not.toContain(app.baseUrl)
  })

  it('does not unlock anything for a browser with no device session either', async () => {
    const { status, html } = await authorize({ epds_entry: 'signup' })

    expect(status).toBe(200)
    expect(html).toContain('Create your account')
  })
})
