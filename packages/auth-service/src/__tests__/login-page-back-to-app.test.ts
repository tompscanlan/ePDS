/**
 * The quiet "Back to <app>" link under the sign-in form: a plain link to the
 * app the person came from (client_uri, else the client's origin), named from
 * client_name, on both the email step and the code step. No link when the
 * client is unknown. It is not a cancel: the app gets no access_denied
 * redirect (as with the "Return to <app>" button on the expired-request page).
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { _seedClientMetadataCacheForTest } from '@certified-app/shared'
import { renderBackToAppLink } from '../lib/back-to-app.js'
import {
  startLoginPageApp,
  type LoginPageApp,
} from './__helpers__/login-page-app.js'

const NAMED = 'https://named-app.example.com'
const NAMELESS = 'https://nameless-app.example.com'
const UNSAFE = 'https://unsafe-app.example.com'
const REQUEST_URI = 'urn:ietf:params:oauth:request_uri:back-to-app'
const testFetch = globalThis.fetch

describe('the Back to <app> link on the sign-in page', () => {
  let app: LoginPageApp

  beforeEach(async () => {
    // pds-core is not running here: answer its request lookup at once
    // rather than let each page wait out the fetch timeout.
    vi.stubEnv('PDS_INTERNAL_URL', 'http://core.test:3000')
    vi.stubEnv('EPDS_INTERNAL_SECRET', 'test-secret')
    const realFetch = testFetch
    vi.stubGlobal(
      'fetch',
      (input: Parameters<typeof fetch>[0], init?: RequestInit) => {
        const url = input instanceof Request ? input.url : String(input)
        return url.startsWith('http://core.test:3000/')
          ? Promise.resolve(Response.json({}))
          : realFetch(input, init)
      },
    )
    app = await startLoginPageApp('back-to-app')
    _seedClientMetadataCacheForTest(NAMED, {
      client_name: 'Named App',
      client_uri: 'https://named-app.example.com/home',
      redirect_uris: ['https://named-app.example.com/callback'],
    })
    _seedClientMetadataCacheForTest(NAMELESS, {
      redirect_uris: ['https://nameless-app.example.com/callback'],
    })
    _seedClientMetadataCacheForTest(UNSAFE, {
      client_name: 'Unsafe App',
      client_uri: 'javascript:alert(1)',
      redirect_uris: ['https://unsafe-app.example.com/callback'],
    })
  })

  afterEach(async () => {
    vi.unstubAllGlobals()
    vi.unstubAllEnvs()
    await app.close()
  })

  async function signInPage(
    query: Record<string, string>,
  ): Promise<{ status: number; html: string; location: string | null }> {
    const params = new URLSearchParams({ request_uri: REQUEST_URI, ...query })
    const res = await testFetch(`${app.baseUrl}/oauth/authorize?${params}`, {
      redirect: 'manual',
    })
    return {
      status: res.status,
      html: await res.text(),
      location: res.headers.get('location'),
    }
  }

  it('links to the client_uri, named from client_name, under the form', async () => {
    const { status, html } = await signInPage({ client_id: NAMED })

    expect(status).toBe(200)
    expect(html).toMatch(
      /<a href="https:\/\/named-app\.example\.com\/home" class="back-to-app" id="back-to-app">Back to Named App<\/a>/,
    )
    expect(html.indexOf('id="form-send-otp"')).toBeLessThan(
      html.indexOf('id="back-to-app"'),
    )
  })

  it('is a plain link: no script, no request to cancel', async () => {
    const { html } = await signInPage({ client_id: NAMED })

    expect(/<a [^>]*id="back-to-app"[^>]*>/.exec(html)?.[0]).toBe(
      '<a href="https://named-app.example.com/home" class="back-to-app" id="back-to-app">',
    )
  })

  it('shows on the code step too, outside both steps', async () => {
    const { html } = await signInPage({
      client_id: NAMED,
      login_hint: 'person@example.com',
    })

    expect(html).toContain('id="step-otp" class="step-otp active"')
    const link = html.indexOf('id="back-to-app"')
    expect(link).toBeGreaterThan(html.indexOf('id="recovery-link"'))
    // After step-otp has closed, so neither step hides it.
    expect(html.slice(html.indexOf('id="recovery-link"'), link)).toContain(
      '</div>',
    )
  })

  it('falls back to the client origin, and to "the app" with no client_name', async () => {
    const { html } = await signInPage({ client_id: NAMELESS })

    expect(html).toMatch(
      /<a href="https:\/\/nameless-app\.example\.com\/" class="back-to-app" id="back-to-app">Back to the app<\/a>/,
    )
  })

  it('uses the client origin when client_uri is not a web address', async () => {
    const { html } = await signInPage({ client_id: UNSAFE })

    expect(html).toContain('href="https://unsafe-app.example.com/"')
    expect(html).not.toContain('javascript:')
  })

  it('has no link when the request names no client', async () => {
    const { status, html } = await signInPage({})

    expect(status).toBe(200)
    expect(html).not.toContain('back-to-app')
  })

  it('has no link for a client_id that is not an address', async () => {
    const { html } = await signInPage({ client_id: 'not-a-url' })

    expect(html).not.toContain('back-to-app')
  })
})

describe('renderBackToAppLink', () => {
  it('renders nothing without a link', () => {
    expect(renderBackToAppLink(null)).toBe('')
    expect(renderBackToAppLink(undefined)).toBe('')
  })

  it('escapes the name and the address', () => {
    const html = renderBackToAppLink({
      href: 'https://app.example/?a=1&b="2"',
      label: 'Back to <b>App</b>',
    })

    expect(html).not.toContain('<b>')
    expect(html).toContain('Back to &lt;b&gt;App&lt;/b&gt;')
    expect(html).toContain('a=1&amp;b=&quot;2&quot;')
  })
})
