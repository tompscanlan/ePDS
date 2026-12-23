/**
 * The operator's line on the handle page (EPDS_NEW_ACCOUNT_NOTE) for people
 * who already have an account and signed in with another email, with its "Use
 * a different email" link back to the email step of the same sign-in. With
 * the setting unset the page has neither.
 */
import cookieParser from 'cookie-parser'
import express from 'express'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { _seedClientMetadataCacheForTest } from '@certified-app/shared'
import type { AuthServiceContext } from '../context.js'
import {
  createChooseHandleRouter,
  newAccountNote,
  renderChooseHandlePage,
} from '../routes/choose-handle.js'
import { listenOnLoopback } from './__helpers__/listen.js'
import {
  startLoginPageApp,
  type LoginPageApp,
} from './__helpers__/login-page-app.js'

const mocks = vi.hoisted(() => ({
  getDidByEmail: vi.fn(() => Promise.resolve(null)),
  pingParRequest: vi.fn(() => Promise.resolve({ ok: true })),
}))
vi.mock('../lib/get-did-by-email.js', () => ({
  getDidByEmail: mocks.getDidByEmail,
}))
vi.mock('../lib/ping-par-request.js', () => ({
  pingParRequest: mocks.pingParRequest,
}))

const NOTE = 'Already have an Acme account? Go back & use its email.'
const NOTE_HTML = 'Already have an Acme account? Go back &amp; use its email.'
const REQUEST_URI = 'urn:ietf:params:oauth:request_uri:req-note'
const CLIENT_ID = 'https://note-app.example.com/client-metadata.json'
const testFetch = globalThis.fetch

/** The href of the page's "Use a different email" link, or null. */
function differentEmailHref(html: string): string | null {
  const m = /<a href="([^"]*)" id="different-email">([^<]*)<\/a>/.exec(html)
  if (!m) return null
  expect(m[2]).toBe('Use a different email')
  return m[1].replaceAll('&amp;', '&')
}

beforeEach(() => {
  vi.stubEnv('PDS_INTERNAL_URL', 'http://core.test:3000')
  vi.stubEnv('EPDS_INTERNAL_SECRET', 'test-secret')
  _seedClientMetadataCacheForTest(CLIENT_ID, { client_name: 'Note App' })
})

afterEach(() => {
  vi.unstubAllGlobals()
  vi.unstubAllEnvs()
})

async function withHandlePage(
  config: Partial<AuthServiceContext['config']>,
  run: (baseUrl: string) => Promise<void>,
): Promise<void> {
  const ctx = {
    config: {
      pdsPublicUrl: 'https://pds.example',
      handleDomain: 'pds.example',
      epdsCallbackSecret: 'test-callback-secret',
      trustedClients: [],
      ...config,
    },
    db: {
      getAuthFlow: () => ({
        flowId: 'flow-1',
        requestUri: REQUEST_URI,
        clientId: CLIENT_ID,
        handleMode: 'picker',
      }),
    },
  } as unknown as AuthServiceContext
  const auth = {
    api: {
      getSession: () =>
        Promise.resolve({
          user: { email: 'new@example.com', emailVerified: true },
        }),
    },
  }
  const app = express()
  app.disable('x-powered-by')
  app.use(cookieParser())
  app.use(express.urlencoded({ extended: false }))
  app.use(createChooseHandleRouter(ctx, auth))
  const server = await listenOnLoopback(app)
  try {
    await run(server.baseUrl)
  } finally {
    await server.close()
  }
}

const COOKIE = { cookie: 'epds_auth_flow=flow-1' }

describe('the operator note on the handle page', () => {
  it('is shown above the form, escaped, with the way back', async () => {
    await withHandlePage({ newAccountNote: NOTE }, async (baseUrl) => {
      const res = await testFetch(`${baseUrl}/auth/choose-handle`, {
        headers: COOKIE,
      })
      const html = await res.text()

      expect(res.status).toBe(200)
      expect(html).toContain(`<p>${NOTE_HTML}</p>`)
      expect(html.indexOf(NOTE_HTML)).toBeLessThan(
        html.indexOf('id="handle-form"'),
      )
      const href = differentEmailHref(html)
      expect(href).not.toBeNull()
      const url = new URL(href ?? '', 'https://auth.example')
      expect(url.pathname).toBe('/oauth/authorize')
      expect(Object.fromEntries(url.searchParams)).toEqual({
        request_uri: REQUEST_URI,
        client_id: CLIENT_ID,
        prompt: 'login',
        epds_skip_par_hint: '1',
        epds_entry: 'another-account',
      })
    })
  })

  it('stays when the page comes back with an error', async () => {
    await withHandlePage({ newAccountNote: NOTE }, async (baseUrl) => {
      const res = await testFetch(`${baseUrl}/auth/choose-handle`, {
        method: 'POST',
        headers: {
          ...COOKIE,
          'content-type': 'application/x-www-form-urlencoded',
        },
        body: 'handle=no',
      })
      const html = await res.text()

      expect(html).toContain('Invalid handle format')
      expect(html).toContain(NOTE_HTML)
      expect(differentEmailHref(html)).not.toBeNull()
    })
  })

  it('is absent, link and styles too, when the operator set none', async () => {
    await withHandlePage({}, async (baseUrl) => {
      const res = await testFetch(`${baseUrl}/auth/choose-handle`, {
        headers: COOKIE,
      })
      const html = await res.text()

      expect(html).toContain('Choose your handle')
      expect(html).not.toContain('new-account-note')
      expect(differentEmailHref(html)).toBeNull()
    })
  })

  it('leaves the page exactly as it was without a note', () => {
    const before = renderChooseHandlePage('pds.example', undefined, 't')
    expect(
      renderChooseHandlePage(
        'pds.example',
        undefined,
        't',
        undefined,
        undefined,
        undefined,
        undefined,
        newAccountNote(undefined, { requestUri: 'urn:x', clientId: null }),
      ),
    ).toBe(before)
  })

  it('leaves client_id out of the link when the flow has none', () => {
    const note = newAccountNote(NOTE, {
      requestUri: REQUEST_URI,
      clientId: null,
    })
    expect(note?.backHref).not.toContain('client_id')
  })
})

describe('following "Use a different email"', () => {
  let app: LoginPageApp

  beforeEach(async () => {
    // pds-core is not running here; answer its lookups at once.
    vi.stubGlobal(
      'fetch',
      (input: Parameters<typeof fetch>[0], init?: RequestInit) => {
        const url = input instanceof Request ? input.url : String(input)
        return url.startsWith('http://core.test:3000/')
          ? Promise.resolve(
              Response.json({ found: true, login_hint: 'old@example.com' }),
            )
          : testFetch(input, init)
      },
    )
    app = await startLoginPageApp('choose-handle-note')
  })

  afterEach(async () => {
    await app.close()
  })

  it('opens the empty email step of the same sign-in', async () => {
    // The app suggested an address, so the first visit opens at the code step.
    const first = await testFetch(
      `${app.baseUrl}/oauth/authorize?${new URLSearchParams({
        request_uri: REQUEST_URI,
        client_id: CLIENT_ID,
      })}`,
    )
    expect(await first.text()).toContain('old@example.com')
    const flow = app.ctx.db.getAuthFlowByRequestUri(REQUEST_URI)
    if (!flow) throw new Error('no flow was stored')

    const note = newAccountNote(NOTE, flow)
    const page = await testFetch(`${app.baseUrl}${note?.backHref ?? ''}`, {
      // Both device cookies: without prompt=login this visit would be handed
      // to pds-core's account chooser.
      headers: { cookie: 'dev-id=d; ses-id=s' },
      redirect: 'manual',
    })
    const html = await page.text()

    expect(page.status).toBe(200)
    expect(html).toContain('<h1 id="heading">Sign in with another account</h1>')
    expect(html).toMatch(/id="step-email" class="step-email\s*"/)
    expect(html).not.toContain('old@example.com')
    expect(app.ctx.db.getAuthFlowByRequestUri(REQUEST_URI)?.flowId).toBe(
      flow.flowId,
    )
  })
})
