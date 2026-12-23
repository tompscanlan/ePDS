/**
 * Google and GitHub on the code step, for someone who gave their handle at
 * the app, end to end: the real login page router and its real page script,
 * the production better-auth instance, the real /auth/complete router and a
 * real EpdsDb. Only the two providers' servers and pds-core are stubbed.
 *
 * The account is known from the handle, so a social sign-in from here must
 * land on that account or say it does not match. It must never sign in to
 * another account, nor lead to the page that makes a new one.
 */
import cookieParser from 'cookie-parser'
import express from 'express'
import { getMigrations } from 'better-auth/db/migration'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import {
  EpdsDb,
  _seedClientMetadataCacheForTest,
  type HandleMode,
} from '@certified-app/shared'
import { createBetterAuth } from '../better-auth.js'
import type { AuthServiceContext } from '../context.js'
import type { EmailSender } from '../email/sender.js'
import { csrfProtection } from '../middleware/csrf.js'
import { createCompleteRouter } from '../routes/complete.js'
import { createLoginPageRouter, renderLoginPage } from '../routes/login-page.js'
import {
  GITHUB_TEST_ENV,
  setGithubUser,
  stubGithub,
} from './__helpers__/github-sign-in.js'
import { stubGoogleToken } from './__helpers__/google-sign-in.js'
import { listenOnLoopback, type TestServer } from './__helpers__/listen.js'
import {
  LOGIN_PAGE_OPTIONS,
  jsonResponse,
  runPageScript,
  type PageScriptHandles,
} from './__helpers__/login-page-script.js'

const mocks = vi.hoisted(() => ({
  getDidByEmail: vi.fn<(email: string) => Promise<string | null>>(),
  resolveRecoveryEmail:
    vi.fn<(email: string) => Promise<{ did: string; email: string } | null>>(),
}))
vi.mock('../lib/get-did-by-email.js', () => ({
  getDidByEmail: mocks.getDidByEmail,
}))
vi.mock('../lib/ping-par-request.js', () => ({
  pingParRequest: vi.fn(() => Promise.resolve({ ok: true })),
}))
vi.mock('../lib/resolve-recovery-email.js', () => ({
  resolveRecoveryEmail: mocks.resolveRecoveryEmail,
}))

const ALICE = 'alice@gmail.com'
const BOB = 'bob@gmail.com'
const STRANGER = 'nobody-here@gmail.com'
const ACCOUNTS: Record<string, string> = {
  [ALICE]: 'did:plc:alice',
  [BOB]: 'did:plc:bob',
}
const ALICE_GH = { id: 101, login: 'alice-gh' }
const BOB_GH = { id: 102, login: 'bob-gh' }

const REQUEST_URI = 'urn:ietf:params:oauth:request_uri:code-step'
const CLIENT_ID = 'https://plain-app.example.com/client-metadata.json'
const testFetch = globalThis.fetch

const codes = new Map<string, string>()
const emailSender = {
  sendOtpCode: (opts: { to: string; code: string }) => {
    codes.set(opts.to, opts.code)
    return Promise.resolve()
  },
} as unknown as EmailSender

let db: EpdsDb
let auth: ReturnType<typeof createBetterAuth>
let server: TestServer
let config: Partial<AuthServiceContext['config']>
let jar: Map<string, string>

const cookie = () => [...jar].map(([k, v]) => `${k}=${v}`).join('; ')

function absorb(res: Response): Response {
  for (const line of res.headers.getSetCookie()) {
    const [pair, ...attrs] = line.split(';').map((p) => p.trim())
    const eq = pair.indexOf('=')
    const gone = attrs.some((a) => a.toLowerCase() === 'max-age=0')
    if (gone) jar.delete(pair.slice(0, eq))
    else jar.set(pair.slice(0, eq), pair.slice(eq + 1))
  }
  return res
}

beforeEach(async () => {
  vi.stubEnv('DB_LOCATION', ':memory:')
  vi.stubEnv('AUTH_HOSTNAME', 'auth.example')
  vi.stubEnv('AUTH_SESSION_SECRET', 'test-secret-test-secret-test-secret')
  vi.stubEnv('PDS_INTERNAL_URL', 'http://core.test:3000')
  vi.stubEnv('EPDS_INTERNAL_SECRET', 'test-internal-secret')
  vi.stubEnv('GOOGLE_CLIENT_ID', 'google-client-id')
  vi.stubEnv('GOOGLE_CLIENT_SECRET', 'google-client-secret')
  for (const [key, value] of Object.entries(GITHUB_TEST_ENV)) {
    vi.stubEnv(key, value)
  }
  // pds-core: a live request, and alice's email for her handle.
  vi.stubGlobal(
    'fetch',
    (input: Parameters<typeof fetch>[0], init?: RequestInit) => {
      const url = input instanceof Request ? input.url : String(input)
      if (!url.startsWith('http://core.test:3000/'))
        return testFetch(input, init)
      return Promise.resolve(
        Response.json(
          url.includes('account-by-handle')
            ? { email: ALICE }
            : { found: true, login_hint: 'alice.pds.example' },
        ),
      )
    },
  )
  stubGithub()
  mocks.getDidByEmail.mockImplementation((email) =>
    Promise.resolve(ACCOUNTS[email] ?? null),
  )
  mocks.resolveRecoveryEmail.mockResolvedValue(null)
  _seedClientMetadataCacheForTest(CLIENT_ID, { client_name: 'Plain App' })

  jar = new Map()
  codes.clear()
  db = new EpdsDb(':memory:')
  auth = createBetterAuth(emailSender, db, 6)
  await (await getMigrations(auth.options)).runMigrations()
  config = {
    hostname: 'auth.example',
    pdsPublicUrl: 'https://pds.example',
    pdsHostname: 'pds.example',
    handleDomain: 'pds.example',
    epdsCallbackSecret: 'test-callback-secret',
    trustedClients: [],
    otpLength: 6,
    otpCharset: 'numeric',
    defaultSocialProviders: ['google', 'github'],
  }
  const ctx = { config, db } as unknown as AuthServiceContext
  const app = express()
  app.disable('x-powered-by')
  app.use(express.urlencoded({ extended: true }))
  app.use(cookieParser())
  app.use(csrfProtection())
  app.use(createLoginPageRouter(ctx, auth))
  app.use(createCompleteRouter(ctx, auth))
  server = await listenOnLoopback(app)
})

afterEach(async () => {
  await server.close()
  db.close()
  vi.unstubAllGlobals()
  vi.unstubAllEnvs()
})

/** GET a path of the auth service in this browser, without following. */
async function get(path: string) {
  const res = absorb(
    await testFetch(new URL(path, server.baseUrl), {
      redirect: 'manual',
      headers: { cookie: cookie() },
    }),
  )
  return {
    status: res.status,
    location: res.headers.get('location') ?? '',
    html: await res.text(),
  }
}

/** The page's own calls to better-auth, answered by the real instance. */
const pageFetch = async (url: string, init: RequestInit) =>
  absorb(
    await auth.handler(
      new Request(`https://auth.example${url}`, {
        ...init,
        headers: {
          ...(init.headers as Record<string, string>),
          origin: 'https://auth.example',
          cookie: cookie(),
        },
      }),
    ),
  )

/** Open the sign-in page from the app, which passes the person's handle. */
async function open(
  handleMode?: HandleMode,
): Promise<{ html: string; page: PageScriptHandles }> {
  const query = new URLSearchParams({
    request_uri: REQUEST_URI,
    client_id: CLIENT_ID,
    ...(handleMode ? { epds_handle_mode: handleMode } : {}),
  })
  const { status, html } = await get(`/oauth/authorize?${query}`)
  expect(status).toBe(200)
  const page = runPageScript(html, pageFetch)
  await vi.waitFor(() => {
    expect(codes.has(ALICE)).toBe(true)
    expect(page.codeStepButtons.google.disabled).toBe(false)
  })
  return { html, page }
}

/**
 * Click `button`, answer at the provider, and follow the return as far as
 * /auth/complete's own answer.
 */
async function signInWith(
  page: PageScriptHandles,
  provider: 'google' | 'github',
  answer: 'cancel' | { email: string } | { id: number; login: string },
) {
  await page.codeStepButtons[provider].click()
  const target = new URL(page.navigations.at(-1) ?? '')
  const query = new URLSearchParams({
    state: target.searchParams.get('state') ?? '',
  })
  if (answer === 'cancel') query.set('error', 'access_denied')
  else query.set('code', 'c')
  if (typeof answer === 'object') {
    if ('email' in answer) {
      stubGoogleToken({
        email: answer.email,
        email_verified: true,
        sub: `google-${answer.email}`,
      })
    } else setGithubUser(answer)
  }
  const back = absorb(
    await auth.handler(
      new Request(
        `https://auth.example/api/auth/callback/${provider}?${query}`,
        {
          headers: { cookie: cookie() },
        },
      ),
    ),
  )
  return { target, ...(await get(back.headers.get('location') ?? '')) }
}

/** Give `email` a sign-in user with this GitHub account connected. */
async function connectGithub(email: string, id: number): Promise<void> {
  const { internalAdapter } = await auth.$context
  const user = await internalAdapter.createUser(
    { email, emailVerified: true, name: '' },
    { method: 'email-otp' },
  )
  await internalAdapter.linkAccount({
    userId: user.id,
    providerId: 'github',
    accountId: String(id),
  })
}

/** The message a sign-in page opens with. */
function message(html: string): string {
  return runPageScript(html, () => jsonResponse(200, {})).flash.text
}

function expectSignedInAsAlice(location: string): void {
  const url = new URL(location)
  expect(url.origin + url.pathname).toBe(
    'https://pds.example/oauth/epds-callback',
  )
  expect(url.searchParams.get('email')).toBe(ALICE)
  expect(url.searchParams.get('new_account')).toBe('0')
}

/** Back on the code step for alice, with `text`, and still able to go on. */
async function expectCodeStepWith(location: string, text: string) {
  expect(location).toMatch(/^\/oauth\/authorize\?/)
  codes.clear()
  const { status, html } = await get(location)
  expect(status).toBe(200)
  expect(message(html)).toBe(text)
  expect(html).toContain('<h1 id="heading">Enter your code</h1>')
  expect(html).toContain('Code already sent to al***@gmail.com')
  expect(html).not.toContain(ALICE)
  expect(html).toContain('id="code-step-social"')
  // No second code was sent: the first one still works.
  expect(codes.size).toBe(0)
  return html
}

describe('Google from the code step', () => {
  it("signs in when it is that account's email", async () => {
    const { page } = await open()
    const { target, status, location } = await signInWith(page, 'google', {
      email: ALICE,
    })

    // The page does not know the address, so it cannot give it to Google.
    expect(target.searchParams.has('login_hint')).toBe(false)
    expect(status).toBe(303)
    expectSignedInAsAlice(location)
  })

  it('signs in when it is the backup email of that account', async () => {
    mocks.resolveRecoveryEmail.mockImplementation((email) =>
      Promise.resolve(
        email === STRANGER ? { did: 'did:plc:alice', email: ALICE } : null,
      ),
    )
    const { page } = await open()
    const { location } = await signInWith(page, 'google', { email: STRANGER })

    expectSignedInAsAlice(location)
  })

  it.each([
    ['has no account here', STRANGER, undefined],
    ['has no account here, in random handle mode', STRANGER, 'random' as const],
    ['has another account here', BOB, undefined],
  ])('says so when the address %s', async (_label, email, mode) => {
    const { page } = await open(mode)
    const { status, location } = await signInWith(page, 'google', { email })

    expect(status).toBe(303)
    await expectCodeStepWith(
      location,
      'This Google account does not match the account you are signing in to. Try another one, or enter the code we sent you.',
    )
  })

  it('shows no part of the email after a mismatch when the operator hides it', async () => {
    config.showMaskedEmail = false
    const { page } = await open()
    const { location } = await signInWith(page, 'google', { email: BOB })
    const { html } = await get(location)

    expect(message(html)).toMatch(/^This Google account does not match/)
    expect(html).toContain('Code already sent to the email on this account<')
    expect(location + html).not.toMatch(/al\*\*\*|alice/i)
  })

  it('returns to the code step when the person cancels', async () => {
    const { page } = await open()
    const { location } = await signInWith(page, 'google', 'cancel')

    await expectCodeStepWith(
      location,
      'Sign-in was cancelled. You can try again, or enter the code we sent you.',
    )
  })

  it('lets the person try again and land on the account', async () => {
    const { page } = await open()
    const first = await signInWith(page, 'google', { email: STRANGER })
    const again = runPageScript((await get(first.location)).html, pageFetch)

    const second = await signInWith(again, 'google', { email: ALICE })
    expectSignedInAsAlice(second.location)
  })
})

describe('GitHub from the code step', () => {
  it('signs in when it is connected to that account', async () => {
    await connectGithub(ALICE, ALICE_GH.id)
    const { page } = await open()
    const { location } = await signInWith(page, 'github', ALICE_GH)

    expectSignedInAsAlice(location)
  })

  it('says so when it is connected to another account', async () => {
    await connectGithub(BOB, BOB_GH.id)
    const { page } = await open()
    const { location } = await signInWith(page, 'github', BOB_GH)

    await expectCodeStepWith(
      location,
      'This GitHub account does not match the account you are signing in to. Try another one, or enter the code we sent you.',
    )
  })

  it('asks for the code when it is not connected, then offers to connect it', async () => {
    const { page } = await open()
    const code = codes.get(ALICE)
    const { location } = await signInWith(page, 'github', ALICE_GH)

    const html = await expectCodeStepWith(
      location,
      "This GitHub account isn't connected yet. Enter the code we sent you to connect it.",
    )
    const codeStep = runPageScript(html, pageFetch)
    codeStep.elements.code.value = code ?? ''
    await codeStep.elements.verifyForm.submit()
    expect(codeStep.navigations).toEqual(['/auth/complete'])

    const question = await get('/auth/complete')
    expect(question.status).toBe(200)
    expect(question.html).toContain('alice-gh')
    expect(question.html).toContain(ALICE)
  })
})

describe('the buttons on the code step', () => {
  const HINTED = {
    ...LOGIN_PAGE_OPTIONS,
    branding: {},
    initialStep: 'otp',
    flowEmailMasked: 'al***@gmail.com',
  } as const
  const DEFAULTS = ['google', 'github'] as const

  it('are for the hinted account only, not those of the email step', async () => {
    const { page } = await open()
    await page.buttons.google.click()

    // What the email step's button asks for has not changed.
    expect(page.navigations).toHaveLength(1)
    const body = JSON.parse(
      page.fetchSpy.mock.calls.at(-1)?.[1].body as string,
    ) as Record<string, unknown>
    expect(body).toEqual({
      provider: 'google',
      callbackURL: '/auth/complete',
      errorCallbackURL: '/auth/complete?epds_social_provider=google',
    })
  })

  it('are those of the app when it has its own list', () => {
    const html = renderLoginPage({
      ...HINTED,
      branding: { epds_social_providers: ['github'] },
      defaultSocialProviders: DEFAULTS,
    })
    const codeStep = html.split('id="code-step-social"')[1].split('<script')[0]
    expect(codeStep).toContain('data-social-provider="github"')
    expect(codeStep).not.toContain('data-social-provider="google"')
  })

  it('go away with "Use different email"', async () => {
    const { page } = await open()
    expect(page.codeStepSocial.style.display).toBe('')
    await page.elements.backButton.click()
    expect(page.codeStepSocial.style.display).toBe('none')
  })

  it('are absent, and the page as before, without the setting', () => {
    const own = { epds_social_providers: ['google', 'github'] }
    for (const branding of [{}, own]) {
      const html = renderLoginPage({ ...HINTED, branding })
      expect(html).not.toContain('code-step-social')
      expect(html).toBe(
        renderLoginPage({ ...HINTED, branding, defaultSocialProviders: [] }),
      )
    }
  })

  it('are absent when the app lists no providers, or gave an email', () => {
    expect(
      renderLoginPage({
        ...HINTED,
        branding: { epds_social_providers: [] },
        defaultSocialProviders: DEFAULTS,
      }),
    ).not.toContain('code-step-social')
    expect(
      renderLoginPage({
        ...HINTED,
        flowEmailMasked: null,
        loginHint: ALICE,
        defaultSocialProviders: DEFAULTS,
      }),
    ).not.toContain('code-step-social')
  })
})

it('falls back to the email step when the flow no longer holds the account', async () => {
  const { page } = await open()
  const flow = db.getAuthFlowByRequestUri(REQUEST_URI)
  db.setAuthFlowLoginHintEmail(flow?.flowId ?? '', null)
  const { location } = await signInWith(page, 'google', { email: STRANGER })

  const { html } = await get(location)
  expect(html).toContain('<h1 id="heading">Sign in</h1>')
  expect(message(html)).toBe(
    'This Google account does not match the account you are signing in to. Please sign in with your email instead.',
  )
})
