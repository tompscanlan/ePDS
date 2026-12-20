/**
 * Connecting GitHub during sign-in, end to end: the production better-auth
 * instance (createBetterAuth) with a real EpdsDb, the real /auth/complete
 * router on an ephemeral Express server, GitHub's endpoints stubbed, and
 * each person's browser modelled as a cookie jar.
 *
 * A first GitHub click finds no connected account and creates nothing. The
 * person enters an email, proves it with a code, and GitHub is connected to
 * that account in the same visit by a second round trip to GitHub. What is
 * pinned here:
 *
 * - nothing is created or signed in by the unconnected click;
 * - a GitHub email equal to a member's does not sign in or link;
 * - the pending connect lives on the browser's auth flow, is written only by
 *   a real provider callback, names the GitHub account that was refused,
 *   lapses after ten minutes, runs once, and expires with the flow;
 * - it is never acted on silently: the person is asked "Connect GitHub
 *   account <login> to <email>?" and can skip, so a flow left behind on a
 *   shared computer cannot connect the first person's GitHub to the next
 *   person's account;
 * - it is acted on only for the session that an emailed code created on this
 *   flow after the note: a stale session already in the browser, or one from
 *   another sign-in method on the same page, drops it;
 * - at the second round trip only the account that was shown is linked;
 * - it is dropped for an account that already has a GitHub connected, and
 *   a GitHub identity that belongs to another account is not moved.
 */
import type { AddressInfo } from 'node:net'
import cookieParser from 'cookie-parser'
import express from 'express'
import { getMigrations } from 'better-auth/db/migration'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { EpdsDb } from '@certified-app/shared'
import { createBetterAuth } from '../better-auth.js'
import type { AuthServiceContext } from '../context.js'
import type { EmailSender } from '../email/sender.js'
import { csrfProtection } from '../middleware/csrf.js'
import { createCompleteRouter } from '../routes/complete.js'
import {
  GITHUB_TEST_ENV,
  githubCallback,
  setGithubUser,
  startGithub,
  stubGithub,
  type GithubTestUser,
} from './__helpers__/github-sign-in.js'

const mocks = vi.hoisted(() => ({
  getDidByEmail: vi.fn(),
  cleanExit: vi.fn(),
}))

vi.mock('../lib/get-did-by-email.js', () => ({
  getDidByEmail: mocks.getDidByEmail,
}))
vi.mock('../lib/clean-exit.js', () => ({ cleanExit: mocks.cleanExit }))
vi.mock('../lib/ping-par-request.js', () => ({
  pingParRequest: vi.fn(() => Promise.resolve({ ok: true })),
}))
vi.mock('../lib/resolve-recovery-email.js', () => ({
  resolveRecoveryEmail: vi.fn(() => Promise.resolve(null)),
}))

const FLOW_COOKIE = 'epds_auth_flow'
const REQUEST_URI = 'urn:ietf:params:oauth:request_uri:req-1'
const CLIENT_ID = 'https://app.example/client.json'
const realFetch = globalThis.fetch.bind(globalThis)

const ALICE_GH: GithubTestUser = { id: 583231, login: 'alice-gh' }

/** The last email code sent to each address. */
const codes = new Map<string, string>()
const emailSender = {
  sendOtpCode: vi.fn((opts: { to: string; code: string }) => {
    codes.set(opts.to, opts.code)
    return Promise.resolve()
  }),
} as unknown as EmailSender

/** One person's browser: a cookie jar, as far as these routes can tell. */
class Browser {
  private jar = new Map<string, string>()
  /** Cookies sent a second time, as `name=value` (a doubled cookie). */
  private doubled: string[] = []

  get cookie(): string {
    return [
      ...[...this.jar].map(([k, v]) => `${k}=${v}`),
      ...this.doubled,
    ].join('; ')
  }

  /** From now on send `name` a second time, with another value. */
  double(name: string, value: string): void {
    this.doubled.push(`${name}=${value}`)
  }

  set(name: string, value: string): void {
    this.jar.set(name, value)
  }

  get(name: string): string | undefined {
    return this.jar.get(name)
  }

  has(name: string): boolean {
    return this.jar.has(name)
  }

  /** Keep the cookies a response sets; drop the ones it expires. */
  absorb(headers: Headers | string[]): void {
    const lines = Array.isArray(headers) ? headers : headers.getSetCookie()
    for (const line of lines) {
      const [pair, ...attrs] = line.split(';').map((p) => p.trim())
      const eq = pair.indexOf('=')
      const name = pair.slice(0, eq)
      const value = pair.slice(eq + 1)
      const gone =
        value === '' || attrs.some((a) => a.toLowerCase() === 'max-age=0')
      if (gone) this.jar.delete(name)
      else this.jar.set(name, value)
    }
  }
}

let db: EpdsDb
let auth: Awaited<ReturnType<typeof makeAuth>>
let baseUrl: string
let closeServer: () => Promise<void>

async function makeAuth() {
  const instance = createBetterAuth(emailSender, db, 6)
  const { runMigrations } = await getMigrations(instance.options)
  await runMigrations()
  return instance
}

beforeEach(async () => {
  vi.stubEnv('DB_LOCATION', ':memory:')
  vi.stubEnv('AUTH_HOSTNAME', 'auth.example')
  vi.stubEnv('AUTH_SESSION_SECRET', 'test-secret-test-secret-test-secret')
  vi.stubEnv('PDS_INTERNAL_URL', 'http://pds.internal') // NOSONAR test-only internal mocked URL
  vi.stubEnv('EPDS_INTERNAL_SECRET', 'test-internal-secret')
  for (const [key, value] of Object.entries(GITHUB_TEST_ENV)) {
    vi.stubEnv(key, value)
  }
  stubGithub()
  mocks.getDidByEmail.mockReset()
  mocks.getDidByEmail.mockResolvedValue(null)
  mocks.cleanExit.mockReset()
  mocks.cleanExit.mockImplementation(({ res }: { res: express.Response }) => {
    res.status(500).send('exit')
    return Promise.resolve()
  })

  db = new EpdsDb(':memory:')
  auth = await makeAuth()

  const ctx = {
    config: {
      pdsPublicUrl: 'https://pds.example',
      pdsHostname: 'pds.example',
      handleDomain: 'pds.example',
      epdsCallbackSecret: 'test-callback-secret',
      trustedClients: [],
    },
    db,
  } as unknown as AuthServiceContext
  const app = express()
  app.use(express.urlencoded({ extended: true }))
  app.use(cookieParser())
  app.use(csrfProtection())
  app.use(createCompleteRouter(ctx, auth))
  const server = app.listen(0)
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject)
    server.once('listening', () => {
      resolve()
    })
  })
  server.unref()
  baseUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  closeServer = () =>
    new Promise<void>((resolve) => {
      server.close(() => {
        resolve()
      })
    })
})

afterEach(async () => {
  await closeServer()
  db.close()
  vi.useRealTimers()
  vi.unstubAllEnvs()
  vi.unstubAllGlobals()
  codes.clear()
})

/** A browser that opened /oauth/authorize: it holds a new auth flow. */
function openAuthorize(
  flowId: string,
  requestUri = REQUEST_URI,
  expiresAt = Date.now() + 3_600_000,
): Browser {
  db.createAuthFlow({ flowId, requestUri, clientId: CLIENT_ID, expiresAt })
  const browser = new Browser()
  browser.set(FLOW_COOKIE, flowId)
  return browser
}

/** GET /auth/complete in `browser`, not following the redirect. */
async function complete(browser: Browser, query = '') {
  const res = await realFetch(`${baseUrl}/auth/complete${query}`, {
    redirect: 'manual',
    headers: { cookie: browser.cookie },
  })
  browser.absorb(res.headers)
  return {
    status: res.status,
    location: res.headers.get('location'),
    body: await res.text(),
  }
}

/**
 * POST the answer to the question, as the page's form does, with the CSRF
 * token the browser holds (or `csrf`, to send another).
 */
async function postConnect(
  browser: Browser,
  choice: 'connect' | 'skip',
  csrf: string | undefined = browser.get('epds_csrf'),
) {
  const res = await realFetch(`${baseUrl}/auth/complete/connect`, {
    method: 'POST',
    redirect: 'manual',
    headers: {
      cookie: browser.cookie,
      'content-type': 'application/x-www-form-urlencoded',
    },
    body: new URLSearchParams({ ...(csrf ? { csrf } : {}), choice }).toString(),
  })
  browser.absorb(res.headers)
  return { status: res.status, location: res.headers.get('location') }
}

/**
 * The person's answer to "Connect GitHub account <login> to <email>?": read
 * the page /auth/complete shows, then submit its form (with the CSRF token
 * in it) as `choice`. Resolves to the page and to the answer's redirect.
 */
async function answerConnect(
  browser: Browser,
  choice: 'connect' | 'skip' = 'connect',
) {
  const page = await complete(browser)
  expect(page.status).toBe(200)
  const csrf = /name="csrf" value="([^"]*)"/.exec(page.body)?.[1] ?? ''
  return { page: page.body, ...(await postConnect(browser, choice, csrf)) }
}

/** Say yes at the question: where /auth/complete then sends the browser. */
async function connectYes(browser: Browser) {
  return answerConnect(browser, 'connect')
}

/** The login page's GitHub button, then GitHub returning to the callback. */
async function clickGithub(browser: Browser, user: GithubTestUser) {
  const started = await startGithub(auth, {
    user,
    browserCookie: browser.cookie,
    errorCallbackURL: '/auth/complete?epds_social_provider=github',
  })
  // The state cookie better-auth set for this start.
  for (const pair of started.cookie.split('; ').filter(Boolean)) {
    browser.absorb([pair])
  }
  const result = await githubCallback(auth, {
    state: started.state,
    cookie: browser.cookie,
  })
  browser.absorb(result.cookie.split('; ').filter(Boolean))
  return result.location
}

/** Prove `email` with a code, as the login page's code step does. */
async function signInWithCode(browser: Browser, email: string) {
  // The code is typed after the click, never in the same millisecond.
  await new Promise((resolve) => setTimeout(resolve, 2))
  await auth.api.sendVerificationOTP({ body: { email, type: 'sign-in' } })
  const otp = codes.get(email)
  if (!otp) throw new Error(`no code was sent to ${email}`)
  // The code is verified from this browser, so the request carries its
  // cookies, among them the flow's.
  const { headers } = await auth.api.signInEmailOTP({
    body: { email, otp },
    headers: { cookie: browser.cookie },
    returnHeaders: true,
  })
  browser.absorb(headers)
}

/** The GitHub round trip /auth/complete sent the browser on, answered as `user`. */
async function followToGithub(
  browser: Browser,
  location: string | null,
  user: GithubTestUser,
) {
  expect(location).toMatch(/^https:\/\/github\.com\/login\/oauth\/authorize\?/)
  const state = new URL(location ?? '').searchParams.get('state') ?? ''
  setGithubUser(user)
  const result = await githubCallback(auth, { state, cookie: browser.cookie })
  browser.absorb(result.cookie.split('; ').filter(Boolean))
  return result.location
}

async function users() {
  const { internalAdapter } = await auth.$context
  return internalAdapter.listUsers()
}

async function githubAccountsOf(email: string) {
  const { internalAdapter } = await auth.$context
  const found = await internalAdapter.findUserByEmail(email, {
    includeAccounts: true,
  })
  return (found?.accounts ?? [])
    .filter((a) => a.providerId === 'github')
    .map((a) => a.accountId)
}

async function sessionEmail(browser: Browser) {
  const session = await auth.api.getSession({
    headers: { cookie: browser.cookie },
  })
  return session?.user.email ?? null
}

describe('an unconnected GitHub click', () => {
  it('creates no user and no session, and goes back to the login page', async () => {
    const browser = openAuthorize('flow-1')
    const returned = await clickGithub(browser, ALICE_GH)
    expect(returned).toBe(
      '/auth/complete?epds_social_provider=github&error=signup_disabled',
    )
    expect(await users()).toEqual([])
    expect(await sessionEmail(browser)).toBeNull()

    const back = await complete(
      browser,
      '?epds_social_provider=github&error=signup_disabled',
    )
    expect(back.status).toBe(303)
    const url = new URL(back.location ?? '', 'https://auth.example')
    expect(url.pathname).toBe('/oauth/authorize')
    expect(url.searchParams.get('request_uri')).toBe(REQUEST_URI)
    expect(url.searchParams.get('epds_social_error')).toBe('not_connected')
    expect(url.searchParams.get('epds_social_provider')).toBe('github')

    // Still no session: /auth/complete bounces to sign in.
    const again = await complete(browser)
    expect(new URL(again.location ?? '', 'https://auth.example').pathname).toBe(
      '/oauth/authorize',
    )
    expect(await users()).toEqual([])
  })

  it('notes the refused account on this browser’s flow: its id, its login and the time', async () => {
    const browser = openAuthorize('flow-1')
    expect(db.getAuthFlow('flow-1')?.connect).toBeNull()
    const before = Date.now()
    await clickGithub(browser, ALICE_GH)
    expect(db.getAuthFlow('flow-1')?.connect).toMatchObject({
      state: 'pending',
      provider: 'github',
      accountId: '583231',
      login: 'alice-gh',
    })
    expect(db.getAuthFlow('flow-1')?.connect?.at).toBeGreaterThanOrEqual(before)
    // Nothing about GitHub's email or tokens goes on the flow.
    expect(JSON.stringify(db.getAuthFlow('flow-1'))).not.toContain('gho_')
  })

  it('does not sign in or link to a member whose email GitHub reports as verified', async () => {
    const member = new Browser()
    await signInWithCode(member, 'alice@example.com')
    const memberAccounts = await githubAccountsOf('alice@example.com')

    const stranger = openAuthorize(
      'flow-2',
      'urn:ietf:params:oauth:request_uri:2',
    )
    const returned = await clickGithub(stranger, {
      id: 999,
      login: 'not-alice',
      email: 'alice@example.com',
      emails: [{ email: 'alice@example.com', primary: true, verified: true }],
    })
    expect(returned).toContain('error=signup_disabled')
    expect(await sessionEmail(stranger)).toBeNull()
    expect(await users()).toHaveLength(1)
    expect(await githubAccountsOf('alice@example.com')).toEqual(memberAccounts)

    // The stranger can still prove an address of their own, and GitHub 999
    // is then theirs: never the member's.
    await complete(
      stranger,
      '?epds_social_provider=github&error=signup_disabled',
    )
    await signInWithCode(stranger, 'mallory@example.com')
    const hop = await connectYes(stranger)
    await followToGithub(stranger, hop.location, {
      id: 999,
      login: 'not-alice',
      email: 'alice@example.com',
    })
    expect(await githubAccountsOf('mallory@example.com')).toEqual(['999'])
    expect(await githubAccountsOf('alice@example.com')).toEqual([])
  })
})

describe('connecting after the email code', () => {
  it('asks first, naming the GitHub login and the email, and starts nothing until the person says yes', async () => {
    const browser = openAuthorize('flow-1')
    await clickGithub(browser, ALICE_GH)
    await signInWithCode(browser, 'alice@example.com')
    const link = vi.spyOn(auth.api, 'linkSocialAccount')

    const asked = await complete(browser)
    expect(asked.status).toBe(200)
    expect(asked.body).toContain('tried to sign in with GitHub as')
    expect(asked.body).toContain('<strong>alice-gh</strong>')
    expect(asked.body).toContain('in this browser less than a minute ago')
    expect(asked.body).toContain('<strong>alice@example.com</strong>')
    expect(asked.body).toContain('If that wasn')
    expect(asked.body).toContain('value="connect"')
    expect(asked.body).toContain('value="skip"')
    expect(link).not.toHaveBeenCalled()
    expect(db.getAuthFlow('flow-1')?.connect?.state).toBe('pending')
    // Asking again changes nothing.
    expect((await complete(browser)).status).toBe(200)
    expect(link).not.toHaveBeenCalled()
  })

  it('escapes what GitHub called the account', async () => {
    const browser = openAuthorize('flow-1')
    await clickGithub(browser, {
      id: 5,
      login: '"><script>alert(1)</script>',
    })
    await signInWithCode(browser, 'alice@example.com')
    const asked = await complete(browser)
    expect(asked.body).not.toContain('<script>alert(1)')
    expect(asked.body).toContain('&lt;script&gt;alert(1)&lt;/script&gt;')
  })

  it('connects GitHub to a brand-new account in the same visit, then the handle step', async () => {
    const browser = openAuthorize('flow-1')
    await clickGithub(browser, ALICE_GH)
    await complete(
      browser,
      '?epds_social_provider=github&error=signup_disabled',
    )

    await signInWithCode(browser, 'alice@example.com')
    const toGithub = await connectYes(browser)
    expect(toGithub.status).toBe(303)
    // In flight before anything starts: it cannot run twice.
    expect(db.getAuthFlow('flow-1')?.connect?.state).toBe('in-flight')

    const returned = await followToGithub(browser, toGithub.location, ALICE_GH)
    expect(returned).toBe('/auth/complete')
    expect(await githubAccountsOf('alice@example.com')).toEqual(['583231'])

    // No PDS account yet: the normal handle step follows.
    const next = await complete(browser)
    expect(next.location).toBe('/auth/choose-handle')
    expect(db.getAuthFlow('flow-1')?.connect).toBeNull()
    expect(await users()).toHaveLength(1)
  })

  it('connects it for an existing member, who finishes signed in to the app', async () => {
    mocks.getDidByEmail.mockResolvedValue('did:plc:alice')
    const browser = openAuthorize('flow-1')
    await clickGithub(browser, ALICE_GH)
    await complete(
      browser,
      '?epds_social_provider=github&error=signup_disabled',
    )
    await signInWithCode(browser, 'alice@example.com')
    const toGithub = await connectYes(browser)
    await followToGithub(browser, toGithub.location, ALICE_GH)

    const done = await complete(browser)
    const url = new URL(done.location ?? '')
    expect(url.origin + url.pathname).toBe(
      'https://pds.example/oauth/epds-callback',
    )
    expect(url.searchParams.get('email')).toBe('alice@example.com')
    expect(url.searchParams.get('new_account')).toBe('0')
    expect(url.searchParams.get('request_uri')).toBe(REQUEST_URI)
    expect(db.getAuthFlow('flow-1')).toBeUndefined()
  })

  it('skips: signs in without connecting, and the note is gone', async () => {
    mocks.getDidByEmail.mockResolvedValue('did:plc:alice')
    const browser = openAuthorize('flow-1')
    await clickGithub(browser, ALICE_GH)
    await signInWithCode(browser, 'alice@example.com')
    const link = vi.spyOn(auth.api, 'linkSocialAccount')

    const skipped = await answerConnect(browser, 'skip')
    expect(skipped.location).toBe('/auth/complete')
    expect(db.getAuthFlow('flow-1')?.connect).toBeNull()
    const done = await complete(browser)
    expect(new URL(done.location ?? '').pathname).toBe('/oauth/epds-callback')
    expect(link).not.toHaveBeenCalled()
    expect(await githubAccountsOf('alice@example.com')).toEqual([])
  })

  it('then signs in with one click, to the same account and without a code', async () => {
    mocks.getDidByEmail.mockResolvedValue('did:plc:alice')
    const first = openAuthorize('flow-1')
    await clickGithub(first, ALICE_GH)
    await complete(first, '?epds_social_provider=github&error=signup_disabled')
    await signInWithCode(first, 'alice@example.com')
    await followToGithub(first, (await connectYes(first)).location, ALICE_GH)
    await complete(first)

    // Another visit, in a browser with no session, and a changed username.
    const later = openAuthorize('flow-2', 'urn:ietf:params:oauth:request_uri:2')
    const returned = await clickGithub(later, { ...ALICE_GH, login: 'renamed' })
    expect(returned).toBe('/auth/complete')
    const done = await complete(later)
    const url = new URL(done.location ?? '')
    expect(url.pathname).toBe('/oauth/epds-callback')
    expect(url.searchParams.get('email')).toBe('alice@example.com')
    expect(url.searchParams.get('request_uri')).toBe(
      'urn:ietf:params:oauth:request_uri:2',
    )
    expect(await users()).toHaveLength(1)
  })

  it('does not take GitHub’s own idea of the email for the account', async () => {
    mocks.getDidByEmail.mockResolvedValue('did:plc:bob')
    const browser = openAuthorize('flow-1')
    // GitHub reports a different, verified address; the code proves bob's.
    const github: GithubTestUser = {
      id: 42,
      login: 'bob-gh',
      email: 'someone-else@example.net',
      emails: [
        { email: 'someone-else@example.net', primary: true, verified: true },
      ],
    }
    await clickGithub(browser, github)
    await complete(
      browser,
      '?epds_social_provider=github&error=signup_disabled',
    )
    await signInWithCode(browser, 'bob@example.com')
    await followToGithub(browser, (await connectYes(browser)).location, github)
    const done = await complete(browser)
    expect(new URL(done.location ?? '').searchParams.get('email')).toBe(
      'bob@example.com',
    )
    expect(await githubAccountsOf('bob@example.com')).toEqual(['42'])
    expect((await users()).map((u) => u.email)).toEqual(['bob@example.com'])
  })
})

describe('the pending connect belongs to the browser’s flow', () => {
  it('is not set by a URL: a crafted error return changes nothing', async () => {
    const browser = openAuthorize('flow-1')
    await complete(
      browser,
      '?epds_social_provider=github&error=signup_disabled',
    )
    expect(db.getAuthFlow('flow-1')?.connect).toBeNull()

    await signInWithCode(browser, 'alice@example.com')
    mocks.getDidByEmail.mockResolvedValue('did:plc:alice')
    const done = await complete(browser)
    // Straight on to the app: no question, no round trip to GitHub.
    expect(new URL(done.location ?? '').pathname).toBe('/oauth/epds-callback')
  })

  it('is not set by a provider callback in a browser that holds no flow', async () => {
    const owner = openAuthorize('flow-1')
    const elsewhere = new Browser()
    expect(await clickGithub(elsewhere, ALICE_GH)).toContain(
      'error=signup_disabled',
    )
    expect(db.getAuthFlow('flow-1')?.connect).toBeNull()
    expect(owner.has(FLOW_COOKIE)).toBe(true)
  })

  it('is not set for a flow that has expired', async () => {
    const browser = openAuthorize('flow-1', REQUEST_URI, Date.now() - 1000)
    await clickGithub(browser, ALICE_GH)
    expect(db.beginAuthFlowConnect('flow-1', 60_000)).toBeNull()
  })

  it('expires with the flow: no connect starts once it has lapsed', async () => {
    const browser = openAuthorize('flow-1')
    await clickGithub(browser, ALICE_GH)
    expect(db.getAuthFlow('flow-1')?.connect?.state).toBe('pending')
    await signInWithCode(browser, 'alice@example.com')

    const link = vi.spyOn(auth.api, 'linkSocialAccount')
    vi.useFakeTimers({ toFake: ['Date'] })
    vi.setSystemTime(Date.now() + 2 * 3_600_000)
    const done = await complete(browser)

    expect(done.status).toBe(500)
    expect(mocks.cleanExit).toHaveBeenCalled()
    expect(link).not.toHaveBeenCalled()
    expect(await githubAccountsOf('alice@example.com')).toEqual([])
  })

  it('is not acted on in another browser: no flow cookie, no connect', async () => {
    const owner = openAuthorize('flow-1')
    await clickGithub(owner, ALICE_GH)

    const other = new Browser()
    await signInWithCode(other, 'carol@example.com')
    const link = vi.spyOn(auth.api, 'linkSocialAccount')
    const done = await complete(other)

    expect(done.status).toBe(500)
    expect(link).not.toHaveBeenCalled()
    // The owner's flow still waits for the owner.
    expect(db.getAuthFlow('flow-1')?.connect?.state).toBe('pending')
  })

  it('runs once: a repeated /auth/complete does not send the browser to GitHub again', async () => {
    const browser = openAuthorize('flow-1')
    await clickGithub(browser, ALICE_GH)
    await signInWithCode(browser, 'alice@example.com')
    const first = await connectYes(browser)
    expect(first.location).toMatch(/^https:\/\/github\.com\//)
    // The connect is running at GitHub: a second look here neither signs in
    // nor sends the browser to GitHub again.
    const second = await complete(browser)
    expect(second.status).toBe(200)
    expect(second.location).toBeNull()
    expect(second.body).toContain('still being connected')
    // Nor does answering the question a second time.
    const link = vi.spyOn(auth.api, 'linkSocialAccount')
    expect((await postConnect(browser, 'connect')).location).toBe(
      '/auth/complete',
    )
    expect(link).not.toHaveBeenCalled()
  })
})

describe('a doubled flow cookie', () => {
  // better-auth reads the last of two cookies of one name, cookie-parser (and
  // so /auth/complete) the first: acting on either could note a connect on
  // one flow and finish another.
  function doubledBrowser() {
    const browser = openAuthorize('flow-1')
    openAuthorize('flow-2', 'urn:ietf:params:oauth:request_uri:2')
    browser.double(FLOW_COOKIE, 'flow-2')
    return browser
  }

  it('notes no refused GitHub account on either flow', async () => {
    const browser = doubledBrowser()
    expect(await clickGithub(browser, ALICE_GH)).toContain(
      'error=signup_disabled',
    )
    expect(db.getAuthFlow('flow-1')?.connect).toBeNull()
    expect(db.getAuthFlow('flow-2')?.connect).toBeNull()
  })

  it('notes no code session on either flow', async () => {
    const browser = doubledBrowser()
    await signInWithCode(browser, 'alice@example.com')
    expect(db.getAuthFlow('flow-1')?.codeSession).toBeNull()
    expect(db.getAuthFlow('flow-2')?.codeSession).toBeNull()
  })

  it('links no connect-only account on a request that carries two', async () => {
    mocks.getDidByEmail.mockResolvedValue('did:plc:alice')
    const browser = openAuthorize('flow-1')
    openAuthorize('flow-2', 'urn:ietf:params:oauth:request_uri:2')
    await clickGithub(browser, ALICE_GH)
    await signInWithCode(browser, 'alice@example.com')
    const hop = await connectYes(browser)
    expect(db.getAuthFlow('flow-1')?.connect?.state).toBe('in-flight')

    // The provider's answer arrives with a second flow cookie added: even
    // the account that was shown is not linked, and nothing is changed.
    browser.double(FLOW_COOKIE, 'flow-2')
    const returned = await followToGithub(browser, hop.location, ALICE_GH)
    expect(returned).toContain('error=')
    expect(await githubAccountsOf('alice@example.com')).toEqual([])
    expect(db.getAuthFlow('flow-1')?.connect?.state).toBe('in-flight')
  })
})

describe('a connect in flight', () => {
  /** Carol at the kiosk, GitHub shown as the attacker's, connect started. */
  async function startedAtKiosk() {
    mocks.getDidByEmail.mockResolvedValue('did:plc:carol')
    const kiosk = openAuthorize('flow-1')
    await clickGithub(kiosk, { id: 666, login: 'attacker-gh' })
    await signInWithCode(kiosk, 'carol@example.com')
    const hop = await connectYes(kiosk)
    expect(hop.location).toMatch(/^https:\/\/github\.com\//)
    return { kiosk, hop }
  }

  it('is not cleared by a stray /auth/complete, so another GitHub account is still refused', async () => {
    const { kiosk, hop } = await startedAtKiosk()
    // A double click, Back or a second tab: no sign-in, no change.
    const again = await complete(kiosk)
    expect(again.status).toBe(200)
    expect(again.location).toBeNull()
    expect(db.getAuthFlow('flow-1')?.connect?.state).toBe('in-flight')
    expect(kiosk.get(FLOW_COOKIE)).toBe('flow-1')

    const returned = await followToGithub(kiosk, hop.location, {
      id: 777,
      login: 'carol-gh',
    })
    expect(returned).toMatch(/^\/auth\/complete\?epds_connect=failed&error=/)
    expect(await githubAccountsOf('carol@example.com')).toEqual([])
    expect(db.getAuthFlow('flow-1')?.connect?.state).toBe('mismatch')
  })

  it('is not cleared by a second POST of the answer either', async () => {
    mocks.getDidByEmail.mockResolvedValue('did:plc:carol')
    const kiosk = openAuthorize('flow-1')
    await clickGithub(kiosk, { id: 666, login: 'attacker-gh' })
    await signInWithCode(kiosk, 'carol@example.com')
    const page = await complete(kiosk)
    const csrf = /name="csrf" value="([^"]*)"/.exec(page.body)?.[1] ?? ''
    const first = await postConnect(kiosk, 'connect', csrf)
    const second = await postConnect(kiosk, 'connect', csrf)
    expect(second.location).toBe('/auth/complete')
    expect((await complete(kiosk)).location).toBeNull()
    expect(db.getAuthFlow('flow-1')?.connect?.state).toBe('in-flight')

    const returned = await followToGithub(kiosk, first.location, {
      id: 777,
      login: 'carol-gh',
    })
    expect(returned).toContain('epds_connect=failed')
    expect(await githubAccountsOf('carol@example.com')).toEqual([])
  })

  it('still ends with the real return: the account is connected, then sign-in goes on', async () => {
    mocks.getDidByEmail.mockResolvedValue('did:plc:alice')
    const browser = openAuthorize('flow-1')
    await clickGithub(browser, ALICE_GH)
    await signInWithCode(browser, 'alice@example.com')
    const hop = await connectYes(browser)
    // A stray look first, then the provider's answer.
    expect((await complete(browser)).location).toBeNull()
    const returned = await followToGithub(browser, hop.location, ALICE_GH)
    expect(returned).toBe('/auth/complete')
    const done = await complete(browser)
    expect(new URL(done.location ?? '').pathname).toBe('/oauth/epds-callback')
    expect(await githubAccountsOf('alice@example.com')).toEqual(['583231'])
    expect(db.getAuthFlow('flow-1')).toBeUndefined()
  })

  it('lapses once no return from the provider can come back any more', async () => {
    const { kiosk } = await startedAtKiosk()
    const connect = db.getAuthFlow('flow-1')?.connect
    vi.useFakeTimers({ toFake: ['Date'] })
    try {
      vi.setSystemTime((connect?.at ?? 0) + 20 * 60 * 1000 + 1000)
      const done = await complete(kiosk)
      expect(new URL(done.location ?? '').pathname).toBe('/oauth/epds-callback')
    } finally {
      vi.useRealTimers()
    }
  })
})

describe('a flow left behind on a shared computer', () => {
  it('S1: asks the next person instead of silently linking the first person’s GitHub', async () => {
    mocks.getDidByEmail.mockResolvedValue('did:plc:carol')
    const kiosk = openAuthorize('flow-1')
    // B, signed in to GitHub at the kiosk, clicks GitHub (not connected yet)
    // and walks away.
    await clickGithub(kiosk, { id: 666, login: 'attacker-gh' })
    // C uses the same page: their own email and code.
    await signInWithCode(kiosk, 'carol@example.com')

    // No silent hop to GitHub: C is asked about B's account, by name.
    const asked = await complete(kiosk)
    expect(asked.status).toBe(200)
    expect(asked.location).toBeNull()
    expect(asked.body).toContain('as <strong>attacker-gh</strong>')
    expect(asked.body).toContain('<strong>carol@example.com</strong>')

    // C says Skip: signed in as C, and nothing is connected.
    const skipped = await answerConnect(kiosk, 'skip')
    expect(skipped.location).toBe('/auth/complete')
    expect(await githubAccountsOf('carol@example.com')).toEqual([])
    expect(db.getAuthFlow('flow-1')?.connect).toBeNull()

    // B, later, from anywhere, still finds no account.
    const later = openAuthorize('flow-2', 'urn:ietf:params:oauth:request_uri:2')
    expect(
      await clickGithub(later, { id: 666, login: 'attacker-gh' }),
    ).toContain('error=signup_disabled')
    expect(await sessionEmail(later)).toBeNull()
  })

  it('S1: and a GitHub that is not the one shown is never linked, even if C says Connect', async () => {
    mocks.getDidByEmail.mockResolvedValue('did:plc:carol')
    const kiosk = openAuthorize('flow-1')
    await clickGithub(kiosk, { id: 666, login: 'attacker-gh' })
    await signInWithCode(kiosk, 'carol@example.com')
    const hop = await connectYes(kiosk)
    expect(hop.location).toMatch(/^https:\/\/github\.com\//)

    // GitHub at the kiosk answers with C's own account, not the one shown.
    const returned = await followToGithub(kiosk, hop.location, {
      id: 777,
      login: 'carol-gh',
    })
    expect(returned).toMatch(/^\/auth\/complete\?epds_connect=failed&error=/)
    expect(await githubAccountsOf('carol@example.com')).toEqual([])
    expect(db.getAuthFlow('flow-1')?.connect?.state).toBe('mismatch')

    // C is told so, then signs in without it.
    const notice = await complete(
      kiosk,
      returned?.slice('/auth/complete'.length),
    )
    expect(notice.status).toBe(200)
    expect(notice.body).toContain('not the account we asked about')
    expect(notice.body).toContain('href="/auth/complete"')
    expect(db.getAuthFlow('flow-1')?.connect).toBeNull()
    const done = await complete(kiosk)
    expect(new URL(done.location ?? '').pathname).toBe('/oauth/epds-callback')
    expect(await githubAccountsOf('carol@example.com')).toEqual([])
  })

  it('links when the same account comes back', async () => {
    const browser = openAuthorize('flow-1')
    await clickGithub(browser, ALICE_GH)
    await signInWithCode(browser, 'alice@example.com')
    const hop = await connectYes(browser)
    // The same account, though its login has changed in between.
    await followToGithub(browser, hop.location, {
      ...ALICE_GH,
      login: 'renamed',
    })
    expect(await githubAccountsOf('alice@example.com')).toEqual(['583231'])
  })

  it('lets the question lapse after ten minutes: nothing is asked, nothing is linked', async () => {
    mocks.getDidByEmail.mockResolvedValue('did:plc:carol')
    const kiosk = openAuthorize('flow-1')
    await clickGithub(kiosk, { id: 666, login: 'attacker-gh' })
    await signInWithCode(kiosk, 'carol@example.com')
    const link = vi.spyOn(auth.api, 'linkSocialAccount')

    vi.useFakeTimers({ toFake: ['Date'] })
    vi.setSystemTime(Date.now() + 10 * 60_000 + 1000)
    const done = await complete(kiosk)
    // Signed in as C, with no question.
    expect(new URL(done.location ?? '').pathname).toBe('/oauth/epds-callback')
    expect(link).not.toHaveBeenCalled()
    expect(await githubAccountsOf('carol@example.com')).toEqual([])
  })

  it('refuses a late “Connect” answer too', async () => {
    const kiosk = openAuthorize('flow-1')
    await clickGithub(kiosk, { id: 666, login: 'attacker-gh' })
    await signInWithCode(kiosk, 'carol@example.com')
    expect((await complete(kiosk)).status).toBe(200)
    const link = vi.spyOn(auth.api, 'linkSocialAccount')

    vi.useFakeTimers({ toFake: ['Date'] })
    vi.setSystemTime(Date.now() + 10 * 60_000 + 1000)
    expect((await postConnect(kiosk, 'connect')).location).toBe(
      '/auth/complete',
    )
    expect(link).not.toHaveBeenCalled()
  })

  it('answers only a POST that carries the CSRF token', async () => {
    const browser = openAuthorize('flow-1')
    await clickGithub(browser, ALICE_GH)
    await signInWithCode(browser, 'alice@example.com')
    await complete(browser) // sets the csrf cookie
    const link = vi.spyOn(auth.api, 'linkSocialAccount')
    for (const csrf of ['', 'wrong']) {
      expect((await postConnect(browser, 'connect', csrf)).status).toBe(403)
    }
    expect(link).not.toHaveBeenCalled()
    expect(db.getAuthFlow('flow-1')?.connect?.state).toBe('pending')
  })

  it('answers nothing without a session', async () => {
    const owner = openAuthorize('flow-1')
    await clickGithub(owner, ALICE_GH)
    const link = vi.spyOn(auth.api, 'linkSocialAccount')
    // No code was entered: the answer bounces to sign in, and starts nothing.
    await complete(owner) // sets the csrf cookie
    const res = await postConnect(owner, 'connect')
    expect(new URL(res.location ?? '', 'https://auth.example').pathname).toBe(
      '/oauth/authorize',
    )
    expect(link).not.toHaveBeenCalled()
    expect(db.getAuthFlow('flow-1')?.connect?.state).toBe('pending')
  })
})

describe('the session must be one proved in this flow', () => {
  it('S2: a stale session already in the browser is not asked, and nothing is linked', async () => {
    mocks.getDidByEmail.mockResolvedValue('did:plc:victim')
    const browser = new Browser()
    // An earlier sign-in, left behind (up to seven days of life).
    await signInWithCode(browser, 'victim@example.com')
    db.createAuthFlow({
      flowId: 'flow-1',
      requestUri: REQUEST_URI,
      clientId: CLIENT_ID,
      expiresAt: Date.now() + 3_600_000,
    })
    browser.set(FLOW_COOKIE, 'flow-1')
    await clickGithub(browser, { id: 666, login: 'attacker-gh' })
    expect(db.getAuthFlow('flow-1')?.connect?.state).toBe('pending')

    // No email code in this flow at all.
    const link = vi.spyOn(auth.api, 'linkSocialAccount')
    const done = await complete(browser)
    expect(done.status).toBe(303)
    expect(new URL(done.location ?? '').pathname).toBe('/oauth/epds-callback')
    expect(link).not.toHaveBeenCalled()
    expect(await githubAccountsOf('victim@example.com')).toEqual([])
    expect(db.getAuthFlow('flow-1')).toBeUndefined()
  })

  it('a stale session is not connected to even by a POSTed “Connect”', async () => {
    const browser = new Browser()
    await signInWithCode(browser, 'victim@example.com')
    db.createAuthFlow({
      flowId: 'flow-1',
      requestUri: REQUEST_URI,
      clientId: CLIENT_ID,
      expiresAt: Date.now() + 3_600_000,
    })
    browser.set(FLOW_COOKIE, 'flow-1')
    await clickGithub(browser, { id: 666, login: 'attacker-gh' })
    await complete(browser) // sets the csrf cookie
    const link = vi.spyOn(auth.api, 'linkSocialAccount')
    const res = await postConnect(browser, 'connect')
    expect(res.location).toBe('/auth/complete')
    expect(link).not.toHaveBeenCalled()
    expect(db.getAuthFlow('flow-1')?.connect).toBeNull()
  })

  it('a session made by another method on the same page drops it', async () => {
    mocks.getDidByEmail.mockResolvedValue('did:plc:alice')
    // Alice's GitHub is connected: she can sign in with it.
    const earlier = openAuthorize(
      'flow-0',
      'urn:ietf:params:oauth:request_uri:0',
    )
    await clickGithub(earlier, ALICE_GH)
    await signInWithCode(earlier, 'alice@example.com')
    await followToGithub(
      earlier,
      (await connectYes(earlier)).location,
      ALICE_GH,
    )

    // On a new page someone clicks an unconnected GitHub, then signs in with
    // Alice's connected one instead (not an email code).
    const browser = openAuthorize('flow-1')
    await clickGithub(browser, { id: 666, login: 'attacker-gh' })
    expect(db.getAuthFlow('flow-1')?.connect?.state).toBe('pending')
    expect(await clickGithub(browser, ALICE_GH)).toBe('/auth/complete')

    const link = vi.spyOn(auth.api, 'linkSocialAccount')
    const done = await complete(browser)
    expect(new URL(done.location ?? '').pathname).toBe('/oauth/epds-callback')
    expect(link).not.toHaveBeenCalled()
    expect(await githubAccountsOf('alice@example.com')).toEqual(['583231'])
  })

  it('an emailed code verified before the GitHub click does not count', async () => {
    mocks.getDidByEmail.mockResolvedValue('did:plc:carol')
    const browser = openAuthorize('flow-1')
    await signInWithCode(browser, 'carol@example.com')
    await new Promise((resolve) => setTimeout(resolve, 5))
    await clickGithub(browser, { id: 666, login: 'attacker-gh' })
    const done = await complete(browser)
    expect(new URL(done.location ?? '').pathname).toBe('/oauth/epds-callback')
    expect(await githubAccountsOf('carol@example.com')).toEqual([])
  })

  it('a code verified on another flow does not count for this one', async () => {
    const other = openAuthorize('flow-0', 'urn:ietf:params:oauth:request_uri:0')
    await signInWithCode(other, 'carol@example.com')
    const browser = openAuthorize('flow-1')
    // The same browser cookies, but this flow's code was never entered here.
    for (const pair of other.cookie.split('; ')) {
      if (!pair.startsWith(FLOW_COOKIE)) browser.absorb([pair])
    }
    await clickGithub(browser, { id: 666, login: 'attacker-gh' })
    const asked = await complete(browser)
    expect(asked.status).toBe(303)
    expect(db.getAuthFlow('flow-1')).toBeDefined()
    expect(db.getAuthFlow('flow-1')?.connect).toBeNull()
  })
})

describe('?epds_connect=failed is honoured only for a connect in flight', () => {
  it('S3: a typed one skips nothing: the error bounce still happens', async () => {
    mocks.getDidByEmail.mockResolvedValue('did:plc:victim')
    const browser = new Browser()
    await signInWithCode(browser, 'victim@example.com')
    db.createAuthFlow({
      flowId: 'flow-1',
      requestUri: REQUEST_URI,
      clientId: CLIENT_ID,
      expiresAt: Date.now() + 3_600_000,
    })
    browser.set(FLOW_COOKIE, 'flow-1')

    const typed = await complete(browser, '?epds_connect=failed&error=x')
    const url = new URL(typed.location ?? '', 'https://auth.example')
    expect(url.pathname).toBe('/oauth/authorize')
    expect(url.searchParams.get('epds_social_error')).toBe('failed')
    // The same error without the parameter bounces the same way.
    const plain = await complete(browser, '?error=x')
    expect(plain.location).toBe(typed.location)
  })

  it('a pending connect that nobody started is not “in flight” either', async () => {
    const browser = openAuthorize('flow-1')
    await clickGithub(browser, ALICE_GH)
    await signInWithCode(browser, 'alice@example.com')
    const typed = await complete(browser, '?epds_connect=failed&error=x')
    expect(typed.status).toBe(303)
    expect(new URL(typed.location ?? '', 'https://auth.example').pathname).toBe(
      '/oauth/authorize',
    )
    expect(db.getAuthFlow('flow-1')?.connect?.state).toBe('pending')
  })

  it('a real failed return, after the person said yes, still signs in', async () => {
    const browser = openAuthorize('flow-1')
    await clickGithub(browser, ALICE_GH)
    await signInWithCode(browser, 'alice@example.com')
    const hop = await connectYes(browser)
    expect(db.getAuthFlow('flow-1')?.connect?.state).toBe('in-flight')
    const notice = await complete(
      browser,
      '?epds_connect=failed&error=access_denied',
    )
    expect(notice.status).toBe(200)
    expect(db.getAuthFlow('flow-1')?.connect).toBeNull()
    expect((await complete(browser)).location).toBe('/auth/choose-handle')
    expect(hop.location).toMatch(/^https:\/\/github\.com\//)
  })
})

describe('when the connect cannot go ahead', () => {
  it('does not ask an account that already has a different GitHub connected', async () => {
    mocks.getDidByEmail.mockResolvedValue('did:plc:alice')
    const first = openAuthorize('flow-1')
    await clickGithub(first, ALICE_GH)
    await signInWithCode(first, 'alice@example.com')
    await followToGithub(first, (await connectYes(first)).location, ALICE_GH)
    await complete(first)
    expect(await githubAccountsOf('alice@example.com')).toEqual(['583231'])

    // Alice's other GitHub account is not connected to anything.
    const second = openAuthorize(
      'flow-2',
      'urn:ietf:params:oauth:request_uri:2',
    )
    await clickGithub(second, { id: 777, login: 'alice-work' })
    expect(db.getAuthFlow('flow-2')?.connect?.state).toBe('pending')
    await signInWithCode(second, 'alice@example.com')
    const done = await complete(second)

    expect(new URL(done.location ?? '').pathname).toBe('/oauth/epds-callback')
    expect(db.getAuthFlow('flow-2')).toBeUndefined()
    expect(await githubAccountsOf('alice@example.com')).toEqual(['583231'])
  })

  it('does not ask when listing the account’s connections fails', async () => {
    const browser = openAuthorize('flow-1')
    await clickGithub(browser, ALICE_GH)
    await signInWithCode(browser, 'alice@example.com')
    vi.spyOn(auth.api, 'listUserAccounts').mockRejectedValueOnce(
      new Error('db down'),
    )
    const link = vi.spyOn(auth.api, 'linkSocialAccount')
    const done = await complete(browser)
    expect(done.location).toBe('/auth/choose-handle')
    expect(link).not.toHaveBeenCalled()
  })

  it('does not move a GitHub identity that belongs to another account, and signs in anyway', async () => {
    const owner = new Browser()
    await signInWithCode(owner, 'alice@example.com')
    const link = await startGithub(auth, {
      user: ALICE_GH,
      sessionCookie: owner.cookie,
    })
    await githubCallback(auth, link)
    expect(await githubAccountsOf('alice@example.com')).toEqual(['583231'])

    // Carol clicks GitHub as an unconnected identity, proves her email, and
    // at the second round trip GitHub answers as Alice's identity.
    const carol = openAuthorize('flow-1')
    await clickGithub(carol, { id: 999, login: 'carol-gh' })
    await signInWithCode(carol, 'carol@example.com')
    const toGithub = await connectYes(carol)
    const returned = await followToGithub(carol, toGithub.location, ALICE_GH)
    expect(returned).toMatch(
      /^\/auth\/complete\?epds_connect=failed&error=account_already_linked|^\/auth\/complete\?epds_connect=failed&error=unable_to_link_account/,
    )

    // That return tells Carol, then signs her in; it neither errors nor connects.
    const notice = await complete(
      carol,
      returned?.slice('/auth/complete'.length),
    )
    expect(notice.status).toBe(200)
    expect(notice.body).toContain('GitHub was not connected.')
    expect(notice.body).toContain('account settings')
    const done = await complete(carol)
    expect(done.location).toBe('/auth/choose-handle')
    expect(await githubAccountsOf('carol@example.com')).toEqual([])
    expect(await githubAccountsOf('alice@example.com')).toEqual(['583231'])
    // And does not try again.
    expect((await complete(carol)).location).toBe('/auth/choose-handle')
  })

  it('signs in anyway when GitHub is cancelled on the second round trip', async () => {
    const browser = openAuthorize('flow-1')
    await clickGithub(browser, ALICE_GH)
    await signInWithCode(browser, 'alice@example.com')
    const toGithub = await connectYes(browser)
    expect(toGithub.location).toMatch(/^https:\/\/github\.com\//)
    // GitHub sends the person back with ?error=access_denied.
    const state = new URL(toGithub.location ?? '').searchParams.get('state')
    const res = await auth.handler(
      new Request(
        `https://auth.example/api/auth/callback/github?error=access_denied&state=${state}`,
        { headers: { cookie: browser.cookie } },
      ),
    )
    const location = res.headers.get('location') ?? ''
    expect(location).toBe(
      '/auth/complete?epds_connect=failed&error=access_denied',
    )
    // A one-line notice, with a way on: the app's redirect has no place for
    // one, so it comes first.
    const notice = await complete(
      browser,
      location.slice('/auth/complete'.length),
    )
    expect(notice.status).toBe(200)
    expect(notice.body).toContain(
      'GitHub was not connected. You can connect it later in account settings.',
    )
    expect(notice.body).toContain('href="/auth/complete"')
    expect(notice.body).toContain('Continue')

    // Continue signs in as usual, without GitHub.
    const done = await complete(browser)
    expect(done.location).toBe('/auth/choose-handle')
    expect(await githubAccountsOf('alice@example.com')).toEqual([])
  })
})

describe('login CSRF and session fixation on the connect step', () => {
  it('connects the identity the finishing browser proves, only if it is the one shown', async () => {
    // The attacker starts a flow and clicks GitHub as themselves, so the
    // flow is waiting to connect the attacker's GitHub.
    const attacker = openAuthorize('flow-1')
    await clickGithub(attacker, { id: 666, login: 'attacker-gh' })
    expect(db.getAuthFlow('flow-1')?.connect?.state).toBe('pending')

    // The victim is made to finish that flow: their browser ends up holding
    // the attacker's flow cookie, and is asked about the attacker's account.
    const victim = new Browser()
    victim.set(FLOW_COOKIE, 'flow-1')
    await signInWithCode(victim, 'victim@example.com')
    const asked = await complete(victim)
    expect(asked.body).toContain('attacker-gh')
    const toGithub = await connectYes(victim)

    // The victim's browser proves the victim's own GitHub identity, which is
    // not the one shown: it is not linked.
    await followToGithub(victim, toGithub.location, {
      id: 5000,
      login: 'victim-gh',
    })

    expect(await githubAccountsOf('victim@example.com')).toEqual([])
    // The attacker's GitHub identity is connected to nobody...
    expect((await users()).map((u) => u.email)).toEqual(['victim@example.com'])
    // ...so it still finds no account.
    const later = openAuthorize('flow-2', 'urn:ietf:params:oauth:request_uri:2')
    expect(
      await clickGithub(later, { id: 666, login: 'attacker-gh' }),
    ).toContain('error=signup_disabled')
  })

  it('refuses a GitHub callback made with the attacker’s state in the victim’s browser', async () => {
    // The attacker has a session of their own and starts the connect step.
    const attacker = openAuthorize('flow-1')
    await clickGithub(attacker, { id: 666, login: 'attacker-gh' })
    await signInWithCode(attacker, 'attacker@example.com')
    const toGithub = await connectYes(attacker)
    const state =
      new URL(toGithub.location ?? '').searchParams.get('state') ?? ''
    setGithubUser({ id: 666, login: 'attacker-gh' })

    // They send the callback URL (their code and state) to the victim, whose
    // browser has its own session and none of the attacker's cookies.
    const victim = new Browser()
    await signInWithCode(victim, 'victim@example.com')
    const result = await githubCallback(auth, { state, cookie: victim.cookie })

    expect(result.location).toContain('error=')
    expect(await githubAccountsOf('victim@example.com')).toEqual([])
    expect(await githubAccountsOf('attacker@example.com')).toEqual([])
  })
})
