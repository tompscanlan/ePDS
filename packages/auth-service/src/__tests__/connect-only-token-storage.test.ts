/**
 * Provider tokens on the account row, on the production better-auth
 * instance (createBetterAuth) with GitHub's and Google's endpoints stubbed.
 *
 * better-auth writes the access, refresh and ID tokens a provider returns
 * onto the account row, when the account is linked and again at every
 * sign-in. ePDS uses a connect-only provider (GitHub) only to learn the
 * provider's stable user id, so it keeps none of them (the
 * `databaseHooks.account` hooks in better-auth.ts). Google is unchanged.
 */
import { getMigrations } from 'better-auth/db/migration'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { EpdsDb } from '@certified-app/shared'
import { createBetterAuth } from '../better-auth.js'
import type { EmailSender } from '../email/sender.js'
import {
  GITHUB_TEST_ENV,
  githubCallback,
  githubRequests,
  startGithub,
  stubGithub,
} from './__helpers__/github-sign-in.js'
import {
  OSM_TEST_ENV,
  openStreetMapCallback,
  startOpenStreetMap,
  stubOpenStreetMap,
} from './__helpers__/osm-sign-in.js'
import {
  googleCallback,
  startGoogleSignIn,
  stubGoogleToken,
} from './__helpers__/google-sign-in.js'

const codes = new Map<string, string>()
const emailSender = {
  sendOtpCode: vi.fn((opts: { to: string; code: string }) => {
    codes.set(opts.to, opts.code)
    return Promise.resolve()
  }),
} as unknown as EmailSender

let db: EpdsDb
let auth: Awaited<ReturnType<typeof makeAuth>>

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
  vi.stubEnv('GOOGLE_CLIENT_ID', 'google-client-id')
  vi.stubEnv('GOOGLE_CLIENT_SECRET', 'google-client-secret')
  for (const [key, value] of Object.entries(GITHUB_TEST_ENV)) {
    vi.stubEnv(key, value)
  }
  db = new EpdsDb(':memory:')
  auth = await makeAuth()
})

afterEach(() => {
  db.close()
  vi.unstubAllEnvs()
  vi.unstubAllGlobals()
  codes.clear()
})

/** A session cookie for `email`, from an emailed code. */
async function sessionCookieFor(email: string): Promise<string> {
  await auth.api.sendVerificationOTP({ body: { email, type: 'sign-in' } })
  const { headers } = await auth.api.signInEmailOTP({
    body: { email, otp: codes.get(email) ?? '' },
    returnHeaders: true,
  })
  return headers
    .getSetCookie()
    .map((c) => c.split(';')[0])
    .join('; ')
}

async function accountRows(providerId: string) {
  const { adapter } = await auth.$context
  const rows = await adapter.findMany<Record<string, unknown>>({
    model: 'account',
  })
  return rows.filter((row) => row.providerId === providerId)
}

const TOKEN_FIELDS = ['accessToken', 'refreshToken', 'idToken'] as const

describe('GitHub, a connect-only provider', () => {
  it('keeps no token when it is linked, nor at a later sign-in', async () => {
    const cookie = await sessionCookieFor('alice@example.com')
    stubGithub()

    // Linked from a session that proved the email.
    const link = await startGithub(auth, {
      user: { id: 583231, login: 'alice-gh' },
      sessionCookie: cookie,
    })
    await githubCallback(auth, link)
    // GitHub did hand ePDS an access token...
    expect(githubRequests).toContain(
      'POST https://github.com/login/oauth/access_token',
    )
    const [linked] = await accountRows('github')
    expect(linked).toMatchObject({ accountId: '583231' })
    // ...and none of it was stored.
    for (const field of TOKEN_FIELDS) expect(linked[field] ?? null).toBeNull()

    // A later sign-in finds the account by its id and rewrites the row's
    // tokens, which stay empty.
    githubRequests.length = 0
    const again = await startGithub(auth, {
      user: { id: 583231, login: 'alice-gh' },
    })
    expect((await githubCallback(auth, again)).location).toBe('/auth/complete')
    expect(githubRequests).toContain(
      'POST https://github.com/login/oauth/access_token',
    )
    const rows = await accountRows('github')
    expect(rows).toHaveLength(1)
    for (const field of TOKEN_FIELDS) expect(rows[0][field] ?? null).toBeNull()
  })

  it('still links and signs in by the numeric id', async () => {
    const cookie = await sessionCookieFor('alice@example.com')
    stubGithub()
    const link = await startGithub(auth, {
      user: { id: 42, login: 'bob-gh' },
      sessionCookie: cookie,
    })
    await githubCallback(auth, link)
    const again = await startGithub(auth, {
      user: { id: 42, login: 'renamed' },
    })
    const done = await githubCallback(auth, again)
    expect(done.location).toBe('/auth/complete')
    expect(done.cookie).toContain('session_token')
  })
})

describe('OpenStreetMap, the other connect-only provider', () => {
  it('keeps no token, not even its ID token, when linked or signed in', async () => {
    for (const [key, value] of Object.entries(OSM_TEST_ENV)) {
      vi.stubEnv(key, value)
    }
    stubOpenStreetMap()
    auth = await makeAuth()
    const cookie = await sessionCookieFor('alice@example.com')

    const linked = await openStreetMapCallback(
      auth,
      await startOpenStreetMap(auth, { sub: '1001', sessionCookie: cookie }),
    )
    expect(linked.location).toBe('/account?osm=connected')
    const signedIn = await openStreetMapCallback(
      auth,
      await startOpenStreetMap(auth, { sub: '1001' }),
    )
    expect(signedIn.location).toBe('/auth/complete')

    const rows = await accountRows('openstreetmap')
    expect(rows).toHaveLength(1)
    for (const field of TOKEN_FIELDS) expect(rows[0][field] ?? null).toBeNull()
  })
})

describe('Google, left as it was', () => {
  it('still stores its tokens', async () => {
    const { state, cookie } = await startGoogleSignIn(auth)
    stubGoogleToken({ email: 'alice@gmail.com', email_verified: true })
    expect(await googleCallback(auth, `code=c&state=${state}`, cookie)).toBe(
      '/auth/complete',
    )
    const [row] = await accountRows('google')
    expect(row.accessToken).toBeTruthy()
    expect(row.idToken).toBeTruthy()
  })
})
