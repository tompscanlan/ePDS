/**
 * GitHub sign-in and linking through a real better-auth instance with
 * ePDS's provider config, linking options, link guard and database hooks,
 * and GitHub's endpoints stubbed (see __helpers__/github-sign-in.ts).
 *
 * Pins the rule GitHub is built under: a GitHub login is never matched to
 * an account by the email GitHub reports. It only ever signs in to an
 * account it was explicitly connected to from a live session, matched by
 * GitHub's numeric user id, and it never creates a user.
 */
import Database from 'better-sqlite3'
import { betterAuth } from 'better-auth'
import { createAuthMiddleware } from 'better-auth/api'
import { getMigrations } from 'better-auth/db/migration'
import { testUtils } from 'better-auth/plugins'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import {
  buildSocialProviders,
  connectOnlyAccountLinking,
  databaseHooks,
  LINK_PROVIDER_NOT_ALLOWED,
  refuseNonConnectOnlyLink,
} from '../better-auth.js'
import { GITHUB_PLACEHOLDER_EMAIL_DOMAIN } from '../lib/github.js'
import {
  GITHUB_TEST_ENV,
  githubCallback,
  startGithub,
  stubGithub,
  type GithubTestUser,
} from './__helpers__/github-sign-in.js'

async function makeAuth() {
  const auth = betterAuth({
    secret: 'test-secret-test-secret-test-secret',
    baseURL: 'https://auth.example',
    basePath: '/api/auth',
    database: new Database(':memory:'),
    databaseHooks,
    account: { accountLinking: connectOnlyAccountLinking(['github']) },
    hooks: {
      before: createAuthMiddleware((ctx) => {
        refuseNonConnectOnlyLink(['github'], ctx.path, ctx.body)
        return Promise.resolve()
      }),
    },
    socialProviders: buildSocialProviders({
      ...GITHUB_TEST_ENV,
      GOOGLE_CLIENT_ID: 'google-client-id',
      GOOGLE_CLIENT_SECRET: 'google-client-secret',
    }),
    plugins: [testUtils()],
  })
  const { runMigrations } = await getMigrations(auth.options)
  await runMigrations()
  return auth
}

type Auth = Awaited<ReturnType<typeof makeAuth>>

/** A user who proved `email` with an email code, and their session cookie. */
async function signedInUser(auth: Auth, email: string) {
  const { test } = await auth.$context
  const user = await test.saveUser(
    test.createUser({ email, emailVerified: true }),
  )
  const { headers } = await test.login({ userId: user.id })
  return { user, cookie: headers.get('cookie') ?? '' }
}

async function sessionEmail(auth: Auth, cookie: string) {
  const session = await auth.api.getSession({ headers: { cookie } })
  return session?.user.email ?? null
}

async function userCount(auth: Auth) {
  const { internalAdapter } = await auth.$context
  return (await internalAdapter.listUsers()).length
}

async function accountsOf(auth: Auth, userId: string) {
  const { internalAdapter } = await auth.$context
  return internalAdapter.findAccounts(userId)
}

const ALICE_GH: GithubTestUser = { id: 583231, login: 'alice-gh' }

beforeEach(() => {
  stubGithub()
})

afterEach(() => {
  vi.unstubAllGlobals()
})

describe('GitHub authorization URL (real better-auth)', () => {
  it('goes to github.com asking for no scope, with PKCE', async () => {
    const auth = await makeAuth()
    const { authorizationUrl } = await startGithub(auth, { user: ALICE_GH })
    expect(authorizationUrl.origin).toBe('https://github.com')
    expect(authorizationUrl.pathname).toBe('/login/oauth/authorize')
    // Not read:user, not user:email: no scope parameter at all.
    expect(authorizationUrl.searchParams.has('scope')).toBe(false)
    expect(authorizationUrl.searchParams.get('code_challenge_method')).toBe(
      'S256',
    )
  })

  it('always shows GitHub’s account picker', async () => {
    const auth = await makeAuth()
    const { authorizationUrl } = await startGithub(auth, { user: ALICE_GH })
    expect(authorizationUrl.searchParams.get('prompt')).toBe('select_account')
  })
})

describe('GitHub sign-in without a connected account', () => {
  it('is refused with signup_disabled and creates no user and no session', async () => {
    const auth = await makeAuth()
    const started = await startGithub(auth, { user: ALICE_GH })
    const { location, cookie } = await githubCallback(auth, started)
    expect(location).toBe(
      '/auth/complete?epds_social_provider=github&error=signup_disabled',
    )
    expect(await userCount(auth)).toBe(0)
    expect(await sessionEmail(auth, cookie)).toBeNull()
    expect(cookie).not.toContain('session_token')
  })

  it('does not sign in or link to a member whose email GitHub reports as verified', async () => {
    const auth = await makeAuth()
    const alice = await signedInUser(auth, 'alice@example.com')
    // The worst case: GitHub shows this address on the profile and says it
    // is the primary, verified one.
    const stranger: GithubTestUser = {
      id: 999,
      login: 'not-alice',
      email: 'alice@example.com',
      emails: [{ email: 'alice@example.com', primary: true, verified: true }],
    }
    const { location, cookie } = await githubCallback(
      auth,
      await startGithub(auth, { user: stranger }),
    )
    expect(location).toBe(
      '/auth/complete?epds_social_provider=github&error=signup_disabled',
    )
    expect(await sessionEmail(auth, cookie)).toBeNull()
    expect(await userCount(auth)).toBe(1)
    expect(await accountsOf(auth, alice.user.id)).toEqual([])
    // The same GitHub id later still finds nothing to sign in to.
    const again = await githubCallback(
      auth,
      await startGithub(auth, { user: stranger }),
    )
    expect(await sessionEmail(auth, again.cookie)).toBeNull()
  })

  it('never joins an existing user, even one holding a placeholder-domain address', async () => {
    const auth = await makeAuth()
    await signedInUser(auth, 'alice@example.com')
    await signedInUser(auth, `583231@${GITHUB_PLACEHOLDER_EMAIL_DOMAIN}`)
    const { location, cookie } = await githubCallback(
      auth,
      await startGithub(auth, { user: ALICE_GH }),
    )
    expect(location).toContain('error=signup_disabled')
    expect(await sessionEmail(auth, cookie)).toBeNull()
    expect(await userCount(auth)).toBe(2)
  })
})

describe('Connecting GitHub from a signed-in session', () => {
  it('links the identity, which then signs in to that user by GitHub id', async () => {
    const auth = await makeAuth()
    const alice = await signedInUser(auth, 'alice@example.com')

    const link = await startGithub(auth, {
      user: ALICE_GH,
      sessionCookie: alice.cookie,
      callbackURL: '/auth/complete',
    })
    expect((await githubCallback(auth, link)).location).toBe('/auth/complete')

    // Back from GitHub under a new username, with an unrelated email.
    const signIn = await startGithub(auth, {
      user: { id: 583231, login: 'alice-renamed', email: 'other@example.net' },
    })
    const { location, cookie } = await githubCallback(auth, signIn)
    expect(location).toBe('/auth/complete')
    expect(await sessionEmail(auth, cookie)).toBe('alice@example.com')

    // Neither sign-in touched the user's own email or verification.
    const { internalAdapter } = await auth.$context
    const stored = await internalAdapter.findUserById(alice.user.id)
    expect(stored?.email).toBe('alice@example.com')
    expect(stored?.emailVerified).toBe(true)
    expect(await userCount(auth)).toBe(1)
  })

  it('stores the GitHub numeric id as the account key, whatever the username', async () => {
    const auth = await makeAuth()
    const alice = await signedInUser(auth, 'alice@example.com')
    await githubCallback(
      auth,
      await startGithub(auth, { user: ALICE_GH, sessionCookie: alice.cookie }),
    )
    await githubCallback(
      auth,
      await startGithub(auth, { user: { ...ALICE_GH, login: 'renamed' } }),
    )
    const github = (await accountsOf(auth, alice.user.id)).filter(
      (a) => a.providerId === 'github',
    )
    expect(github.map((a) => a.accountId)).toEqual(['583231'])
    // The account row is where better-auth keeps GitHub's access token
    // (there is no option to skip it); ePDS reads none of it.
  })

  it('does not move an identity already connected to another user', async () => {
    const auth = await makeAuth()
    const alice = await signedInUser(auth, 'alice@example.com')
    const bob = await signedInUser(auth, 'bob@example.com')
    await githubCallback(
      auth,
      await startGithub(auth, { user: ALICE_GH, sessionCookie: alice.cookie }),
    )

    const { location } = await githubCallback(
      auth,
      await startGithub(auth, {
        user: ALICE_GH,
        sessionCookie: bob.cookie,
        errorCallbackURL: '/auth/complete?epds_connect=failed',
      }),
    )
    expect(location).toMatch(
      /^\/auth\/complete\?epds_connect=failed&error=account_already_linked/,
    )
    expect(await accountsOf(auth, bob.user.id)).toEqual([])

    const signIn = await githubCallback(
      auth,
      await startGithub(auth, { user: ALICE_GH }),
    )
    expect(await sessionEmail(auth, signIn.cookie)).toBe('alice@example.com')
  })

  it('refuses a link whose session ended before GitHub returned', async () => {
    const auth = await makeAuth()
    const alice = await signedInUser(auth, 'alice@example.com')
    const link = await startGithub(auth, {
      user: ALICE_GH,
      sessionCookie: alice.cookie,
      errorCallbackURL: '/auth/complete?epds_connect=failed',
    })
    await auth.api.signOut({ headers: { cookie: alice.cookie } })
    const { location } = await githubCallback(auth, link)
    expect(location).toContain('epds_connect=failed&error=')
    expect(await accountsOf(auth, alice.user.id)).toEqual([])
  })

  it('refuses a callback that arrives in a browser that did not start the link', async () => {
    const auth = await makeAuth()
    const victim = await signedInUser(auth, 'victim@example.com')
    // The attacker starts a link as the attacker and sends the callback URL
    // (with the attacker's GitHub code and state) to the victim's browser.
    const attacker = await signedInUser(auth, 'attacker@example.com')
    const link = await startGithub(auth, {
      user: { id: 666, login: 'attacker-gh' },
      sessionCookie: attacker.cookie,
    })
    const { location } = await githubCallback(auth, link, {
      cookie: victim.cookie,
    })
    expect(location).toContain('error=')
    expect(await accountsOf(auth, victim.user.id)).toEqual([])
    expect(await accountsOf(auth, attacker.user.id)).toEqual([])
  })

  it('refuses explicit linking of a provider that is not connect-only', async () => {
    const auth = await makeAuth()
    const alice = await signedInUser(auth, 'alice@example.com')
    const res = await auth.handler(
      new Request('https://auth.example/api/auth/link-social', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          origin: 'https://auth.example',
          cookie: alice.cookie,
        },
        body: JSON.stringify({ provider: 'google', callbackURL: '/account' }),
      }),
    )
    expect(res.status).toBe(403)
    expect(((await res.json()) as { code?: string }).code).toBe(
      LINK_PROVIDER_NOT_ALLOWED,
    )
  })
})
