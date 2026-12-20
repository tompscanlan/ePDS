/**
 * Drive a GitHub sign-in or link through a real better-auth instance with
 * GitHub's endpoints stubbed: the token endpoint (github.com) and the
 * profile endpoints (api.github.com). Like the OpenStreetMap helper, but
 * GitHub is a plain OAuth 2 provider, so there is no ID token to sign.
 */
import { expect, vi } from 'vitest'

export const GITHUB_TEST_ENV = {
  GITHUB_CLIENT_ID: 'github-client-id',
  GITHUB_CLIENT_SECRET: 'github-client-secret',
}

/** The GitHub user the stubbed endpoints answer for next. */
export interface GithubTestUser {
  id: number
  login: string
  /** A public email on the profile, as GitHub shows one when the user set it. */
  email?: string | null
  /** What `GET /user/emails` answers; undefined answers 404 (no `user:email` scope). */
  emails?: Array<{ email: string; primary: boolean; verified: boolean }>
}

const next: { user: GithubTestUser } = { user: { id: 1001, login: 'alice' } }

/**
 * The GitHub user the stubbed endpoints answer for from now on, for a test
 * that gets the provider URL from the code under test instead of starting
 * the sign-in itself.
 */
export function setGithubUser(user: GithubTestUser): void {
  next.user = user
}

/** Every request the stubs saw, as `METHOD url`, for the test that asks. */
export const githubRequests: string[] = []

/**
 * Stub the GitHub endpoints for the whole test; undo with
 * `vi.unstubAllGlobals()`.
 */
export function stubGithub(): void {
  githubRequests.length = 0
  const realFetch = globalThis.fetch.bind(globalThis)
  vi.stubGlobal(
    'fetch',
    vi.fn((input: Parameters<typeof fetch>[0], init?: RequestInit) => {
      const url =
        input instanceof URL
          ? input.href
          : typeof input === 'string'
            ? input
            : input.url
      const method =
        init?.method ?? (input instanceof Request ? input.method : 'GET')
      if (url === 'https://github.com/login/oauth/access_token') {
        githubRequests.push(`${method} ${url}`)
        return Promise.resolve(
          Response.json({
            access_token: 'gho_test-access-token',
            token_type: 'bearer',
            // What GitHub answers for an app that asked for no scope.
            scope: '',
          }),
        )
      }
      if (url === 'https://api.github.com/user') {
        githubRequests.push(`${method} ${url}`)
        const { id, login, email } = next.user
        return Promise.resolve(
          Response.json({
            id,
            login,
            name: login,
            email: email ?? null,
            avatar_url: 'https://avatars.example/u.png',
          }),
        )
      }
      if (url === 'https://api.github.com/user/emails') {
        githubRequests.push(`${method} ${url}`)
        return Promise.resolve(
          next.user.emails
            ? Response.json(next.user.emails)
            : Response.json({ message: 'Not Found' }, { status: 404 }),
        )
      }
      return realFetch(input, init)
    }),
  )
}

/** The part of a better-auth instance these helpers use. */
interface AuthHandler {
  handler: (request: Request) => Promise<Response>
}

function cookiePairs(res: Response): string[] {
  return res.headers.getSetCookie().map((c) => c.split(';')[0])
}

/**
 * Start a GitHub sign-in (`/sign-in/social`) or, with a session
 * `cookie`, a link (`/link-social`), as the login page and the connect step
 * do. The next stubbed GitHub answer is for `user`.
 */
export async function startGithub(
  auth: AuthHandler,
  opts: {
    user: GithubTestUser
    sessionCookie?: string
    /** The browser's other cookies, sent with a sign-in (not a link). */
    browserCookie?: string
    callbackURL?: string
    errorCallbackURL?: string
  },
): Promise<{ state: string; cookie: string; authorizationUrl: URL }> {
  const linking = opts.sessionCookie !== undefined
  const res = await auth.handler(
    new Request(
      `https://auth.example/api/auth/${linking ? 'link-social' : 'sign-in/social'}`,
      {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          origin: 'https://auth.example',
          ...(linking
            ? { cookie: opts.sessionCookie }
            : opts.browserCookie
              ? { cookie: opts.browserCookie }
              : {}),
        },
        body: JSON.stringify({
          provider: 'github',
          callbackURL: opts.callbackURL ?? '/auth/complete',
          errorCallbackURL:
            opts.errorCallbackURL ??
            '/auth/complete?epds_social_provider=github',
        }),
      },
    ),
  )
  expect(res.status).toBe(200)
  const { url } = (await res.json()) as { url: string }
  const authorizationUrl = new URL(url)
  setGithubUser(opts.user)
  const cookie = [
    ...(opts.sessionCookie ? [opts.sessionCookie] : []),
    ...cookiePairs(res),
  ].join('; ')
  return {
    state: authorizationUrl.searchParams.get('state') ?? '',
    cookie,
    authorizationUrl,
  }
}

/**
 * GET /callback/github for a started sign-in or link; resolves to the
 * redirect target and the cookies better-auth set. `cookie` replaces the
 * browser's cookies (for a callback that arrives in another browser).
 */
export async function githubCallback(
  auth: AuthHandler,
  started: { state: string; cookie: string },
  opts: { cookie?: string } = {},
): Promise<{ location: string | null; cookie: string }> {
  const res = await auth.handler(
    new Request(
      `https://auth.example/api/auth/callback/github?code=c&state=${started.state}`,
      { headers: { cookie: opts.cookie ?? started.cookie } },
    ),
  )
  expect(res.status).toBe(302)
  return {
    location: res.headers.get('location'),
    cookie: cookiePairs(res).join('; '),
  }
}
