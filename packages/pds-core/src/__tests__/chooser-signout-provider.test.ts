import {
  createServer,
  request,
  type IncomingMessage,
  type Server,
  type ServerResponse,
} from 'node:http'
import type { AddressInfo } from 'node:net'
import { runInNewContext } from 'node:vm'
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest'
import { oauthMiddleware } from '@atproto/oauth-provider/middleware'
import type { OAuthProvider } from '@atproto/oauth-provider/provider'
import { SIGN_OUT_REQUEST_JS } from '../chooser-enrichment.js'

/**
 * The chooser's "Sign out" link against the real `@atproto/oauth-provider`
 * API router (its validation of fetch mode, site, origin, referrer and CSRF),
 * with only the account store behind it stubbed. The request is the one the
 * injected script builds (SIGN_OUT_REQUEST_JS); `browserSend` stands in for the
 * browser's fetch() by adding the headers a browser derives from the init
 * options and the page: the fetch spec makes Sec-Fetch-Mode "cors" unless
 * `mode` says otherwise. The unit tests that only match script text could not
 * see this: the first version of the link used the default mode and every
 * click was answered 400.
 */

type SignOutRequest = {
  url: string
  init: {
    method: string
    mode?: string
    credentials: string
    headers: Record<string, string>
    body: string
  }
}

const buildRequest = runInNewContext(
  `${SIGN_OUT_REQUEST_JS}; signOutRequest`,
) as (did: string, cookies: string) => SignOutRequest

const DID = 'did:plc:aaaaaaaaaaaaaaaaaaaaaaaa'
const CSRF = 'c'.repeat(24)

describe('chooser Sign out link against the real provider API', () => {
  const signOut = vi.fn(() => Promise.resolve())
  let http: Server
  let origin: string

  beforeAll(async () => {
    http = createServer((req, res) => {
      handler(req, res, () => {
        res.statusCode = 404
        res.end('next')
      })
    })
    await new Promise<void>((r) => http.listen(0, '127.0.0.1', r))
    origin = `http://127.0.0.1:${(http.address() as AddressInfo).port}`
    const stub = {
      issuer: origin,
      metadata: {},
      jwks: { keys: [] },
      customization: {},
      deviceManager: {
        load: () => Promise.resolve({ deviceId: 'dev-1', deviceMetadata: {} }),
      },
      accountManager: { signOut },
    }
    handler = oauthMiddleware(stub as unknown as OAuthProvider, {
      onError: () => {
        /* the 400s are asserted on the response */
      },
    }) as unknown as typeof handler
  })
  afterAll(
    () =>
      new Promise<void>((r) => {
        http.close(() => {
          r()
        })
      }),
  )

  let handler: (
    req: IncomingMessage,
    res: ServerResponse,
    next: () => void,
  ) => void

  /** What a browser sends for fetch(url, init) from `pageUrl` (same origin). */
  function browserSend(
    pageUrl: string,
    cookies: string,
    { url, init }: SignOutRequest,
  ): Promise<{ status: number; body: string }> {
    return new Promise((resolve, reject) => {
      const req = request(
        origin + url,
        {
          method: init.method,
          headers: {
            ...init.headers,
            cookie: cookies,
            origin,
            referer: pageUrl,
            'sec-fetch-mode': init.mode ?? 'cors',
            'sec-fetch-site': 'same-origin',
            'sec-fetch-dest': 'empty',
          },
        },
        (res) => {
          let body = ''
          res.on('data', (c: Buffer) => {
            body += c.toString()
          })
          res.on('end', () => {
            resolve({ status: res.statusCode ?? 0, body })
          })
        },
      )
      req.on('error', reject)
      req.end(init.body)
    })
  }

  const cookies = `csrf-token=${CSRF}; dev-id=x`
  const chooserUrl = () =>
    `${origin}/oauth/authorize?request_uri=urn%3Aietf%3Aparams%3Aoauth%3Arequest_uri%3Areq-0123456789abcdef0123456789abcdef&client_id=https%3A%2F%2Fapp.example%2Fclient.json`

  it('signs out exactly the account named, from the authorize page', async () => {
    signOut.mockClear()
    const res = await browserSend(
      chooserUrl(),
      cookies,
      buildRequest(DID, cookies),
    )
    expect(res.status).toBe(200)
    expect(JSON.parse(res.body)).toEqual({ success: true })
    expect(signOut).toHaveBeenCalledTimes(1)
    expect(signOut).toHaveBeenCalledWith('dev-1', DID)
  })

  it('signs out from the /account page too', async () => {
    signOut.mockClear()
    const res = await browserSend(
      `${origin}/account`,
      cookies,
      buildRequest(DID, cookies),
    )
    expect(res.status).toBe(200)
    expect(signOut).toHaveBeenCalledWith('dev-1', DID)
  })

  it('is refused, and signs nobody out, when the fetch is not same-origin mode', async () => {
    signOut.mockClear()
    const req = buildRequest(DID, cookies)
    delete req.init.mode // a plain fetch(): the browser sends Sec-Fetch-Mode: cors
    const res = await browserSend(chooserUrl(), cookies, req)
    expect(res.status).toBe(400)
    expect(res.body).toContain('sec-fetch-mode')
    expect(signOut).not.toHaveBeenCalled()
  })

  it('is refused when the CSRF header does not echo the cookie', async () => {
    signOut.mockClear()
    const res = await browserSend(
      chooserUrl(),
      cookies,
      buildRequest(DID, 'csrf-token=' + 'd'.repeat(24)),
    )
    expect(res.status).toBe(400)
    expect(signOut).not.toHaveBeenCalled()
  })
})
