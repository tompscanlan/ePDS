/**
 * The error page upstream @atproto/oauth-provider shows on GET /oauth/authorize
 * ("Something went wrong ... invalid_request", with "Try again" and "Go back"
 * only) is replaced by ePDS's own error page with a way back to the app.
 *
 * The stand-in for upstream below declares the same `__errorStatus` /
 * `__errorData` hydration values the real page does (observed by mounting the
 * real router for a request_uri without client_id: 400, text/html,
 * `{"error":"invalid_request","error_description":"Invalid request
 * parameters: Required at query.client_id"}`). Only the surrounding document
 * is simplified.
 */
import type { AddressInfo } from 'node:net'
import express from 'express'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { _seedClientMetadataCacheForTest } from '@certified-app/shared'
import {
  createAuthorizeErrorPageMiddleware,
  isStockErrorPage,
  AUTHORIZE_ERROR_MESSAGE,
  AUTHORIZE_ERROR_TITLE,
} from '../authorize-error-page.js'

const CLIENT_ID = 'https://stock-error-app.example.com/client-metadata.json'
const OTHER_CLIENT_ID = 'https://other-error-app.example.com/m.json'
const STOCK_PAGE = `<!DOCTYPE html><html><head><title>PDS</title><script>window["__errorStatus"]=JSON.parse("400");window["__errorData"]=JSON.parse("{\\"error\\":\\"invalid_request\\"}");document.currentScript.remove();</script></head><body><div id="root"></div></body></html>`

describe('isStockErrorPage', () => {
  it('is a 4xx page that declares the error hydration value', () => {
    expect(isStockErrorPage(400, STOCK_PAGE)).toBe(true)
    expect(isStockErrorPage(404, STOCK_PAGE)).toBe(true)
  })

  it('is not a success page, a server error or any other document', () => {
    expect(isStockErrorPage(200, STOCK_PAGE)).toBe(false)
    expect(isStockErrorPage(500, STOCK_PAGE)).toBe(false)
    expect(isStockErrorPage(400, '<html>consent</html>')).toBe(false)
  })
})

describe('GET /oauth/authorize error page', () => {
  let server: ReturnType<ReturnType<typeof express>['listen']>
  let base: string
  let upstream: express.RequestHandler
  let clientOfRequestUri: (uri: string) => Promise<string | undefined>
  const logger = { error: vi.fn(), warn: vi.fn(), debug: vi.fn() }

  beforeEach(async () => {
    _seedClientMetadataCacheForTest(CLIENT_ID, {
      client_name: 'Stock Error App',
      client_uri: 'https://stock-error-app.example.com/',
    })
    _seedClientMetadataCacheForTest(OTHER_CLIENT_ID, {
      client_name: 'Other App',
      client_uri: 'https://other-error-app.example.com/',
    })
    upstream = (_req, res) => {
      res.status(400).type('html').send(STOCK_PAGE)
    }
    clientOfRequestUri = () => Promise.resolve(undefined)
    const app = express()
    app.use(
      createAuthorizeErrorPageMiddleware({
        resolveClientIdFromRequestUri: (uri) => clientOfRequestUri(uri),
        logger,
      }),
    )
    app.use((req, res, next) => {
      upstream(req, res, next)
    })
    server = app.listen(0, '127.0.0.1')
    await new Promise<void>((resolve) => {
      server.once('listening', resolve)
    })
    base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  })

  afterEach(async () => {
    await new Promise<void>((resolve) => {
      server.close(() => {
        resolve()
      })
    })
    vi.clearAllMocks()
  })

  const authorize = (query: string, init?: RequestInit) =>
    fetch(`${base}/oauth/authorize?${query}`, init)

  it("replaces upstream's page and offers Return to <app> for the client in the query", async () => {
    const res = await authorize(
      `client_id=${encodeURIComponent(CLIENT_ID)}&request_uri=urn:x:gone`,
    )
    const html = await res.text()

    expect(res.status).toBe(400)
    expect(res.headers.get('content-type')).toContain('text/html')
    expect(res.headers.get('cache-control')).toBe('no-store')
    expect(res.headers.get('content-security-policy')).toContain(
      "style-src 'unsafe-inline'",
    )
    expect(html).not.toContain('__errorStatus')
    expect(html).toContain(AUTHORIZE_ERROR_TITLE)
    expect(html).toContain(AUTHORIZE_ERROR_MESSAGE)
    expect(html).toMatch(
      /<a class="start-over" href="https:\/\/stock-error-app\.example\.com\/"[^>]*>Return to Stock Error App<\/a>/,
    )
  })

  it('finds the client from the stored request when the query has no client_id', async () => {
    clientOfRequestUri = (uri) =>
      Promise.resolve(uri === 'urn:x:live' ? CLIENT_ID : undefined)

    const html = await (await authorize('request_uri=urn:x:live')).text()

    expect(html).toContain('Return to Stock Error App')
  })

  it("prefers the stored request's client over the query's", async () => {
    clientOfRequestUri = () => Promise.resolve(CLIENT_ID)

    const html = await (
      await authorize(
        `client_id=${encodeURIComponent(OTHER_CLIENT_ID)}&request_uri=urn:x:live`,
      )
    ).text()

    expect(html).toContain('Return to Stock Error App')
    expect(html).not.toContain('Other App')
  })

  it('still explains, with no button, when no client can be found', async () => {
    clientOfRequestUri = () => Promise.reject(new Error('Unknown request_uri'))

    const res = await authorize('request_uri=urn:x:gone')
    const html = await res.text()

    expect(res.status).toBe(400)
    expect(html).toContain(AUTHORIZE_ERROR_MESSAGE)
    expect(html).not.toContain('class="start-over"')
  })

  it('does not send the person to a client_id that publishes no metadata', async () => {
    const res = await authorize(
      `client_id=${encodeURIComponent('not a url')}&request_uri=urn:x:gone`,
    )

    expect(await res.text()).not.toContain('class="start-over"')
  })

  it('leaves a redirect to the client alone', async () => {
    upstream = (_req, res) => {
      res.redirect(
        303,
        'https://stock-error-app.example.com/cb?error=access_denied',
      )
    }

    const res = await authorize('request_uri=urn:x:gone', {
      redirect: 'manual',
    })

    expect(res.status).toBe(303)
    expect(res.headers.get('location')).toContain('error=access_denied')
  })

  it.each([
    ['a consent page', 200, '<html><body>consent</body></html>'],
    ['a server error page', 500, STOCK_PAGE],
  ])('leaves %s alone', async (_label, status, body) => {
    upstream = (_req, res) => {
      res.status(status).type('html').send(body)
    }

    const res = await authorize('request_uri=urn:x:live')

    expect(res.status).toBe(status)
    expect(await res.text()).toBe(body)
  })

  it('leaves other paths alone', async () => {
    const res = await fetch(`${base}/oauth/authorize/redirect`)

    expect(await res.text()).toBe(STOCK_PAGE)
  })
})
