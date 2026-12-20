/**
 * A way back to the app from upstream's error page on GET /oauth/authorize.
 *
 * When `@atproto/oauth-provider` cannot act on an authorization request and
 * has no redirect_uri it may send the person to (a request_uri that expired
 * or was never there, a request without client_id, a failed fetch check),
 * it answers with its stock error page: a React app showing "Something went
 * wrong", an error code, "Try again" and "Go back". Neither button leaves the
 * page's own request, so the person is stuck. That page is rendered by the
 * oauth-provider-ui bundle from data in the HTML, with no slot for another
 * link, so there is no supported way to add one to it.
 *
 * This middleware therefore watches the response to GET /oauth/authorize and,
 * when it is that stock error page (a 4xx HTML document that declares the
 * `__errorStatus` hydration value), swaps it for ePDS's own error page, the
 * one auth-service and /oauth/epds-callback already use, with a "Return to
 * <app>" button when the client is known. Everything else, including every
 * other upstream page and every redirect to a client, passes through
 * untouched.
 *
 * The client comes from the request's PAR when it still exists, else from the
 * `client_id` in the query; either way it must have published metadata
 * (resolveStartOverHref). Must be mounted AFTER compression, like the
 * favicon middleware, so `end` sees the raw HTML.
 */
import type { Buffer } from 'node:buffer'
import {
  renderError,
  resolveClientMetadata,
  resolveStartOverHref,
} from '@certified-app/shared'
import type { Logger } from 'pino'

/** Declared by upstream's error-page document, and by no other page. */
const STOCK_ERROR_MARKER = '__errorStatus'

export const AUTHORIZE_ERROR_TITLE = 'Sign-in cannot continue'
export const AUTHORIZE_ERROR_MESSAGE =
  'This sign-in request has expired or can no longer be used. ' +
  'Go back to the app and start signing in again.'

/**
 * The page replaces upstream's, so upstream's script-free CSP is replaced
 * too: our page needs only its inline <style> and the same-origin favicon.
 */
const ERROR_PAGE_CSP =
  "default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; " +
  "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

export function isStockErrorPage(statusCode: number, body: string): boolean {
  return (
    statusCode >= 400 && statusCode < 500 && body.includes(STOCK_ERROR_MARKER)
  )
}

export interface AuthorizeErrorPageRequest {
  method: string
  path: string
  query: Record<string, unknown>
}

export interface AuthorizeErrorPageResponse {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any -- http.ServerResponse.end has complex overloads
  end: (chunk?: any, ...args: any[]) => unknown
  setHeader: (name: string, value: string) => unknown
  removeHeader: (name: string) => void
  statusCode: number
  readonly headersSent: boolean
}

export interface AuthorizeErrorPageDeps {
  /** The client of a PAR request_uri that is still stored. */
  resolveClientIdFromRequestUri?: (
    requestUri: string,
  ) => Promise<string | undefined>
  logger: Pick<Logger, 'error' | 'warn' | 'debug'>
}

/** The client the error page can send the person back to, if any. */
async function resolveReturnTarget(
  query: Record<string, unknown>,
  deps: AuthorizeErrorPageDeps,
): Promise<{ href: string; label: string } | null> {
  const candidates: string[] = []
  const requestUri =
    typeof query.request_uri === 'string' ? query.request_uri : undefined
  if (requestUri && deps.resolveClientIdFromRequestUri) {
    try {
      const fromPar = await deps.resolveClientIdFromRequestUri(requestUri)
      if (fromPar) candidates.push(fromPar)
    } catch (err) {
      // The request is gone, which is usually why we are here.
      deps.logger.debug({ err }, 'authorize error page: no stored request')
    }
  }
  if (typeof query.client_id === 'string') candidates.push(query.client_id)

  for (const clientId of candidates) {
    const href = await resolveStartOverHref(clientId, deps.logger)
    if (!href) continue
    let name: string | undefined
    try {
      name = (await resolveClientMetadata(clientId)).client_name
    } catch {
      // The href resolved, so the metadata was readable a moment ago.
    }
    return { href, label: name ? `Return to ${name}` : 'Return to the app' }
  }
  return null
}

export function createAuthorizeErrorPageMiddleware(
  deps: AuthorizeErrorPageDeps,
) {
  return function authorizeErrorPageMiddleware(
    req: AuthorizeErrorPageRequest,
    res: AuthorizeErrorPageResponse,
    next: () => void,
  ): void {
    if (req.method !== 'GET' || req.path !== '/oauth/authorize') {
      next()
      return
    }

    const origEnd = res.end.bind(res)
    // eslint-disable-next-line @typescript-eslint/no-explicit-any -- http.ServerResponse.end overloads
    res.end = (chunk: any, ...args: any[]) => {
      const body =
        typeof chunk === 'string'
          ? chunk
          : chunk instanceof Uint8Array
            ? (chunk as Buffer).toString('utf-8')
            : null
      if (
        body === null ||
        res.headersSent ||
        !isStockErrorPage(res.statusCode, body)
      ) {
        return origEnd(chunk, ...args)
      }

      // The lookup is async; `end` has to return now. Whatever goes wrong,
      // the person still gets a page.
      void (async () => {
        let target: { href: string; label: string } | null = null
        try {
          target = await resolveReturnTarget(req.query, deps)
        } catch (err) {
          deps.logger.warn({ err }, 'authorize error page: lookup failed')
        }
        const page = renderError(AUTHORIZE_ERROR_MESSAGE, {
          title: AUTHORIZE_ERROR_TITLE,
          startOverHref: target?.href,
          startOverLabel: target?.label,
        })
        res.setHeader('Content-Type', 'text/html; charset=utf-8')
        res.setHeader('Content-Security-Policy', ERROR_PAGE_CSP)
        res.setHeader('Cache-Control', 'no-store')
        res.removeHeader('Content-Length')
        res.removeHeader('ETag')
        origEnd(page)
      })()
      return res
    }

    next()
  }
}
