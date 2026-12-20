import { runInNewContext } from 'node:vm'
import { describe, expect, it, vi } from 'vitest'
import {
  ANOTHER_ACCOUNT_URL_JS,
  appendScriptHashToCsp,
  buildChooserEnrichmentScript,
  createChooserEnrichmentMiddleware,
  injectHandleModeMeta,
  injectScriptIntoHead,
  isChooserRequest,
  MATCH_CHOOSER_ROW_JS,
  sha256Base64,
  SIGN_OUT_REQUEST_JS,
} from '../chooser-enrichment.js'

describe('buildChooserEnrichmentScript (HYPER-268)', () => {
  it('captures both hydration globals (__sessions, __deviceSessions) via accessors', () => {
    const script = buildChooserEnrichmentScript()
    // Upstream uses __sessions on /oauth/authorize (inline chooser) and
    // __deviceSessions on /account (standalone account SPA). The script
    // must intercept BOTH with defineProperty setters so neither path
    // slips through untouched — missing this is how early iterations of
    // HYPER-268 rendered a plain handle-only chooser in browsers.
    expect(script).toContain("interceptGlobal('__deviceSessions')")
    expect(script).toContain("interceptGlobal('__sessions')")
    expect(script).toContain('Object.defineProperty(window, name')
    expect(script).toContain(
      'configurable: true, enumerable: true, writable: true',
    )
  })

  it('indexes current Account identifiers with legacy fallbacks', () => {
    const script = buildChooserEnrichmentScript()

    expect(script).toContain('var handle = a.handle || a.preferred_username;')
    expect(script).toContain('var did = a.did || a.sub;')
    expect(script).toContain(
      "var info = { email: a.email || '', did: did || '' };",
    )
    expect(script).toContain('if (handle) byHandle[handle] = info;')
    expect(script).toContain('if (did) byDid[did] = info;')
  })

  it('is deterministic', () => {
    expect(buildChooserEnrichmentScript()).toBe(buildChooserEnrichmentScript())
  })
})

describe('which account a chooser row names', () => {
  type Info = { email: string; did: string }
  const match = runInNewContext(`${MATCH_CHOOSER_ROW_JS}; matchChooserRow`) as (
    own: string,
    byHandle: Record<string, Info>,
    byDid: Record<string, Info>,
  ) => Info | null
  const al: Info = { email: 'al@example.com', did: 'did:plc:al' }
  const val: Info = { email: 'val@example.com', did: 'did:plc:val' }
  const byHandle = Object.assign(Object.create(null) as Record<string, Info>, {
    'al.pds.test': al,
    'val.pds.test': val,
  })
  const byDid = Object.assign(Object.create(null) as Record<string, Info>, {
    'did:plc:al': al,
    'did:plc:val': val,
  })

  it('is the script’s own matcher, not a copy', () => {
    const script = buildChooserEnrichmentScript()
    expect(script).toContain(MATCH_CHOOSER_ROW_JS)
    expect(script).toContain('matchChooserRow(own, byHandle, byDid)')
    expect(script).not.toContain('own.indexOf(')
  })

  it('does not take val.pds.test for al.pds.test, in either order', () => {
    expect(match('val.pds.test', byHandle, byDid)).toBe(val)
    expect(match('al.pds.test', byHandle, byDid)).toBe(al)
    const reversed = Object.assign(
      Object.create(null) as Record<string, Info>,
      {
        'val.pds.test': val,
        'al.pds.test': al,
      },
    )
    expect(match('val.pds.test', reversed, byDid)).toBe(val)
  })

  it('takes the handle with spaces around it and a leading @', () => {
    expect(match('  @val.pds.test\n', byHandle, byDid)).toBe(val)
  })

  it('takes a DID exactly too', () => {
    expect(match('did:plc:val', byHandle, byDid)).toBe(val)
  })

  it('takes nothing for a part of a handle or text around one', () => {
    expect(match('xval.pds.test', byHandle, byDid)).toBeNull()
    expect(match('val.pds.test.evil', byHandle, byDid)).toBeNull()
    expect(match('Sign in as val.pds.test', byHandle, byDid)).toBeNull()
    expect(match('l.pds.test', byHandle, byDid)).toBeNull()
    expect(match('@@val.pds.test', byHandle, byDid)).toBeNull()
    expect(match('', byHandle, byDid)).toBeNull()
    expect(match('__proto__', byHandle, byDid)).toBeNull()
  })
})

describe('sha256Base64', () => {
  it('produces a stable SHA256 base64 hash', () => {
    // Known value for the empty string.
    expect(sha256Base64('')).toBe(
      '47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=',
    )
  })

  it('returns a different hash for different inputs', () => {
    expect(sha256Base64('foo')).not.toBe(sha256Base64('bar'))
  })
})

describe('appendScriptHashToCsp (HYPER-268)', () => {
  const hash = 'abc123=='

  it('appends the hash to an existing script-src directive', () => {
    const csp =
      "default-src 'none'; script-src 'self' 'sha256-xyz='; style-src 'self'"
    const result = appendScriptHashToCsp(csp, hash)
    expect(result).toBe(
      "default-src 'none'; script-src 'self' 'sha256-xyz=' 'sha256-abc123=='; style-src 'self'",
    )
  })

  it('leaves other directives untouched', () => {
    const csp = "default-src 'none'; script-src 'self'; style-src 'self'"
    const result = appendScriptHashToCsp(csp, hash)
    expect(result).toContain("default-src 'none'")
    expect(result).toContain("style-src 'self'")
  })

  it('adds a fresh script-src clause when none exists', () => {
    const csp = "default-src 'none'"
    const result = appendScriptHashToCsp(csp, hash)
    expect(result).toBe("default-src 'none'; script-src 'sha256-abc123=='")
  })

  it('handles a CSP that already ends with a semicolon', () => {
    const csp = "default-src 'none';"
    const result = appendScriptHashToCsp(csp, hash)
    expect(result).toBe("default-src 'none'; script-src 'sha256-abc123=='")
  })

  it('is idempotent on the no-script-src branch when called twice', () => {
    // First call adds a script-src, second call should append to it
    // rather than add another fresh clause.
    const csp = "default-src 'none'"
    const once = appendScriptHashToCsp(csp, hash)
    const twice = appendScriptHashToCsp(once, 'def456==')
    expect(twice).toBe(
      "default-src 'none'; script-src 'sha256-abc123==' 'sha256-def456=='",
    )
  })
})

describe('isChooserRequest (HYPER-268)', () => {
  it('matches GET /account', () => {
    expect(isChooserRequest({ method: 'GET', path: '/account' })).toBe(true)
  })

  it('matches GET /account/foo', () => {
    expect(isChooserRequest({ method: 'GET', path: '/account/foo' })).toBe(true)
  })

  it('matches GET /account/deep/path', () => {
    expect(
      isChooserRequest({ method: 'GET', path: '/account/deep/path' }),
    ).toBe(true)
  })

  it('rejects non-GET methods', () => {
    expect(isChooserRequest({ method: 'POST', path: '/account' })).toBe(false)
    expect(isChooserRequest({ method: 'PUT', path: '/account' })).toBe(false)
  })

  it('matches GET /oauth/authorize — upstream renders the chooser inline there', () => {
    expect(isChooserRequest({ method: 'GET', path: '/oauth/authorize' })).toBe(
      true,
    )
  })

  it('rejects unrelated paths', () => {
    expect(isChooserRequest({ method: 'GET', path: '/' })).toBe(false)
    expect(
      isChooserRequest({ method: 'GET', path: '/accounts' }), // plural
    ).toBe(false)
    expect(
      isChooserRequest({ method: 'GET', path: '/oauth/authorize/accept' }),
    ).toBe(false)
    expect(isChooserRequest({ method: 'POST', path: '/oauth/authorize' })).toBe(
      false,
    )
  })
})

describe('injectScriptIntoHead (HYPER-268)', () => {
  const tag = '<script>window.__foo=1</script>'

  it('inserts the script tag immediately after <head>', () => {
    const html =
      '<!DOCTYPE html><html><head><title>X</title></head><body></body></html>'
    const result = injectScriptIntoHead(html, tag)
    expect(result.injected).toBe(true)
    expect(result.body).toBe(
      '<!DOCTYPE html><html><head><script>window.__foo=1</script><title>X</title></head><body></body></html>',
    )
  })

  it('returns injected=false when no <head> is present', () => {
    const html = '<html><body>no head here</body></html>'
    const result = injectScriptIntoHead(html, tag)
    expect(result.injected).toBe(false)
    expect(result.body).toBe(html)
  })

  it('only rewrites the first <head> occurrence', () => {
    const html =
      '<html><head><title>A</title></head><body>text mentioning <head> literally</body></html>'
    const result = injectScriptIntoHead(html, tag)
    expect(result.injected).toBe(true)
    // The first <head> gets the script; the literal string in the body stays.
    const firstHeadIdx = result.body.indexOf('<head>')
    const secondHeadIdx = result.body.indexOf('<head>', firstHeadIdx + 6)
    expect(secondHeadIdx).toBeGreaterThan(0)
    // The script is only inserted once.
    expect(result.body.split(tag).length - 1).toBe(1)
  })
})

// Fake response object used across every middleware describe below.
// Records every header / body operation so tests can assert on what
// the middleware did.
function makeRes({ headersSent = false }: { headersSent?: boolean } = {}) {
  const calls = {
    setHeader: [] as Array<[string, unknown]>,
    removedHeaders: [] as string[],
    end: [] as unknown[][],
  }
  const res = {
    headersSent,
    setHeader: vi.fn((name: string, value: unknown) => {
      calls.setHeader.push([name, value])
    }),
    removeHeader: vi.fn((name: string) => {
      if (res.headersSent) {
        // Mirror Node's real behaviour: removeHeader() throws once
        // the response has been flushed. Tests rely on this shape so
        // the middleware's headersSent guard is exercised.
        throw new Error(
          'Cannot remove headers after they are sent to the client',
        )
      }
      calls.removedHeaders.push(name)
    }),
    end: vi.fn((...args: unknown[]) => {
      calls.end.push(args)
    }),
  }
  return { res, calls }
}

// Drive the middleware against a chooser request and return the
// HTML body that upstream would have received (i.e. what was passed
// to the wrapped res.end). Collapses the boilerplate of
// `createChooserEnrichmentMiddleware + makeRes + await mw + res.end +
// read calls.end[0][0]` that otherwise repeats across every
// meta-tag / rewrite test.
async function captureWrittenHtml(
  opts: Parameters<typeof createChooserEnrichmentMiddleware>[0],
  query: Record<string, string> = {},
  body = '<html><head></head></html>',
): Promise<string> {
  const mw = createChooserEnrichmentMiddleware(opts)
  const { res, calls } = makeRes()
  await mw({ method: 'GET', path: '/account', query }, res, () => {})
  res.end(body)
  return calls.end[0][0] as string
}

describe('createChooserEnrichmentMiddleware (HYPER-268)', () => {
  it('passes non-chooser requests through untouched', async () => {
    const mw = createChooserEnrichmentMiddleware()
    const { res, calls } = makeRes()
    const next = vi.fn()
    await mw({ method: 'GET', path: '/oauth/token' }, res, next)
    expect(next).toHaveBeenCalledTimes(1)
    // setHeader should not be wrapped — calling it should record the
    // raw call without any rewriting.
    res.setHeader('Content-Security-Policy', "default-src 'none'")
    expect(calls.setHeader[0]).toEqual([
      'Content-Security-Policy',
      "default-src 'none'",
    ])
  })

  it('passes non-GET requests through untouched', async () => {
    const mw = createChooserEnrichmentMiddleware()
    const { res } = makeRes()
    const next = vi.fn()
    await mw({ method: 'POST', path: '/account' }, res, next)
    expect(next).toHaveBeenCalledTimes(1)
  })

  it('appends the script hash to CSP script-src on chooser requests', async () => {
    const mw = createChooserEnrichmentMiddleware()
    const { res, calls } = makeRes()
    await mw({ method: 'GET', path: '/account' }, res, () => {})
    res.setHeader(
      'Content-Security-Policy',
      "default-src 'none'; script-src 'self'",
    )
    expect(calls.setHeader[0][0]).toBe('Content-Security-Policy')
    const newCsp = calls.setHeader[0][1] as string
    expect(newCsp).toMatch(/script-src 'self' 'sha256-[A-Za-z0-9+/=]+='/)
  })

  it('leaves non-CSP headers untouched on chooser requests', async () => {
    const mw = createChooserEnrichmentMiddleware()
    const { res, calls } = makeRes()
    await mw({ method: 'GET', path: '/account' }, res, () => {})
    res.setHeader('Content-Type', 'text/html')
    expect(calls.setHeader[0]).toEqual(['Content-Type', 'text/html'])
  })

  it('injects the enrichment script into the <head> of an HTML body', async () => {
    const mw = createChooserEnrichmentMiddleware()
    const { res, calls } = makeRes()
    await mw({ method: 'GET', path: '/account' }, res, () => {})
    res.end('<html><head><title>X</title></head><body></body></html>')
    const written = calls.end[0][0] as string
    // Head rewrite must start with the handle-mode meta (so the script
    // can read it synchronously on DOMContentLoaded), followed by the
    // enrichment <script>. The meta is always present — handleMode
    // resolves to `picker-with-random` when no query / metadata
    // overrides it.
    expect(written).toMatch(
      /<head><meta name="epds-handle-mode" content="[a-z-]+"><meta name="epds-auth-origin" content="[^"]*"><script>/,
    )
  })

  it('strips Content-Length / ETag after rewriting the body', async () => {
    const mw = createChooserEnrichmentMiddleware()
    const { res, calls } = makeRes()
    await mw({ method: 'GET', path: '/account' }, res, () => {})
    res.end('<html><head></head></html>')
    expect(calls.removedHeaders).toContain('Content-Length')
    expect(calls.removedHeaders).toContain('ETag')
  })

  it('does not strip Content-Length when no <head> is present', async () => {
    const mw = createChooserEnrichmentMiddleware()
    const { res, calls } = makeRes()
    await mw({ method: 'GET', path: '/account' }, res, () => {})
    res.end('not html, no head here')
    expect(calls.removedHeaders).not.toContain('Content-Length')
    expect(calls.end[0][0]).toBe('not html, no head here')
  })

  it('rewrites a Buffer body that contains <head>', async () => {
    const mw = createChooserEnrichmentMiddleware()
    const { res, calls } = makeRes()
    await mw({ method: 'GET', path: '/account' }, res, () => {})
    res.end(Buffer.from('<html><head></head></html>'))
    const written = calls.end[0][0] as string
    expect(typeof written).toBe('string')
    expect(written).toMatch(
      /<head><meta name="epds-handle-mode" content="[a-z-]+"><meta name="epds-auth-origin" content="[^"]*"><script>/,
    )
    expect(calls.removedHeaders).toContain('Content-Length')
  })

  it('passes Buffer bodies without <head> through untouched', async () => {
    const mw = createChooserEnrichmentMiddleware()
    const { res, calls } = makeRes()
    await mw({ method: 'GET', path: '/account' }, res, () => {})
    const buf = Buffer.from('<not html>')
    res.end(buf)
    // Original buffer is preserved (the wrapped end is called with
    // the original chunk reference, untouched).
    expect(calls.end[0][0]).toBe(buf)
    expect(calls.removedHeaders).not.toContain('Content-Length')
  })

  it('matches /account/foo and /account subpaths', async () => {
    const mw = createChooserEnrichmentMiddleware()
    const { res, calls } = makeRes()
    await mw({ method: 'GET', path: '/account/foo' }, res, () => {})
    res.end('<html><head></head></html>')
    expect(calls.end[0][0]).toMatch(
      /<head><meta name="epds-handle-mode" content="[a-z-]+"><meta name="epds-auth-origin" content="[^"]*"><script>/,
    )
  })

  it('reuses the same script (and hash) across instances', async () => {
    // Since the script is deterministic, two middleware instances
    // should produce identical script tags and identical CSP hashes —
    // verifies the factory doesn't leak per-call state.
    const mw1 = createChooserEnrichmentMiddleware()
    const mw2 = createChooserEnrichmentMiddleware()
    const r1 = makeRes()
    const r2 = makeRes()
    await mw1({ method: 'GET', path: '/account' }, r1.res, () => {})
    await mw2({ method: 'GET', path: '/account' }, r2.res, () => {})
    r1.res.setHeader(
      'Content-Security-Policy',
      "default-src 'none'; script-src 'self'",
    )
    r2.res.setHeader(
      'Content-Security-Policy',
      "default-src 'none'; script-src 'self'",
    )
    expect(r1.calls.setHeader[0][1]).toEqual(r2.calls.setHeader[0][1])
  })

  // ─── Regression: ERR_HTTP_HEADERS_SENT crash ─────────────────────────
  //
  // @atproto/oauth-provider's account-chooser route flushes its headers
  // before calling res.end(). Before this guard, our wrapped end() called
  // removeHeader('Content-Length') afterwards, which throws
  // ERR_HTTP_HEADERS_SENT at Node's HTTP layer. The throw escapes the
  // Express error pipeline (it's raised from a method replacement on
  // `res`, not from middleware body) and lands as an uncaught exception,
  // crashing pds-core. See the comment in chooser-enrichment.ts end()
  // wrapper for details.
  it('does not throw when upstream flushes headers before end()', async () => {
    const mw = createChooserEnrichmentMiddleware()
    const { res } = makeRes({ headersSent: true })
    await mw({ method: 'GET', path: '/account' }, res, () => {})
    expect(() => {
      res.end('<!DOCTYPE html><html><head></head><body></body></html>')
    }).not.toThrow()
  })

  it('skips Content-Length rewrite once headers have been flushed', async () => {
    const mw = createChooserEnrichmentMiddleware()
    const { res, calls } = makeRes({ headersSent: true })
    await mw({ method: 'GET', path: '/account' }, res, () => {})
    res.end('<!DOCTYPE html><html><head></head><body></body></html>')
    expect(calls.removedHeaders).toEqual([])
    expect(calls.end.length).toBe(1)
  })

  it('still rewrites Content-Length when headers have not been flushed', async () => {
    const mw = createChooserEnrichmentMiddleware()
    const { res, calls } = makeRes({ headersSent: false })
    await mw({ method: 'GET', path: '/account' }, res, () => {})
    res.end('<!DOCTYPE html><html><head></head><body></body></html>')
    expect(calls.removedHeaders).toEqual(['Content-Length', 'ETag'])
  })
})

describe('buildChooserEnrichmentScript handle-mode hiding (HYPER-268 Layer 4)', () => {
  it('reads the epds-handle-mode meta tag at runtime', () => {
    const script = buildChooserEnrichmentScript()
    expect(script).toContain('querySelector(\'meta[name="epds-handle-mode"]\')')
  })

  it("hides the handle span and sets a title tooltip when mode is 'random'", () => {
    const script = buildChooserEnrichmentScript()
    // Hiding strategy: display:none on the handle element + title
    // attribute on the email label carrying the original handle text.
    expect(script).toContain("hideHandle = handleMode === 'random'")
    expect(script).toContain("m.el.style.display = 'none'")
    expect(script).toContain('label.title = ownText')
  })

  it('leaves the handle visible for picker / picker-with-random', () => {
    // The hideHandle branch is the only path that manipulates the
    // handle element; non-random modes fall through untouched.
    const script = buildChooserEnrichmentScript()
    expect(script).toMatch(/if \(hideHandle\)/)
  })
})

describe('injectHandleModeMeta (HYPER-268 Layer 4)', () => {
  it('inserts a meta tag carrying the handle mode into <head>', () => {
    const html =
      '<!DOCTYPE html><html><head><title>X</title></head><body></body></html>'
    const result = injectHandleModeMeta(html, 'random')
    expect(result.injected).toBe(true)
    expect(result.body).toContain(
      '<meta name="epds-handle-mode" content="random">',
    )
  })

  it('returns injected=false when no <head> is present', () => {
    const html = '<html><body>no head</body></html>'
    const result = injectHandleModeMeta(html, 'picker-with-random')
    expect(result.injected).toBe(false)
    expect(result.body).toBe(html)
  })
})

describe('createChooserEnrichmentMiddleware handle-mode meta (HYPER-268 Layer 4)', () => {
  it('falls back to picker-with-random when no query / metadata provides a mode', async () => {
    const written = await captureWrittenHtml({
      resolveClientMetadata: () => Promise.resolve({}),
    })
    expect(written).toContain(
      '<meta name="epds-handle-mode" content="picker-with-random">',
    )
  })

  it('honours the epds_handle_mode query override', async () => {
    const written = await captureWrittenHtml(
      { resolveClientMetadata: () => Promise.resolve({}) },
      { epds_handle_mode: 'random' },
    )
    expect(written).toContain('<meta name="epds-handle-mode" content="random">')
  })

  it('falls through to client metadata when query has no override', async () => {
    // The middleware awaits the metadata resolver before calling
    // next(), so the resolved value is always incorporated into the
    // meta tag — no races with upstream's synchronous res.end.
    const written = await captureWrittenHtml(
      {
        resolveClientMetadata: () =>
          Promise.resolve({ epds_handle_mode: 'random' as const }),
      },
      { client_id: 'https://demo.example/client' },
    )
    expect(written).toContain('<meta name="epds-handle-mode" content="random">')
  })

  it('ignores invalid handle modes from metadata (fall through to fallback)', async () => {
    const written = await captureWrittenHtml(
      {
        resolveClientMetadata: () =>
          // Value shape is intentional: an invalid string should be
          // ignored by the resolver, not propagated into the meta tag.
          // eslint-disable-next-line @typescript-eslint/no-explicit-any -- deliberate bad value
          Promise.resolve({ epds_handle_mode: 'garbage' as any }),
      },
      { client_id: 'https://demo.example/client' },
    )
    expect(written).toContain(
      '<meta name="epds-handle-mode" content="picker-with-random">',
    )
  })

  it('degrades silently when the metadata resolver rejects', async () => {
    const written = await captureWrittenHtml(
      {
        resolveClientMetadata: () => Promise.reject(new Error('network error')),
      },
      { client_id: 'https://demo.example/client' },
    )
    // Falls back to the default — no network means no upgrade.
    expect(written).toContain(
      '<meta name="epds-handle-mode" content="picker-with-random">',
    )
  })
})

describe('buildChooserEnrichmentScript sign-up, sign-out and another-account rebind', () => {
  it('reads the epds-auth-origin meta tag at runtime', () => {
    const script = buildChooserEnrichmentScript()
    expect(script).toContain('querySelector(\'meta[name="epds-auth-origin"]\')')
  })

  it('points "Need an account? / Sign up" at auth-service, or hides the pair', () => {
    const script = buildChooserEnrichmentScript()
    // The label and button are recognised together, by their upstream text
    // in every locale (see chooser-enrichment-catalog.test.ts), so a label
    // never stays up over a hidden button.
    expect(script).toContain('function fixSignup(authOrigin)')
    expect(script).toContain('inTexts(SIGNUP_TEXTS, trimmed(el))')
    expect(script).toContain('inTexts(NEED_TEXTS, trimmed(label))')
    // Where there is a flow to resume, the button goes to the same
    // auth-service email form as "Another account", in capture phase.
    expect(script).toContain('if (hasLabel && url) {')
    expect(script).toContain('window.location.href = url;')
    // Otherwise both are hidden (and the lone welcome-screen button too).
    expect(script).toContain("el.style.display = 'none'")
    expect(script).toContain("label.style.display = 'none'")
    expect(script).toContain("el.setAttribute('aria-hidden', 'true')")
    // Idempotent, so the MutationObserver does not thrash.
    expect(script).toContain("el.dataset.epdsSignup = '1'")
  })

  it('adds a "Sign out" button under each account that calls the provider API', () => {
    const script = buildChooserEnrichmentScript()
    expect(script).toContain("'/@atproto/oauth-provider/~api'")
    // The request itself is SIGN_OUT_REQUEST_JS, which
    // chooser-signout-provider.test.ts sends to the real provider API.
    expect(script).toContain(SIGN_OUT_REQUEST_JS)
    expect(script).toContain('signOutRequest(did, document.cookie)')
    expect(script).toContain('fetch(req.url, req.init)')
    expect(script).toContain("row.dataset.epdsSignout = '1'")
    // With no account left, go to the auth-service email form.
    expect(script).toContain('left.length === 0 && authOrigin')
  })

  it('rebinds the "Another account" button via capture-phase listener', () => {
    const script = buildChooserEnrichmentScript()
    // Capture-phase is essential — React's delegated root-level click
    // listener fires in bubble phase, so a bubble listener on the button
    // would run AFTER React swaps to upstream's stock sign-in component.
    // oauth-provider-ui 0.8 changed the copy, so the script matches both
    // the current and previous aria-label / visible-text variants.
    expect(script).toContain('Sign in to an account that is not listed')
    expect(script).toContain('Login to account that is not listed')
    expect(script).toContain('Select another account')
    expect(script).toContain('Another account')
    expect(script).toContain('[role="button"][aria-label="')
    expect(script).toContain('e.preventDefault()')
    expect(script).toContain('e.stopImmediatePropagation()')
    expect(script).toContain('window.location.href')
    // The `true` third arg to addEventListener switches to capture phase.
    expect(script).toMatch(/addEventListener\([\s\S]*?true,?\s*\);/)
    expect(script).toContain("btn.dataset.epdsRebound = '1'")
  })

  it('forces prompt=login on the Another-account redirect URL', () => {
    const script = buildChooserEnrichmentScript()
    // OIDC's force-reauth signal; auth-service's shouldReuseSession
    // honours it and falls through to the email form instead of
    // redirecting back to pds-core's chooser.
    expect(script).toContain("params.set('prompt', 'login')")
  })
})

describe('createChooserEnrichmentMiddleware auth-origin meta (Another-account rebind)', () => {
  it('injects the auth-origin meta tag when authOrigin is provided', async () => {
    const written = await captureWrittenHtml({
      resolveClientMetadata: () => Promise.resolve({}),
      authOrigin: 'https://auth.example',
    })
    expect(written).toContain(
      '<meta name="epds-auth-origin" content="https://auth.example">',
    )
  })

  it('injects an empty auth-origin meta tag when authOrigin is omitted', async () => {
    // Empty value signals the script to skip the rebind — fails-open to
    // upstream's default behaviour rather than throwing on a missing meta.
    const written = await captureWrittenHtml({
      resolveClientMetadata: () => Promise.resolve({}),
    })
    expect(written).toContain('<meta name="epds-auth-origin" content="">')
  })

  it('HTML-escapes authOrigin so a misconfigured value cannot break attribute quoting', async () => {
    // authOrigin is operator-configured, not user-controlled, but a
    // malformed value with a stray `"` or `<` would otherwise escape the
    // attribute and break the injected head. Cheap defense-in-depth.
    const written = await captureWrittenHtml({
      resolveClientMetadata: () => Promise.resolve({}),
      authOrigin: 'https://auth.example/"><script>alert(1)</script>',
    })
    expect(written).toContain(
      '<meta name="epds-auth-origin" content="https://auth.example/&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;">',
    )
    // The raw attacker payload must not appear unescaped.
    expect(written).not.toContain('"><script>alert(1)</script>')
  })

  it('emits both meta tags before the script tag in head', async () => {
    // Order matters for the script's synchronous read on DOMContentLoaded.
    const written = await captureWrittenHtml({
      resolveClientMetadata: () => Promise.resolve({}),
      authOrigin: 'https://auth.example',
    })
    const handleModeIdx = written.indexOf('epds-handle-mode')
    const authOriginIdx = written.indexOf('epds-auth-origin')
    const scriptIdx = written.indexOf('<script>')
    expect(handleModeIdx).toBeGreaterThan(-1)
    expect(authOriginIdx).toBeGreaterThan(handleModeIdx)
    expect(scriptIdx).toBeGreaterThan(authOriginIdx)
  })
})

describe('the auth-service URL the chooser links go to', () => {
  const AUTH = 'https://auth.pds.test'
  const CHOOSER_QUERY =
    '?client_id=https%3A%2F%2Fapp.test%2Fclient.json&request_uri=urn%3Aietf%3Aparams%3Aoauth%3Arequest_uri%3Areq-1&login_hint=old%40example.com&scope=atproto'
  const urlFor = (search: string, entry?: string): URL | '' => {
    const build = runInNewContext(
      `${ANOTHER_ACCOUNT_URL_JS}; buildAnotherAccountUrl`,
      {
        window: { location: { search } },
        URLSearchParams,
      },
    ) as (origin: string, entry?: string) => string
    const out = build(AUTH, entry)
    return out ? new URL(out) : ''
  }

  it('is the script’s own function, used by Sign up with entry "signup"', () => {
    const script = buildChooserEnrichmentScript()
    expect(script).toContain(ANOTHER_ACCOUNT_URL_JS)
    expect(script).toContain("buildAnotherAccountUrl(authOrigin, 'signup')")
    // "Another account" marks itself; the last Sign out sets no entry.
    expect(script).toContain("'another-account',")
    expect(script).toContain(
      "left.length === 0 && authOrigin ? buildAnotherAccountUrl(authOrigin) : ''",
    )
  })

  it('Another account: the same forced fresh sign-in, marked epds_entry=another-account', () => {
    const u = urlFor(CHOOSER_QUERY, 'another-account') as URL
    expect(u.searchParams.get('epds_entry')).toBe('another-account')
    expect(u.searchParams.get('prompt')).toBe('login')
    expect(u.searchParams.get('epds_skip_par_hint')).toBe('1')
    expect(u.searchParams.get('login_hint')).toBeNull()
    expect(u.searchParams.get('request_uri')).toBe(
      'urn:ietf:params:oauth:request_uri:req-1',
    )
  })

  it('Sign up: forces a fresh sign-in, keeps the request, and marks itself epds_entry=signup', () => {
    const u = urlFor(CHOOSER_QUERY, 'signup') as URL
    expect(u.origin + u.pathname).toBe(`${AUTH}/oauth/authorize`)
    expect(u.searchParams.get('prompt')).toBe('login')
    expect(u.searchParams.get('epds_skip_par_hint')).toBe('1')
    expect(u.searchParams.get('epds_entry')).toBe('signup')
    expect(u.searchParams.get('login_hint')).toBeNull()
    expect(u.searchParams.get('request_uri')).toBe(
      'urn:ietf:params:oauth:request_uri:req-1',
    )
    expect(u.searchParams.get('client_id')).toBe('https://app.test/client.json')
    expect(u.searchParams.get('scope')).toBe('atproto')
  })

  it('without an entry it sets none, and drops one already on the page URL', () => {
    const plain = urlFor(CHOOSER_QUERY) as URL
    expect(plain.searchParams.get('epds_entry')).toBeNull()
    expect(plain.searchParams.get('prompt')).toBe('login')
    const stale = urlFor(`${CHOOSER_QUERY}&epds_entry=signup`) as URL
    expect(stale.searchParams.get('epds_entry')).toBeNull()
  })

  it('is empty when there is no request to resume', () => {
    expect(urlFor('?client_id=x', 'signup')).toBe('')
    expect(urlFor('', 'signup')).toBe('')
  })
})
