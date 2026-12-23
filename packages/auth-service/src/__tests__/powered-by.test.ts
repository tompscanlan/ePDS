/**
 * The "Powered by Certified" footer is an operator setting
 * (EPDS_SHOW_POWERED_BY): shown by default, off when the operator says so,
 * and never half-off (no leftover link, wordmark or CSS) on any page that
 * carries it.
 */
import cookieParser from 'cookie-parser'
import express from 'express'
import { afterEach, describe, expect, it, vi } from 'vitest'
import type { AuthServiceContext } from '../context.js'
import { csrfProtection } from '../middleware/csrf.js'
import { LOGIN_PAGE_OPTIONS } from './__helpers__/login-page-script.js'
import { listenOnLoopback } from './__helpers__/listen.js'
import {
  isPoweredByShown,
  poweredByCss,
  poweredByHtml,
  resolveShowMaskedEmail,
  resolveShowPoweredBy,
  setShowPoweredBy,
} from '../lib/page-helpers.js'
import { renderError } from '../lib/render-error.js'
import {
  renderConnectConfirmPage,
  renderConnectNoticePage,
} from '../lib/connect-pages.js'
import {
  renderRecoveryForm,
  renderRecoveryOtpForm,
} from '../routes/recovery.js'

vi.mock('../better-auth.js', () => ({
  socialProviders: {},
  genericOAuthProviders: {},
}))

const { renderLoginPage } = await import('../routes/login-page.js')
const { renderChooseHandlePage } = await import('../routes/choose-handle.js')
const { createAccountLoginRouter } = await import('../routes/account-login.js')
const { createAccountSettingsRouter } =
  await import('../routes/account-settings.js')

afterEach(() => {
  setShowPoweredBy(true)
})

describe('resolveShowPoweredBy', () => {
  it.each([undefined, '', '  '])('shows the footer when unset (%j)', (raw) => {
    expect(resolveShowPoweredBy(raw)).toBe(true)
  })

  it.each(['true', 'TRUE', '1', 'yes', 'on', ' true '])(
    'shows the footer for %j',
    (raw) => {
      expect(resolveShowPoweredBy(raw)).toBe(true)
    },
  )

  it.each(['false', 'False', '0', 'no', 'off', ' false '])(
    'hides the footer for %j',
    (raw) => {
      expect(resolveShowPoweredBy(raw)).toBe(false)
    },
  )

  it.each(['flase', 'disabled', '2'])(
    'refuses %j rather than guess which way it was meant',
    (raw) => {
      expect(() => resolveShowPoweredBy(raw)).toThrow(
        `Invalid EPDS_SHOW_POWERED_BY: must be true or false, got "${raw}"`,
      )
    },
  )
})

describe('resolveShowMaskedEmail, read the same way', () => {
  it.each([undefined, '', 'true'])('shows it for %j', (raw) => {
    expect(resolveShowMaskedEmail(raw)).toBe(true)
  })

  it.each(['false', 'off'])('hides it for %j', (raw) => {
    expect(resolveShowMaskedEmail(raw)).toBe(false)
  })

  it('refuses a typo, which would leave the address showing', () => {
    expect(() => resolveShowMaskedEmail('flase')).toThrow(
      'Invalid EPDS_SHOW_MASKED_EMAIL: must be true or false, got "flase"',
    )
  })
})

/** Every trace of the footer on a page: markup, wordmark and styles. */
const TRACES = ['powered-by', 'Powered by', 'certified-mark', 'certified.app']

const PAGES: Array<[string, () => string]> = [
  ['the shared error page', () => renderError('Something failed.')],
  [
    'the connect confirmation page',
    () =>
      renderConnectConfirmPage({
        providerName: 'GitHub',
        login: 'octocat',
        email: 'a@example.com',
        csrfToken: 'tok',
        at: 0,
        now: 60_000,
      }),
  ],
  [
    'the connect notice page',
    () =>
      renderConnectNoticePage({
        title: 'Not connected',
        message: 'Nothing was connected.',
        continueHref: '/auth/complete',
      }),
  ],
  [
    'the recovery email page',
    () => renderRecoveryForm({ requestUri: 'urn:x:1', csrfToken: 't' }),
  ],
  [
    'the recovery code page',
    () =>
      renderRecoveryOtpForm({
        email: 'a@example.com',
        csrfToken: 't',
        requestUri: 'urn:x:1',
        otpLength: 8,
        otpCharset: 'numeric',
        heartbeatEnabled: true,
      }),
  ],
  ['the sign-in page', () => renderLoginPage(LOGIN_PAGE_OPTIONS)],
  [
    'the handle page',
    () => renderChooseHandlePage('pds.example', undefined, 't'),
  ],
]

/** GET a page from the account routers, which build theirs per request. */
async function getAccountPage(path: string): Promise<string> {
  const ctx = {
    config: {
      pdsPublicUrl: 'https://pds.example',
      otpLength: 8,
      otpCharset: 'numeric',
    },
  } as unknown as AuthServiceContext
  const auth = { api: { getSession: () => Promise.resolve(null) } }
  const app = express()
  app.disable('x-powered-by')
  app.use(cookieParser())
  app.use(csrfProtection())
  app.use(createAccountLoginRouter(auth as never, ctx))
  app.use(createAccountSettingsRouter(ctx, auth))
  const server = await listenOnLoopback(app)
  try {
    const res = await fetch(`${server.baseUrl}${path}`)
    expect(res.status).toBe(200)
    return await res.text()
  } finally {
    await server.close()
  }
}

const ACCOUNT_PAGES: Array<[string, string]> = [
  ['the account sign-in page', '/account/login'],
  ['the backup email page', '/account/backup-email/verify?token=abc'],
]

describe('the footer on every page that carries it', () => {
  it('is on by default', () => {
    expect(isPoweredByShown()).toBe(true)
    expect(poweredByHtml()).toContain('href="https://certified.app/"')
    expect(poweredByHtml()).toContain('<svg class="certified-mark"')
    expect(poweredByCss()).toContain('.powered-by')
  })

  it.each(PAGES)('%s shows it by default', (_name, render) => {
    const html = render()
    expect(html).toContain('<span>Powered by</span>')
    expect(html).toContain('class="certified-mark"')
  })

  it('renders as nothing once turned off', () => {
    setShowPoweredBy(false)
    expect(isPoweredByShown()).toBe(false)
    expect(poweredByHtml()).toBe('')
    expect(poweredByCss()).toBe('')
  })

  it.each(PAGES)('%s has no trace of it once turned off', (_name, render) => {
    setShowPoweredBy(false)
    const html = render()
    for (const trace of TRACES) {
      expect(html).not.toContain(trace)
    }
  })

  it.each(ACCOUNT_PAGES)('%s shows it by default', async (_name, path) => {
    expect(await getAccountPage(path)).toContain('<span>Powered by</span>')
  })

  it.each(ACCOUNT_PAGES)(
    '%s has no trace of it once turned off',
    async (_name, path) => {
      setShowPoweredBy(false)
      const html = await getAccountPage(path)
      expect(html).toContain('<title>')
      for (const trace of TRACES) {
        expect(html).not.toContain(trace)
      }
    },
  )

  it('leaves the rest of the page as it was', () => {
    setShowPoweredBy(false)
    expect(renderError('Something failed.')).toContain('Something failed.')
    expect(renderLoginPage(LOGIN_PAGE_OPTIONS)).toContain('id="email"')
  })
})
