/**
 * The operator's name and logo (PDS_SERVICE_NAME, PDS_LOGO_URL) at the top of
 * the sign-in page, for an app without a logo of its own.
 */
import { describe, expect, it, vi } from 'vitest'
import {
  operatorLogoOrigin,
  renderOperatorBrandHtml,
  resolveOperatorBrand,
} from '../lib/operator-brand.js'
import { renderLoginPage } from '../routes/login-page.js'
import { LOGIN_PAGE_OPTIONS } from './__helpers__/login-page-script.js'

const LOGO = 'https://logos.example.com/acme.png'
const CERTIFIED = '<img src="/static/certified-brandmark.svg" alt="Certified"'
const ACME = { name: 'Acme', logoUrl: LOGO }

function page(over: Partial<typeof LOGIN_PAGE_OPTIONS> = {}): string {
  return renderLoginPage({ ...LOGIN_PAGE_OPTIONS, branding: {}, ...over })
}

describe('the top of the sign-in page', () => {
  it("shows the operator's logo and name for an app without a logo", () => {
    const html = page({ operator: ACME })

    expect(html).toContain(
      `<div class="operator-brand"><img src="${LOGO}" alt="" class="client-logo"><span class="operator-name">Acme</span></div>`,
    )
    expect(html).not.toContain('certified-brandmark')
    expect(html).toContain('<title>Sign in to Example</title>')
  })

  it('shows them for an app that has a name but no logo', () => {
    const html = page({
      operator: ACME,
      branding: { client_name: 'Named App' },
    })

    expect(html).toContain('<span class="operator-name">Acme</span>')
    expect(html).toContain('<title>Sign in to Named App</title>')
  })

  it("keeps an app's own logo", () => {
    const branding = {
      client_name: 'Named App',
      logo_uri: 'https://named.example.com/logo.png',
    }
    const html = page({ operator: ACME, branding })

    expect(html).toBe(page({ branding }))
    expect(html).toContain(
      '<img src="https://named.example.com/logo.png" alt="Named App" class="client-logo">',
    )
  })

  it.each([undefined, null, {}])(
    'shows the Certified logo when the operator is %j',
    (operator) => {
      const html = page({ operator })

      expect(html).toBe(page())
      expect(html).toContain(CERTIFIED)
      expect(html).not.toContain('operator-brand')
    },
  )
})

describe('renderOperatorBrandHtml', () => {
  it('shows a name alone, escaped', () => {
    expect(renderOperatorBrandHtml({ name: 'Smith & <b>Co' })).toBe(
      '<div class="operator-brand"><span class="operator-name">Smith &amp; &lt;b&gt;Co</span></div>',
    )
  })

  it('shows a logo alone', () => {
    expect(renderOperatorBrandHtml({ logoUrl: LOGO })).toBe(
      `<div class="operator-brand"><img src="${LOGO}" alt="" class="client-logo"></div>`,
    )
  })
})

describe('resolveOperatorBrand', () => {
  it('reads and trims both settings', () => {
    const warn = vi.fn()
    expect(
      resolveOperatorBrand(
        { PDS_SERVICE_NAME: ' Acme ', PDS_LOGO_URL: ` ${LOGO} ` },
        { warn },
      ),
    ).toEqual(ACME)
    expect(warn).not.toHaveBeenCalled()
  })

  it('reads empty values as not set', () => {
    const brand = resolveOperatorBrand(
      { PDS_SERVICE_NAME: '', PDS_LOGO_URL: ' ' },
      { warn: vi.fn() },
    )
    expect(renderOperatorBrandHtml(brand)).toBe('')
  })

  it.each(['/logo.png', 'javascript:alert(1)', 'data:image/png;base64,AA=='])(
    'warns about the logo %j and keeps the name',
    (logoUrl) => {
      const warn = vi.fn()
      expect(
        resolveOperatorBrand(
          { PDS_SERVICE_NAME: 'Acme', PDS_LOGO_URL: logoUrl },
          { warn },
        ),
      ).toEqual({ name: 'Acme' })
      expect(warn).toHaveBeenCalledOnce()
    },
  )
})

describe('operatorLogoOrigin', () => {
  it('is the origin of the logo, or null without one', () => {
    expect(operatorLogoOrigin(ACME)).toBe('https://logos.example.com')
    expect(operatorLogoOrigin({ name: 'Acme' })).toBeNull()
    expect(operatorLogoOrigin(undefined)).toBeNull()
  })
})
