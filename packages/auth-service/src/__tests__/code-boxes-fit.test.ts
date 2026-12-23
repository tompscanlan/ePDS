/**
 * The code boxes fit the card on a phone. There is no layout engine here, so
 * this adds up the widths in the page's own stylesheet the way a browser
 * does. Without the narrow-screen rules the eight boxes ran past both edges
 * of a 390px screen.
 */
import { describe, expect, it } from 'vitest'
import { renderLoginPage } from '../routes/login-page.js'
import { LOGIN_PAGE_OPTIONS } from './__helpers__/login-page-script.js'

const css = (otpLength: number): string => {
  const html = renderLoginPage({
    ...LOGIN_PAGE_OPTIONS,
    initialStep: 'otp',
    otpLength,
  })
  return html.split('<style>')[1].split('</style>')[0]
}

/** The declarations of `selector`, the first time it appears in `rules`. */
function rule(rules: string, selector: string): string {
  const [, body] = rules.split(`\n    ${selector} {`)
  return body.split('}')[0]
}

const px = (declarations: string, property: string): number => {
  const value = new RegExp(`(?:^|[ ;])${property}: ([\\d.]+)px`).exec(
    declarations,
  )
  if (!value) throw new Error(`no ${property} in ${declarations}`)
  return Number(value[1])
}

/** The width of one box when `screen` px wide, boxes and gaps in one row. */
function boxWidth(screen: number, otpLength = 8): number {
  const [wide, rest] = css(otpLength).split('@media (max-width: 540px) {')
  const narrow = rest.split('\n    }')[0].replaceAll('\n      ', '\n    ')
  const inCard =
    screen -
    2 * px(rule(narrow, 'body'), 'padding-left') -
    2 * px(rule(narrow, '.container'), 'padding-left') -
    2 // the card's border
  const gaps = (otpLength - 1) * px(rule(narrow, '.otp-boxes'), 'gap')
  expect(rule(narrow, '.otp-box')).toContain('min-width: 0')
  return Math.min(
    px(rule(wide, '.otp-box'), 'width'),
    (inCard - gaps) / otpLength,
  )
}

describe('the code boxes on a phone', () => {
  it.each([
    [390, 36],
    [360, 32],
    [320, 28],
  ])('at %ipx are at least %ipx wide each', (screen, least) => {
    // A 24px digit is about 15px wide, and 24px is the least size a tap
    // target should have (WCAG 2.5.8).
    expect(boxWidth(screen)).toBeGreaterThanOrEqual(least - 0.5)
  })

  it('are full size again before the wide layout takes over', () => {
    expect(boxWidth(540)).toBe(48)
  })
})
