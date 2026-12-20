import { describe, expect, it } from 'vitest'
import {
  describeConnectTime,
  renderConnectConfirmPage,
} from '../lib/connect-pages.js'

const AT = Date.UTC(2026, 11, 19, 14, 5, 30)

describe('the connect confirmation page', () => {
  const page = renderConnectConfirmPage({
    providerName: 'GitHub',
    login: 'attacker-gh',
    email: 'carol@example.com',
    csrfToken: 'tok',
    at: AT,
    now: AT + 3 * 60_000 + 5_000,
  })

  it('says that someone tried to sign in with the account, in this browser, and when', () => {
    expect(page).toContain(
      'Someone tried to sign in with GitHub as <strong>attacker-gh</strong> in this browser 3 minutes ago (14:05 UTC).',
    )
    expect(page).toContain(
      'Connect that GitHub account to <strong>carol@example.com</strong>?',
    )
  })

  it('tells the person to choose Skip if it was not them', () => {
    expect(page).toContain('If that wasn')
    expect(page).toContain('choose Skip')
  })

  it('makes Skip the main button, and Connect the plain one', () => {
    const skip = /<button[^>]*value="skip"[^>]*>/.exec(page)?.[0] ?? ''
    const connect = /<button[^>]*value="connect"[^>]*>/.exec(page)?.[0] ?? ''
    expect(skip).toContain('class="primary"')
    expect(connect).toContain('class="secondary"')
    // And it comes first.
    expect(page.indexOf('value="skip"')).toBeLessThan(
      page.indexOf('value="connect"'),
    )
  })

  it('still names no account when the provider gave no login', () => {
    const anon = renderConnectConfirmPage({
      providerName: 'GitHub',
      login: null,
      email: 'carol@example.com',
      csrfToken: 'tok',
      at: AT,
      now: AT,
    })
    expect(anon).toContain(
      'Someone tried to sign in with GitHub in this browser less than a minute ago (14:05 UTC).',
    )
  })

  it('escapes the login, the email and the token', () => {
    const evil = renderConnectConfirmPage({
      providerName: 'GitHub',
      login: '<img src=x>',
      email: '"><b>@example.com',
      csrfToken: '"><i>',
      at: AT,
    })
    expect(evil).not.toContain('<img src=x>')
    expect(evil).not.toContain('<b>@example.com')
    expect(evil).not.toContain('"><i>')
  })
})

describe('describeConnectTime', () => {
  it('counts whole minutes, singular and plural', () => {
    expect(describeConnectTime(AT, AT + 59_000)).toBe(
      'less than a minute ago (14:05 UTC)',
    )
    expect(describeConnectTime(AT, AT + 60_000)).toBe(
      '1 minute ago (14:05 UTC)',
    )
    expect(describeConnectTime(AT, AT + 9 * 60_000)).toBe(
      '9 minutes ago (14:05 UTC)',
    )
  })

  it('never says a negative time', () => {
    expect(describeConnectTime(AT, AT - 5_000)).toBe(
      'less than a minute ago (14:05 UTC)',
    )
  })
})
