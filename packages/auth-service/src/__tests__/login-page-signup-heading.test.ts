/**
 * A client that asks for sign-up (prompt=create) gets an email step titled
 * for making an account, with a line for people who already have one. The
 * step itself is unchanged: an email that has an account just signs in.
 */
import { describe, it, expect } from 'vitest'
import { LOGIN_PAGE_OPTIONS } from './__helpers__/login-page-script.js'
import { renderLoginPage } from '../routes/login-page.js'

describe('renderLoginPage sign-up heading', () => {
  it('titles the email step "Sign in" by default', () => {
    const html = renderLoginPage(LOGIN_PAGE_OPTIONS)
    expect(html).toContain('<h1 id="heading">Sign in</h1>')
    expect(html).not.toContain('Already have one?')
  })

  it('titles it "Create your account" for a sign-up, with a line for members', () => {
    const html = renderLoginPage({ ...LOGIN_PAGE_OPTIONS, signup: true })
    expect(html).toContain('<h1 id="heading">Create your account</h1>')
    expect(html).toContain('Already have one? Use its email to sign in.')
    // "Use different email" goes back to the same title, not "Sign in".
    expect(html).toContain('headingEl.textContent = "Create your account";')
  })

  it('titles it "Sign in with another account" when the chooser\'s Another account led here', () => {
    const html = renderLoginPage({
      ...LOGIN_PAGE_OPTIONS,
      anotherAccount: true,
    })
    expect(html).toContain('<h1 id="heading">Sign in with another account</h1>')
    expect(html).not.toContain('Already have one?')
    // "Use different email" goes back to the same title.
    expect(html).toContain(
      'headingEl.textContent = "Sign in with another account";',
    )
  })

  it('lets sign-up win if both are somehow set', () => {
    const html = renderLoginPage({
      ...LOGIN_PAGE_OPTIONS,
      signup: true,
      anotherAccount: true,
    })
    expect(html).toContain('<h1 id="heading">Create your account</h1>')
  })

  it('keeps "Enter your code" on the code step', () => {
    const html = renderLoginPage({
      ...LOGIN_PAGE_OPTIONS,
      signup: true,
      initialStep: 'otp',
    })
    expect(html).toContain('<h1 id="heading">Enter your code</h1>')
  })
})
