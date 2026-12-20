/**
 * The two pages of the connect step (lib/connect-intent.ts), in the style
 * of the other auth pages (the shared error card and the "Powered by"
 * footer): the question "Someone tried to sign in with GitHub as <login> in
 * this browser <time> ago. Connect that account to <email>?" (Skip is the
 * main button: it is the safe answer), and a one-line notice with a Continue button for a connect that did not happen.
 *
 * Everything that comes from outside (the login name GitHub gave, the
 * email) is escaped; the form posts back to /auth/complete/connect with the
 * CSRF token the global middleware checks.
 */
import { ERROR_CSS, escapeHtml } from '@certified-app/shared'
import { poweredByCss, poweredByHtml } from './page-helpers.js'

/** Where the confirmation page posts its answer. */
export const CONNECT_CONFIRM_PATH = '/auth/complete/connect'

const extraCss = (): string => `${poweredByCss()}
  p.lead { color: #333; font-size: 16px; line-height: 1.5; margin-bottom: 8px; word-break: break-word; }
  p.fine { color: #666; font-size: 14px; line-height: 1.5; margin-top: 8px; }
  .actions { display: flex; flex-direction: column; gap: 10px; margin-top: 24px; }
  .actions button, .actions a { display: block; padding: 12px 20px; border-radius: 8px; font-size: 15px; font-family: inherit; text-align: center; text-decoration: none; cursor: pointer; }
  .actions .primary { background: #0f1828; color: white; border: 1px solid #0f1828; }
  .actions .primary:hover { background: #1a2a40; }
  .actions .secondary { background: white; color: #0f1828; border: 1px solid #ccc; }
  .actions .secondary:hover { background: #f5f5f5; }
`

function page(title: string, body: string): string {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <link rel="icon" href="/static/favicon.svg" media="(prefers-color-scheme: light)" type="image/svg+xml">
  <link rel="icon" href="/static/favicon-dark.svg" media="(prefers-color-scheme: dark)" type="image/svg+xml">
  <title>${escapeHtml(title)}</title>
  <style>${ERROR_CSS}${extraCss()}</style>
</head>
<body>
  <div class="page-wrap">
    <div class="container">
      <h1>${escapeHtml(title)}</h1>
      ${body}
    </div>
    ${poweredByHtml()}
  </div>
</body>
</html>`
}

/** "3 minutes ago (14:05 UTC)": when the connect was noted, in plain words. */
export function describeConnectTime(at: number, now: number): string {
  const minutes = Math.max(0, Math.floor((now - at) / 60_000))
  const ago =
    minutes < 1
      ? 'less than a minute ago'
      : minutes === 1
        ? '1 minute ago'
        : `${minutes} minutes ago`
  const clock = Number.isFinite(at)
    ? ` (${new Date(at).toISOString().slice(11, 16)} UTC)`
    : ''
  return `${ago}${clock}`
}

/**
 * Says what happened, not what the person must do: someone tried to sign in
 * with the provider as `login` in this browser, `at` ago. That may have been
 * somebody else at the same computer, so the way out of an account that is
 * not theirs is the main button. `login` is the name the provider showed for
 * the account that was refused, or null when it gave none.
 */
export function renderConnectConfirmPage(args: {
  providerName: string
  login: string | null
  email: string
  csrfToken: string
  at: number
  now?: number
}): string {
  const { providerName, login, email, csrfToken, at } = args
  const when = escapeHtml(describeConnectTime(at, args.now ?? Date.now()))
  const who = login ? `as <strong>${escapeHtml(login)}</strong> ` : ''
  return page(
    `Connect ${providerName}?`,
    `<p class="lead">Someone tried to sign in with ${escapeHtml(providerName)} ${who}in this browser ${when}.</p>
      <p class="lead">Connect that ${escapeHtml(providerName)} account to <strong>${escapeHtml(email)}</strong>?</p>
      <p class="fine">If that wasn't you, choose Skip. If you connect it, you can then sign in with ${escapeHtml(providerName)} in one click.</p>
      <form method="POST" action="${CONNECT_CONFIRM_PATH}" class="actions">
        <input type="hidden" name="csrf" value="${escapeHtml(csrfToken)}">
        <button type="submit" name="choice" value="skip" class="primary">Skip</button>
        <button type="submit" name="choice" value="connect" class="secondary">Connect</button>
      </form>`,
  )
}

/**
 * A one-line notice that a connect did not happen, with a Continue button
 * that carries on signing in (a plain GET: nothing is left to protect).
 */
export function renderConnectNoticePage(args: {
  title: string
  message: string
  continueHref: string
}): string {
  return page(
    args.title,
    `<p class="lead" role="status">${escapeHtml(args.message)}</p>
      <div class="actions">
        <a class="primary" href="${escapeHtml(args.continueHref)}">Continue</a>
      </div>`,
  )
}
