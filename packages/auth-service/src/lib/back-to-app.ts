/**
 * The quiet "Back to <app>" link on the sign-in page.
 *
 * It is a plain link to the app the person came from, as the "Return to
 * <app>" button on the expired-request page is (see `lib/clean-exit.ts`),
 * not a cancel of the OAuth request: it does not send the app an
 * `access_denied` redirect. A person who clicks it has made no decision for
 * the app to hear about, and the app's own page is where they restart.
 * The request is left to expire on its own, as when they close the tab.
 *
 * Target and name come from `resolveReturnToApp` in `@certified-app/shared`,
 * the same lookup that gives the error pages their button.
 */
import {
  createLogger,
  escapeHtml,
  resolveReturnToApp,
} from '@certified-app/shared'

const logger = createLogger('auth:back-to-app')

export interface BackToApp {
  /** A safe http(s) URL. */
  href: string
  /** Link text: "Back to <client_name>", or "Back to the app" with no name. */
  label: string
}

/** The link for this client, or null when the client is unknown or has no safe URL. */
export async function resolveBackToApp(
  clientId: string | null | undefined,
): Promise<BackToApp | null> {
  if (!clientId) return null
  const app = await resolveReturnToApp(clientId, logger)
  if (!app) return null
  return { href: app.href, label: `Back to ${app.name ?? 'the app'}` }
}

/** Markup for the link, or '' when there is none. */
export function renderBackToAppLink(
  back: BackToApp | null | undefined,
): string {
  if (!back) return ''
  return `<a href="${escapeHtml(back.href)}" class="back-to-app" id="back-to-app">${escapeHtml(back.label)}</a>`
}

/**
 * Style for the link: a standalone action, so muted and without an
 * underline, like the page's other links (`.recovery-link`).
 */
export const BACK_TO_APP_CSS = `.back-to-app { display: block; margin-top: 24px; color: var(--muted-foreground); font-size: 13px; text-decoration: none; text-align: center; overflow-wrap: anywhere; }
    .back-to-app:hover { color: #1A130F; }
    .back-to-app:focus-visible { outline: 2px solid var(--focus-border, #2563eb); outline-offset: 2px; border-radius: 4px; }`
