/**
 * The name and logo of whoever runs this server, shown at the top of the
 * sign-in page when the app the person came from has no logo of its own.
 *
 * Read from PDS_SERVICE_NAME and PDS_LOGO_URL, the settings the stock PDS
 * already uses for its own pages. With neither set, the page keeps the
 * Certified logo.
 */
import { escapeHtml, type createLogger } from '@certified-app/shared'

export interface OperatorBrand {
  name?: string
  logoUrl?: string
}

/**
 * The operator's name and logo from the environment. A logo that is not an
 * http(s) URL is logged and dropped, since the page could not show it.
 */
export function resolveOperatorBrand(
  env: Readonly<Record<string, string | undefined>>,
  logger: Pick<ReturnType<typeof createLogger>, 'warn'>,
): OperatorBrand {
  const name = env.PDS_SERVICE_NAME?.trim() || undefined
  const logoUrl = env.PDS_LOGO_URL?.trim() || undefined
  if (logoUrl && !originOf(logoUrl)) {
    logger.warn({ logoUrl }, 'Ignoring PDS_LOGO_URL: not an http(s) URL')
    return { name }
  }
  return { name, logoUrl }
}

/** The origin of an http(s) URL, or null. */
function originOf(url: string): string | null {
  try {
    const { protocol, origin } = new URL(url)
    return protocol === 'https:' || protocol === 'http:' ? origin : null
  } catch {
    return null
  }
}

/** Where the operator's logo is served from, for the page's CSP. */
export function operatorLogoOrigin(
  operator: OperatorBrand | undefined,
): string | null {
  return operator?.logoUrl ? originOf(operator.logoUrl) : null
}

export const OPERATOR_BRAND_CSS = `.operator-brand { display: flex; align-items: center; justify-content: center; gap: 12px; margin-bottom: 56px; }
    .operator-brand .client-logo { margin: 0; }
    .operator-name { font-size: 20px; line-height: 28px; font-weight: 600; color: #1A130F; overflow-wrap: anywhere; }`

/**
 * The logo with the name beside it, or whichever of the two is set; empty
 * when neither is. The image has no alt text: next to the name it would only
 * be read out twice.
 */
export function renderOperatorBrandHtml(
  operator: OperatorBrand | null | undefined,
): string {
  const { name, logoUrl } = operator ?? {}
  if (!name && !logoUrl) return ''
  const logo = logoUrl
    ? `<img src="${escapeHtml(logoUrl)}" alt="" class="client-logo">`
    : ''
  const label = name
    ? `<span class="operator-name">${escapeHtml(name)}</span>`
    : ''
  return `<div class="operator-brand">${logo}${label}</div>`
}
