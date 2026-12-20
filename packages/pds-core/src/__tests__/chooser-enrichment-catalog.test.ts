/**
 * The chooser script recognises upstream's "Need an account?" label, its
 * "Sign up" button and its "Sign out" wording by text, because the rendered
 * markup carries no ids. This reads the lingui catalogs shipped in the
 * installed `@atproto/oauth-provider-ui` and the constants of
 * `@atproto/oauth-provider-api` the script's sign-out call copies, so an
 * upgrade that adds a locale or reword one fails here instead of leaving a
 * dead label on the page.
 */
import { readFileSync, readdirSync, realpathSync } from 'node:fs'
import { createRequire } from 'node:module'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'
import {
  UPSTREAM_CHOOSER_TEXTS,
  buildChooserEnrichmentScript,
} from '../chooser-enrichment.js'

const require = createRequire(import.meta.url)
const uiDist = dirname(
  require.resolve('@atproto/oauth-provider-ui/bundle-manifest.json'),
)

/** Every translation of one upstream message id, across all catalogs. */
function catalogValues(id: string): Set<string> {
  const values = new Set<string>()
  for (const file of readdirSync(uiDist)) {
    if (!/^(messages|auth-shell)-.*\.js$/.test(file)) continue
    const source = readFileSync(join(uiDist, file), 'utf8')
    const match = new RegExp(String.raw`"${id}":(\[[^\]]*\])`).exec(source)
    if (!match) continue
    const parts = JSON.parse(match[1]) as unknown[]
    if (parts.every((part) => typeof part === 'string')) {
      values.add(parts.join(''))
    }
  }
  return values
}

describe('the upstream strings the chooser script matches', () => {
  it.each([
    ['needAccount', '8DYiyg'],
    ['signUp', 'e-RpCP'],
    ['signOut', 'MzTcmM'],
  ] as const)('%s lists every translation of message %s', (key, id) => {
    const upstream = catalogValues(id)
    expect(upstream.size).toBeGreaterThan(1)
    expect(new Set(Object.values(UPSTREAM_CHOOSER_TEXTS[key]))).toEqual(
      upstream,
    )
  })

  it('are all in the script, escaped to ASCII so they survive any charset', () => {
    const script = buildChooserEnrichmentScript()
    for (const texts of Object.values(UPSTREAM_CHOOSER_TEXTS)) {
      for (const text of Object.values(texts)) {
        const escaped = JSON.stringify(text).replaceAll(
          /[\u0080-\uffff]/g,
          (c) => '\\u' + c.charCodeAt(0).toString(16).padStart(4, '0'),
        )
        expect(script).toContain(escaped)
        if (escaped !== JSON.stringify(text)) expect(script).not.toContain(text)
      }
    }
  })
})

describe('the provider API the sign-out button calls', () => {
  it('has the endpoint prefix and CSRF names the script uses', () => {
    // The api package is a sibling of the provider in pnpm's store; read its
    // constants file rather than import an ESM-only package from here.
    const provider = realpathSync(
      join(
        dirname(fileURLToPath(import.meta.url)),
        '..',
        '..',
        'node_modules',
        '@atproto',
        'oauth-provider',
      ),
    )
    const constants = readFileSync(
      join(dirname(provider), 'oauth-provider-api', 'dist', 'constants.js'),
      'utf8',
    )
    const read = (name: string) =>
      new RegExp(String.raw`export const ${name} = '([^']+)'`).exec(
        constants,
      )?.[1]
    const script = buildChooserEnrichmentScript()
    expect(script).toContain(
      `var API_PREFIX = '${read('API_ENDPOINT_PREFIX')}';`,
    )
    expect(script).toContain(`var CSRF_COOKIE = '${read('CSRF_COOKIE_NAME')}';`)
    expect(script).toContain(`'${read('CSRF_HEADER_NAME')}': readCookie`)
  })
})
