/**
 * Chooser enrichment for HYPER-268 cross-client session reuse.
 *
 * Upstream `@atproto/oauth-provider` renders its account chooser at
 * `/account` as a compiled React SPA that shows each bound account as a
 * clickable row — handle only, no email. For ePDS deployments where
 * handles may be randomly generated, users can't tell which account is
 * theirs, so we augment the chooser via response rewriting: inject a
 * post-hydration script that (a) appends each account's email alongside
 * the handle (email is already in `__deviceSessions` but not rendered),
 * (b) points upstream's "Need an account? / Sign up" block at
 * auth-service's email form (ePDS signup goes through auth-service, not
 * upstream), or hides it when there is no flow to resume, (c) rebinds
 * upstream's "Another account" button to hard-navigate to auth-service's
 * email form instead of letting the upstream SPA swap to its stock
 * sign-in form, and (d) adds a "Sign out" button under each remembered
 * account, which calls the provider's own sign-out API.
 *
 * The approach mirrors PR #9's CSS injection pattern for trusted-client
 * branding: intercept `/account*` HTML responses, inject a `<script>`
 * into the `<head>`, and update CSP `script-src` with the new hash.
 */

import { createHash } from 'node:crypto'
import type {
  ClientMetadata,
  HandleMode,
  ResolveClientMetadataOptions,
} from '@certified-app/shared'
import {
  EPDS_ENTRY_ANOTHER_ACCOUNT,
  EPDS_ENTRY_PARAM,
  EPDS_ENTRY_SIGNUP,
  resolveHandleMode,
  VALID_HANDLE_MODES,
} from '@certified-app/shared'

/**
 * The strings of the upstream account chooser (`@atproto/oauth-provider-ui`,
 * its lingui catalogs) that the injected script has to recognise on the
 * page, by locale: "Need an account?" (message 8DYiyg), the "Sign up"
 * button under it (e-RpCP), and "Sign out" (MzTcmM), which the script reuses
 * as the label of the control it adds to each account. The rendered markup
 * carries no ids, so text is all there is to match; the test
 * `chooser-enrichment-catalog.test.ts` reads the installed package's
 * catalogs and fails when an upgrade adds or changes one of these.
 */
export const UPSTREAM_CHOOSER_TEXTS = {
  needAccount: {
    en: 'Need an account?',
    es: '¿Necesitas una cuenta?',
    fr: "Besoin d'un compte ?",
    ja: 'アカウントを持っていませんか？',
    ko: '계정이 필요하신가요?',
    ro: 'Aveți nevoie de un cont?',
    sv: 'Behöver du ett konto?',
  },
  signUp: {
    en: 'Sign up',
    es: 'Registrarse',
    fr: 'Inscription',
    ja: 'サインアップ',
    ko: '가입',
    ro: 'Înscrieți-vă',
    sv: 'Registrera dig',
  },
  signOut: {
    en: 'Sign out',
    es: 'Sign out',
    fr: 'Déconnecter',
    ja: 'サインアウト',
    ko: '로그아웃',
    ro: 'Deconectare',
    sv: 'Logga ut',
  },
} as const

/** `JSON.stringify` that is safe to inline in a script and in ASCII. */
function asciiJson(value: unknown): string {
  return JSON.stringify(value).replaceAll(
    /[\u0080-\uffff]/g,
    (c) => '\\u' + c.charCodeAt(0).toString(16).padStart(4, '0'),
  )
}

/**
 * The account an element's own text names, or null: the text, trimmed and
 * with one leading `@` removed, must be a handle or a DID exactly. A part
 * of one does not count (`val.pds.test` is not in `al.pds.test`, and the
 * first of two accounts must not stand for the second). Plain ES5 source,
 * inlined into the injected script, and also evaluated by its test.
 */
export const MATCH_CHOOSER_ROW_JS = `function matchChooserRow(own, byHandle, byDid) {
    var text = String(own).trim();
    if (text.charAt(0) === '@') text = text.slice(1);
    return byHandle[text] || byDid[text] || null;
  }`

/**
 * The request the chooser's "Sign out" link sends, as plain ES5 source inlined
 * into the injected script and also evaluated by its tests, which send what
 * it returns to the real provider API. The provider accepts an API call only
 * if it is a same-origin fetch with the CSRF cookie echoed in a header, so
 * `mode: 'same-origin'` is required: a plain fetch() sends
 * `Sec-Fetch-Mode: cors` and the provider answers 400.
 */
export const SIGN_OUT_REQUEST_JS = `var API_PREFIX = '/@atproto/oauth-provider/~api';
  var CSRF_COOKIE = 'csrf-token';
  var CSRF_HEADER = 'x-csrf-token';
  function readCookie(name, cookies) {
    var parts = String(cookies || '').split('; ');
    for (var i = 0; i < parts.length; i++) {
      var eq = parts[i].indexOf('=');
      if (eq > 0 && parts[i].slice(0, eq) === name) {
        return decodeURIComponent(parts[i].slice(eq + 1));
      }
    }
    return '';
  }
  function signOutRequest(did, cookies) {
    return {
      url: API_PREFIX + '/sign-out',
      init: {
        method: 'POST',
        mode: 'same-origin',
        credentials: 'same-origin',
        headers: { 'content-type': 'application/json', 'x-csrf-token': readCookie(CSRF_COOKIE, cookies) },
        body: JSON.stringify({ did: did }),
      },
    };
  }`

/**
 * The auth-service URL the chooser's "Another account" and "Sign up" go to
 * (and the last "Sign out"), as plain ES5 source inlined into the injected
 * script and also evaluated by its tests. It reads `window.location.search`.
 */
export const ANOTHER_ACCOUNT_URL_JS = `function buildAnotherAccountUrl(authOrigin, entry) {
    var params = new URLSearchParams(window.location.search || '');
    if (!params.has('request_uri')) return '';
    params.set('prompt', 'login');
    params.set('epds_skip_par_hint', '1');
    params.delete('login_hint');
    params.delete('${EPDS_ENTRY_PARAM}');
    if (entry) params.set('${EPDS_ENTRY_PARAM}', entry);
    return authOrigin + '/oauth/authorize?' + params.toString();
  }`

/**
 * Build the post-hydration enrichment script injected into `/account*`
 * HTML responses. Returns a JS source string that will run in the
 * browser with the SPA's origin.
 *
 * The script is pure — it takes no runtime parameters. That means the
 * script content (and its SHA256 hash used for CSP) is deterministic.
 *
 * Design constraints the script must respect at runtime:
 *   - Idempotent: runs repeatedly via MutationObserver, must not
 *     double-inject.
 *   - Fail-safe: upstream SPA restructures cause missing selectors;
 *     must not throw.
 *   - Self-contained: no external dependencies, no ES module imports —
 *     this runs in a plain `<script>` tag.
 */
export function buildChooserEnrichmentScript(): string {
  return `(function(){
  // Capture upstream's hydration data before the SPA reads it and unsets
  // the global. Two different globals carry the same account array shape
  // depending on which upstream route is rendering:
  //   - /oauth/authorize (the chooser that pops up mid OAuth flow)
  //     sets window.__sessions (type: readonly Session[])
  //   - /account          (the standalone account-management SPA)
  //     sets window.__deviceSessions (type: readonly ActiveDeviceSession[])
  // Both contain { account: { did, handle, email, ... }, ... }
  // so our DOM-enrichment heuristic can operate on either one. Legacy
  // sub/preferred_username fields are accepted as a fallback below for
  // older rendered pages.
  var captured = null;
  function interceptGlobal(name) {
    try {
      Object.defineProperty(window, name, {
        configurable: true,
        set: function(v) {
          captured = v;
          // Forward to a plain data prop so the SPA still sees the value.
          Object.defineProperty(window, name, {
            configurable: true, enumerable: true, writable: true, value: v,
          });
        },
        get: function() { return captured; },
      });
    } catch (_) {}
  }
  interceptGlobal('__deviceSessions');
  interceptGlobal('__sessions');

  // Current OAuth flow's handle-assignment mode, written into a
  // <meta name="epds-handle-mode"> by the pds-core middleware. When
  // "random", the handle is a server-generated opaque string that the
  // user never chose, so we hide it from the chooser and expose it only
  // via a title= tooltip — the email remains the primary identifier.
  // Any unknown / missing value disables hiding and renders handle +
  // email side-by-side, same as pre-Layer-4 behaviour.
  function readHandleMode() {
    try {
      var meta = document.querySelector('meta[name="epds-handle-mode"]');
      var v = meta && meta.getAttribute('content');
      if (v === 'random' || v === 'picker' || v === 'picker-with-random') return v;
    } catch (_) {}
    return null;
  }

  // Auth-service origin for "Another account" click redirect, written
  // into <meta name="epds-auth-origin"> by the pds-core middleware.
  // Empty/missing → rebind is skipped and upstream's click handler runs
  // (which swaps the chooser for upstream's stock sign-in form — not
  // what we want, but fail-closed is worse than the upstream default).
  function readAuthOrigin() {
    try {
      var meta = document.querySelector('meta[name="epds-auth-origin"]');
      var v = meta && meta.getAttribute('content');
      if (typeof v === 'string' && v) return v;
    } catch (_) {}
    return '';
  }

  // Build the auth-service URL the "Another account" rebind navigates
  // to. prompt=login is OIDC's force-reauth signal; auth-service's
  // shouldReuseSession honours it and falls through to the email form
  // instead of redirecting back to pds-core's chooser. Preserves
  // request_uri / client_id / scope etc. so the OAuth flow resumes
  // after the new account signs in.
  //
  // Adds epds_skip_par_hint=1 — an ePDS-private signal that tells
  // auth-service "ignore the login_hint stored in the PAR for this
  // request" (issue #138). The user clicked "Another account", so
  // they're overriding any hint the RP supplied at OAuth init: with
  // no hint resolved, the spec-correct rendering decision is the
  // email form. URL login_hint is also dropped; the PAR-body hint
  // can't be mutated from here, hence the explicit skip flag.
  //
  // The optional 'entry' says which control was clicked: it is added as the
  // ePDS-private epds_entry parameter, which only changes how auth-service
  // words its page. "Sign up" passes 'signup' (the page is then titled for
  // making an account), "Another account" 'another-account' (titled for
  // signing in with another account); it is not a security signal, prompt=login above is
  // what stops an existing session being reused.
  //
  // Returns '' when there is no request_uri in the current URL
  // (standalone /account navigation, bookmark, direct URL) — auth-service
  // rejects /oauth/authorize without request_uri with a 400, so letting
  // upstream handle the click is strictly better UX than a hard error
  // page. The caller skips the rebind in that case.
  ${ANOTHER_ACCOUNT_URL_JS}

  // Enrich each visible account row with its email. Runs repeatedly
  // via a MutationObserver because the SPA hydrates/re-renders after
  // initial HTML delivery.
  ${MATCH_CHOOSER_ROW_JS}
  function enrich(authOrigin) {
    if (!captured || !Array.isArray(captured)) return;
    var handleMode = readHandleMode();
    var hideHandle = handleMode === 'random';
    var byHandle = Object.create(null);
    var byDid = Object.create(null);
    captured.forEach(function(s) {
      var a = s && s.account;
      if (!a) return;
      var handle = a.handle || a.preferred_username;
      var did = a.did || a.sub;
      var info = { email: a.email || '', did: did || '' };
      if (handle) byHandle[handle] = info;
      if (did) byDid[did] = info;
    });

    // Find the deepest element whose own text content is a known handle
    // or DID (exactly, see matchChooserRow), and append the email next to
    // it. Upstream's markup varies between versions; walking by leaf-element text is more
    // resilient than guessing at class names. We skip elements that have
    // children whose text also matches (so we only label the deepest
    // match per row — usually a <span> or similar inline container).
    var root = document.getElementById('root');
    if (!root) return;
    var walker = document.createTreeWalker(root, NodeFilter.SHOW_ELEMENT);
    var node;
    var matches = [];
    while ((node = walker.nextNode())) {
      if (node.dataset && node.dataset.epdsEnriched) continue;
      // Compute "own text" — text content excluding descendant element
      // text. We approximate by joining Text-node children's data.
      var own = '';
      for (var i = 0; i < node.childNodes.length; i++) {
        var c = node.childNodes[i];
        if (c.nodeType === Node.TEXT_NODE) own += c.data;
      }
      if (!own) continue;
      var found = matchChooserRow(own, byHandle, byDid);
      if (found && found.email) {
        matches.push({ el: node, email: found.email, did: found.did });
      }
    }
    matches.forEach(function(m) {
      // Upstream wraps the handle span in a flex-row container:
      //   <span class="flex flex-wrap items-center">
      //     <span aria-label="Identifier">HANDLE</span>
      //   </span>
      // We append our email as a sibling of the handle AND flip that
      // container to flex-column, so handle and email stack as two
      // rows without needing wrap-line hacks. The outer row-level
      // flex (icon | wrap | chevron) is unaffected, so the chevron
      // stays snug to the right of whichever is the widest of the
      // two lines.
      //
      // Stable classes (epds-handle-label, epds-email-label) let
      // branding CSS restyle or reorder the pair via e.g.
      //   .epds-email-label { order: -1 }
      // No inline typography (font-size, color, weight) so normal CSS
      // specificity rules apply when branding wants to override.
      var label = document.createElement('span');
      label.className = 'epds-email-label';
      label.style.cssText =
        'min-width:0;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;'
      label.textContent = ' ' + m.email;
      var row = m.el.closest ? m.el.closest('button, [role="button"]') : null;
      addSignOut(row, m.did, m.email, authOrigin);
      if (m.el.dataset) m.el.dataset.epdsEnriched = '1';
      m.el.classList.add('epds-handle-label');
      var wrap = m.el.parentElement;
      if (wrap) {
        wrap.style.flexDirection = 'column';
        wrap.style.alignItems = 'flex-start';
        wrap.style.minWidth = '0';
        wrap.appendChild(label);
      } else {
        m.el.appendChild(label);
      }

      // Random-handle mode: the handle is server-assigned gibberish
      // the user never chose (e.g. "frail-ivy-cabbage.pds.example").
      // We use display:none — which removes the element from the
      // accessibility tree — intentionally. Announcing the opaque
      // string to screen-reader users carries no semantic value and
      // actively confuses the row's accessible name ("DID xyz, handle
      // frail-ivy-cabbage, email alice@example"). The email label
      // immediately below stays visible and announced; power users
      // can still inspect the handle via the tooltip we set on it.
      if (hideHandle) {
        var ownText = (m.el.textContent || '').trim();
        if (ownText) {
          label.title = ownText;
        }
        m.el.style.display = 'none';
      }
    });
  }

  // Upstream's own strings, by locale (see UPSTREAM_CHOOSER_TEXTS).
  var NEED_TEXTS = ${asciiJson(UPSTREAM_CHOOSER_TEXTS.needAccount)};
  var SIGNUP_TEXTS = ${asciiJson(UPSTREAM_CHOOSER_TEXTS.signUp)};
  var SIGNOUT_TEXTS = ${asciiJson(UPSTREAM_CHOOSER_TEXTS.signOut)};
  function inTexts(map, text) {
    for (var k in map) { if (map[k] === text) return true; }
    return false;
  }
  function trimmed(el) { return (el.textContent || '').trim(); }

  // The chooser's "Need an account? [Sign up]" block. Upstream's Sign up
  // leads to its own account-creation wizard, which ePDS does not use
  // (accounts are created through auth-service's email code), and the
  // bundle crashes there. So where there is an OAuth flow to resume the
  // button is rebound to the same auth-service email form as "Another
  // account" (a new email gets an account there), and the label stays with
  // it. The page is opened in its sign-up mode (titled "Create your
  // account"). Without one (standalone /account, or no auth origin configured)
  // there is nowhere to send the person, so the label and the button are
  // both hidden: a label with nothing under it leads nowhere. A lone
  // "Sign up" button (the welcome screen has one) is hidden too.
  // Idempotent via dataset.epdsSignup.
  function fixSignup(authOrigin) {
    var root = document.getElementById('root');
    if (!root) return;
    var url = authOrigin
      ? buildAnotherAccountUrl(authOrigin, '${EPDS_ENTRY_SIGNUP}')
      : '';
    var candidates = root.querySelectorAll('button, a, [role="button"]');
    for (var i = 0; i < candidates.length; i++) {
      var el = candidates[i];
      if (el.dataset && el.dataset.epdsSignup) continue;
      if (!inTexts(SIGNUP_TEXTS, trimmed(el))) continue;
      var label = el.previousElementSibling;
      var hasLabel = !!label && label.tagName === 'P' &&
        inTexts(NEED_TEXTS, trimmed(label));
      if (hasLabel && url) {
        el.addEventListener('click', function (e) {
          e.preventDefault();
          e.stopImmediatePropagation();
          window.location.href = url;
        }, true);
      } else {
        el.style.display = 'none';
        el.setAttribute('aria-hidden', 'true');
        if (hasLabel) {
          label.style.display = 'none';
          label.setAttribute('aria-hidden', 'true');
        }
      }
      if (el.dataset) el.dataset.epdsSignup = '1';
    }
  }

  // Upstream's chooser has no way to forget a remembered account. Its API
  // does: POST /@atproto/oauth-provider/~api/sign-out {did} removes the
  // account from this browser's device (CSRF cookie echoed in a header, as
  // the bundle's own client does). Add a small "Sign out" button under each
  // account row that calls it, then show what is left: the chooser again,
  // or the auth-service email form when no account remains.
  ${SIGN_OUT_REQUEST_JS}
  function signOutLabel() {
    var lang = ((document.documentElement && document.documentElement.lang) ||
      navigator.language || 'en').toLowerCase();
    return SIGNOUT_TEXTS[lang] || SIGNOUT_TEXTS[lang.split('-')[0]] ||
      SIGNOUT_TEXTS.en;
  }
  function addSignOut(row, did, name, authOrigin) {
    if (!row || !did || (row.dataset && row.dataset.epdsSignout)) return;
    var host = row.parentElement;
    if (!host) return;
    var btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'epds-signout';
    btn.textContent = signOutLabel();
    btn.setAttribute('aria-label', signOutLabel() + ' ' + name);
    btn.style.cssText =
      'align-self:flex-start;margin:-0.5rem 0 0 1rem;padding:0;border:0;' +
      'background:none;color:inherit;opacity:.7;font:inherit;font-size:.875rem;' +
      'text-decoration:underline;cursor:pointer;';
    btn.addEventListener('click', function (e) {
      e.preventDefault();
      e.stopPropagation();
      btn.disabled = true;
      var req = signOutRequest(did, document.cookie);
      fetch(req.url, req.init).then(function (res) {
        if (!res.ok) throw new Error('sign-out ' + res.status);
        var left = (captured || []).filter(function (s) {
          var a = s && s.account;
          return a && (a.did || a.sub) !== did;
        });
        var next = left.length === 0 && authOrigin ? buildAnotherAccountUrl(authOrigin) : '';
        if (next) window.location.href = next;
        else window.location.reload();
      }).catch(function () { btn.disabled = false; });
    });
    host.insertBefore(btn, row.nextSibling);
    if (row.dataset) row.dataset.epdsSignout = '1';
  }

  // Rebind upstream's "Another account" button so clicking it hard-
  // navigates to auth-service's email form instead of letting upstream's
  // React SPA swap the chooser for its stock sign-in component. Handler
  // is attached in capture phase so it runs before React's delegated
  // root-level listener. Idempotent via dataset.epdsRebound.
  function rebindAnotherAccount(authOrigin) {
    if (!authOrigin) return;
    // No request_uri on the current URL means we have no OAuth flow to
    // resume — buildAnotherAccountUrl would produce a URL auth-service
    // 400s on. Leave upstream's default handler alone in that case.
    if (!buildAnotherAccountUrl(authOrigin)) return;
    var root = document.getElementById('root');
    if (!root) return;
    // Upstream @atproto/oauth-provider-ui has rendered this as both a
    // div-with-role and a native button:
    //   <div role="button" aria-label="Sign in to an account that is not listed">
    //     Select another account
    //   </div>
    //   <button aria-label="Sign in to an account that is not listed">
    //     Select another account
    //   </button>
    // The aria-label copy changed in oauth-provider-ui 0.8 ("Login to
    // account…" -> "Sign in to an account…", visible text "Another
    // account" -> "Select another account"). Match either aria-label
    // on either element type, then fall back to either visible-text
    // variant on either element type so a future copy tweak degrades
    // rather than breaks.
    var ARIA_LABELS = [
      'Sign in to an account that is not listed',
      'Login to account that is not listed',
    ];
    var TEXTS = ['Select another account', 'Another account'];
    var btn = null;
    for (var a = 0; a < ARIA_LABELS.length && !btn; a++) {
      btn = root.querySelector(
        'button[aria-label="' +
          ARIA_LABELS[a] +
          '"], [role="button"][aria-label="' +
          ARIA_LABELS[a] +
          '"]',
      );
    }
    if (!btn) {
      var candidates = root.querySelectorAll('button, [role="button"]');
      for (var i = 0; i < candidates.length; i++) {
        if (TEXTS.indexOf((candidates[i].textContent || '').trim()) >= 0) {
          btn = candidates[i];
          break;
        }
      }
    }
    if (!btn || (btn.dataset && btn.dataset.epdsRebound)) return;
    btn.addEventListener(
      'click',
      function (e) {
        e.preventDefault();
        e.stopImmediatePropagation();
        window.location.href = buildAnotherAccountUrl(
          authOrigin,
          '${EPDS_ENTRY_ANOTHER_ACCOUNT}',
        );
      },
      true,
    );
    if (btn.dataset) btn.dataset.epdsRebound = '1';
  }

  function start() {
    var authOrigin = readAuthOrigin();
    function tick() {
      enrich(authOrigin);
      fixSignup(authOrigin);
      rebindAnotherAccount(authOrigin);
    }
    tick();
    var obs = new MutationObserver(tick);
    obs.observe(document.documentElement, { childList: true, subtree: true });
  }
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', start);
  } else {
    start();
  }
})();`
}

/** SHA256-in-base64 hash of an arbitrary string, CSP-style. */
export function sha256Base64(input: string): string {
  return createHash('sha256').update(input).digest('base64')
}

/** Escape a string for safe interpolation into a double-quoted HTML
 *  attribute value. Used for operator-configured inputs like authOrigin
 *  — not strictly user-controlled, but cheap defense-in-depth against
 *  attribute-escape injection if a misconfigured value contains `"`,
 *  `<`, or `&`. */
export function escapeHtmlAttr(s: string): string {
  return s
    .replaceAll('&', '&amp;')
    .replaceAll('"', '&quot;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
}

/**
 * Rewrite a Content-Security-Policy header value to authorise an inline
 * `<script>` with the given SHA256 hash. Handles two cases:
 *
 *   1. CSP has a `script-src` directive — append `'sha256-<hash>'` to it.
 *   2. CSP has no `script-src` directive (e.g. upstream relies on
 *      `default-src 'none'`) — append a fresh `; script-src
 *      'sha256-<hash>'` clause so our inline script isn't silently
 *      blocked.
 */
export function appendScriptHashToCsp(
  cspValue: string,
  scriptHash: string,
): string {
  if (/script-src\s+[^;]*/.test(cspValue)) {
    return cspValue.replace(
      /script-src\s+([^;]*)/,
      `script-src $1 'sha256-${scriptHash}'`,
    )
  }
  return `${cspValue}${cspValue.endsWith(';') ? '' : ';'} script-src 'sha256-${scriptHash}'`
}

/**
 * True if the given Express request should trigger chooser enrichment.
 * Upstream's `@atproto/oauth-provider` renders the account chooser on
 * two different routes:
 *
 *   - `/oauth/authorize` — rendered inline during an OAuth authorize
 *     request when a device session exists. URL stays at `/oauth/authorize`;
 *     the SPA hydrates from `window.__sessions`.
 *   - `/account*` — the standalone account-management SPA. Hydrates
 *     from `window.__deviceSessions`.
 *
 * We intercept both. The response rewriter only injects when the body
 * actually contains a `<head>` tag, so POST bodies and non-HTML
 * responses (e.g. the JSON API under `/oauth/authorize/accept`) pass
 * through unchanged.
 */
export function isChooserRequest(req: {
  method: string
  path: string
}): boolean {
  if (req.method !== 'GET') return false
  if (req.path === '/oauth/authorize') return true
  return /^\/account(?:\/.*)?$/.test(req.path)
}

/**
 * Inject a `<script>` tag at the very start of the `<head>` element in
 * an HTML body chunk. Returns the rewritten string and a boolean
 * indicating whether the head was found — callers use the flag to
 * decide whether to strip stale Content-Length / ETag headers.
 *
 * Deliberately only rewrites the first `<head>` occurrence: upstream's
 * HTML always has exactly one, and rewriting all occurrences would
 * break inline `<head>` text mentioned in user content (unlikely but
 * defensive).
 */
export function injectScriptIntoHead(
  body: string,
  scriptTag: string,
): { body: string; injected: boolean } {
  if (!body.includes('<head>')) {
    return { body, injected: false }
  }
  return {
    body: body.replace('<head>', `<head>${scriptTag}`),
    injected: true,
  }
}

/**
 * Inject a `<meta name="epds-handle-mode" content="...">` tag into the
 * `<head>` so the client-side enrichment script can read the current
 * OAuth flow's handle-assignment mode. Per-request value, stable tag
 * structure — no CSP impact because meta elements are not executable.
 *
 * Returns { body, injected } where `injected` is false if no `<head>`
 * was found (same contract as `injectScriptIntoHead`), so callers can
 * skip stale Content-Length stripping in that case.
 */
export function injectHandleModeMeta(
  body: string,
  handleMode: HandleMode,
): { body: string; injected: boolean } {
  const metaTag = `<meta name="epds-handle-mode" content="${handleMode}">`
  return injectScriptIntoHead(body, metaTag)
}

/**
 * Minimal shape of `http.ServerResponse` we need to wrap in the
 * chooser-enrichment middleware. We only call setHeader, end,
 * removeHeader, and read headersSent; keeping the type narrow lets
 * unit tests construct mocks without depending on Node's full http types.
 */
export interface ChooserEnrichmentResponse {
  setHeader: (name: string, value: string | string[] | number) => unknown
  // eslint-disable-next-line @typescript-eslint/no-explicit-any -- http.ServerResponse.end has complex overloads
  end: (chunk?: any, ...args: any[]) => unknown
  removeHeader: (name: string) => void
  readonly headersSent: boolean
}

/** Minimal Express request shape consumed by the middleware. Includes
 *  an optional `query` because the handle-mode resolver reads
 *  `epds_handle_mode` / `client_id` off the authorize URL when
 *  present; requests without parsed query treat those as absent and
 *  fall back through the resolver's precedence chain. */
export interface ChooserEnrichmentRequest {
  method: string
  path: string
  query?: Record<string, unknown>
}

/** Minimal Express middleware `next()` callback. */
export type ChooserEnrichmentNext = () => void

/** Factory deps for the chooser-enrichment middleware. */
export interface ChooserEnrichmentDeps {
  /** Client-metadata resolver — same function the CSS-injection
   *  middleware uses. Passed in so tests can stub without network. */
  resolveClientMetadata: (
    clientId: string,
    options?: ResolveClientMetadataOptions,
  ) => Promise<ClientMetadata>
  /** Auth-service origin (e.g. "https://auth.example") used by the
   *  injected script's "Another account" rebind to hard-navigate to
   *  the email form instead of letting upstream's SPA swap to its
   *  stock sign-in component. Written into a
   *  <meta name="epds-auth-origin"> tag per request. Empty string
   *  disables the rebind. */
  authOrigin?: string
}

/**
 * Build the Express middleware that intercepts HTML responses for the
 * upstream `/account*` chooser routes and injects the enrichment
 * script + CSP hash. The script content (and therefore its hash) is
 * computed once at factory time so the per-request work is just
 * header/body rewriting — same hot-path pattern as the cookie-domain
 * middleware.
 *
 * Per-request work: the middleware resolves the current OAuth flow's
 * handle-assignment mode from `req.query.epds_handle_mode` and the
 * client-metadata cache, and injects a `<meta name="epds-handle-mode">`
 * tag so the static enrichment script can hide the handle (with a
 * title= tooltip) when the mode is `random`. Meta tags don't contribute
 * to CSP script-src, so the script hash remains stable.
 *
 * Pure factory: side-effect-free at module load, safe to construct in
 * unit tests with a synthetic request/response pair.
 */
const DEFAULT_CHOOSER_ENRICHMENT_DEPS: ChooserEnrichmentDeps = {
  resolveClientMetadata: (): Promise<ClientMetadata> => Promise.resolve({}),
}

export function createChooserEnrichmentMiddleware(
  deps: ChooserEnrichmentDeps = DEFAULT_CHOOSER_ENRICHMENT_DEPS,
) {
  const { resolveClientMetadata: resolveMeta, authOrigin = '' } = deps

  const enrichmentJs = buildChooserEnrichmentScript()
  const enrichmentScriptHash = sha256Base64(enrichmentJs)
  const enrichmentScriptTag = `<script>${enrichmentJs}</script>`
  // authOrigin is operator-configured (derived from AUTH_HOSTNAME) and
  // always a valid origin URL in practice, but we HTML-escape it
  // anyway so a misconfiguration can't break the rewritten page or
  // enable attribute-escape injection.
  const authOriginMetaTag = `<meta name="epds-auth-origin" content="${escapeHtmlAttr(authOrigin)}">`

  return async function chooserEnrichmentMiddleware(
    req: ChooserEnrichmentRequest,
    res: ChooserEnrichmentResponse,
    next: ChooserEnrichmentNext,
  ): Promise<void> {
    if (!isChooserRequest(req)) {
      next()
      return
    }

    // Resolve the handle-assignment mode for this flow so the script
    // can decide whether to hide the handle. Uses the same three-level
    // precedence as auth-service (query > client metadata > env default)
    // via the shared resolver — otherwise the signup page and the
    // chooser can disagree about whether handles are user-chosen.
    //
    // We await the client-metadata lookup before wiring up res.end so
    // the injected <meta name="epds-handle-mode"> deterministically
    // reflects whatever the resolver returns. A fire-and-forget
    // .then() would race against upstream's synchronous res.end, which
    // can run in the same call stack as next() and beat the microtask.
    // On a warm cache the resolver is effectively synchronous; on
    // cache miss we pay the network fetch here, matching auth-
    // service's safeResolveClientMetadata contract. Failure degrades
    // silently to the query/env-derived fallback.
    const query = req.query ?? {}
    const clientId =
      typeof query.client_id === 'string' ? query.client_id : undefined
    const queryMode =
      typeof query.epds_handle_mode === 'string'
        ? query.epds_handle_mode
        : undefined
    let metaMode: string | undefined
    if (clientId) {
      try {
        const meta = await resolveMeta(clientId)
        const raw = meta.epds_handle_mode
        if (
          typeof raw === 'string' &&
          (VALID_HANDLE_MODES as readonly string[]).includes(raw)
        ) {
          metaMode = raw
        }
      } catch {
        // Degrade silently: metaMode stays undefined so resolveHandleMode
        // falls through to the query value or the env default.
      }
    }
    const handleMode = resolveHandleMode(queryMode, metaMode)

    // Wrap res.setHeader to append our script hash to CSP script-src.
    const origSetHeader = res.setHeader.bind(res)
    res.setHeader = (name: string, value: string | string[] | number) => {
      if (
        typeof name === 'string' &&
        name.toLowerCase() === 'content-security-policy' &&
        typeof value === 'string'
      ) {
        value = appendScriptHashToCsp(value, enrichmentScriptHash)
      }
      return origSetHeader(name, value)
    }

    // Wrap res.end to inject the <script> tag at the start of <head>.
    //
    // removeHeader() throws ERR_HTTP_HEADERS_SENT once the upstream has
    // flushed its status + headers. Upstream's SPA route writes headers
    // synchronously before calling res.end(), so we must be prepared for
    // headersSent=true when our wrapped end() fires. Skip the
    // Content-Length/ETag rewrite in that case — the response will still
    // reach the client with whatever length upstream declared (undefined
    // or chunked), which is harmless for this endpoint.
    const origEnd = res.end.bind(res)
    // eslint-disable-next-line @typescript-eslint/no-explicit-any -- http.ServerResponse.end overloads
    res.end = (chunk: any, ...args: any[]) => {
      const stripLengthHeaders = () => {
        if (res.headersSent) return
        res.removeHeader('Content-Length')
        res.removeHeader('ETag')
      }
      // Meta + script: inject both in a single <head> rewrite.
      // Order matters — the meta tag must appear before the script
      // tag in the DOM so the script can read document.querySelector
      // on DOMContentLoaded without needing a second MutationObserver
      // pass just for the meta. `handleMode` was finalised above
      // before next() ran, so no race with upstream's synchronous
      // res.end.
      const combinedHeadInjection =
        `<meta name="epds-handle-mode" content="${handleMode}">` +
        authOriginMetaTag +
        enrichmentScriptTag
      if (typeof chunk === 'string') {
        const { body, injected } = injectScriptIntoHead(
          chunk,
          combinedHeadInjection,
        )
        if (injected) {
          chunk = body
          stripLengthHeaders()
        }
      } else if (Buffer.isBuffer(chunk)) {
        const { body, injected } = injectScriptIntoHead(
          chunk.toString('utf-8'),
          combinedHeadInjection,
        )
        if (injected) {
          chunk = body
          stripLengthHeaders()
        }
      }
      return origEnd(chunk, ...args)
    }

    next()
  }
}
