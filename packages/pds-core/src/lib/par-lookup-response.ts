/**
 * Response body of /_internal/par-login-hint.
 *
 * `issuer` is the exact OAuth issuer the PDS advertises. auth-service sends
 * it as `iss` on the Atmosphere hand-off, and clients compare it verbatim,
 * so it must come from the OAuth provider, not from PDS_PUBLIC_URL (the two
 * differ, e.g. http vs https on `*.localhost`).
 */
export interface ParLookupResponse {
  /**
   * False when pds-core has no live request for the request_uri (it never
   * existed, expired, or was already used), true when it does. Lets the
   * login page tell "this sign-in can no longer finish" from "the lookup
   * failed". Absent from older pds-core versions, which the caller treats
   * as unknown.
   */
  found: boolean
  login_hint: string | null
  state: string | null
  client_id: string | null
  issuer: string | null
  /** The OIDC `prompt` the client sent (e.g. `create` for sign-up). */
  prompt: string | null
}

/** The PAR parameters this endpoint exposes. */
export interface ParLookupParameters {
  login_hint?: string
  state?: string
  client_id: string
  prompt?: string
}

/**
 * Build the response for a stored PAR request, or the all-null response when
 * the request is unknown or expired (not an error: there is just no hint).
 */
export function buildParLookupResponse(
  parameters: ParLookupParameters | null,
  issuer: string,
): ParLookupResponse {
  if (!parameters) {
    return {
      found: false,
      login_hint: null,
      state: null,
      client_id: null,
      issuer: null,
      prompt: null,
    }
  }
  return {
    found: true,
    login_hint: parameters.login_hint ?? null,
    state: parameters.state ?? null,
    client_id: parameters.client_id,
    issuer,
    prompt: parameters.prompt ?? null,
  }
}
