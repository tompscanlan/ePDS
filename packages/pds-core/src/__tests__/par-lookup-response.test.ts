import { describe, it, expect } from 'vitest'
import { buildParLookupResponse } from '../lib/par-lookup-response.js'

describe('buildParLookupResponse', () => {
  it('returns the stored PAR fields and the OAuth issuer', () => {
    expect(
      buildParLookupResponse(
        {
          login_hint: 'alice.test',
          state: 'st-1',
          client_id: 'https://app.example/m.json',
        },
        'http://pds.localhost:3000',
      ),
    ).toEqual({
      found: true,
      login_hint: 'alice.test',
      state: 'st-1',
      client_id: 'https://app.example/m.json',
      issuer: 'http://pds.localhost:3000',
      prompt: null,
    })
  })

  it('reports absent optional fields as null but keeps the issuer', () => {
    expect(
      buildParLookupResponse(
        { client_id: 'https://app.example/m.json' },
        'https://pds.example',
      ),
    ).toEqual({
      found: true,
      login_hint: null,
      state: null,
      client_id: 'https://app.example/m.json',
      issuer: 'https://pds.example',
      prompt: null,
    })
  })

  it('says not found, with all nulls, when the request is unknown or expired', () => {
    expect(buildParLookupResponse(null, 'https://pds.example')).toEqual({
      found: false,
      login_hint: null,
      state: null,
      client_id: null,
      issuer: null,
      prompt: null,
    })
  })

  it('passes the prompt on, so the login page can title a sign-up', () => {
    expect(
      buildParLookupResponse(
        { client_id: 'https://app.example/m.json', prompt: 'create' },
        'https://pds.example',
      ).prompt,
    ).toBe('create')
  })
})
