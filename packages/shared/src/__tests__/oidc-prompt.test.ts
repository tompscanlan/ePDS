import { describe, it, expect } from 'vitest'
import { promptAfterEpdsSignIn } from '../oidc-prompt.js'

describe('promptAfterEpdsSignIn', () => {
  it('drops login, which the email sign-in has just answered', () => {
    expect(promptAfterEpdsSignIn('login')).toBeUndefined()
  })

  it('drops create: the email sign-in makes the account when there is none', () => {
    expect(promptAfterEpdsSignIn('create')).toBeUndefined()
  })

  it('keeps the other tokens, in order', () => {
    expect(promptAfterEpdsSignIn('login consent')).toBe('consent')
    expect(promptAfterEpdsSignIn('create consent')).toBe('consent')
    expect(promptAfterEpdsSignIn('select_account create')).toBe(
      'select_account',
    )
    expect(promptAfterEpdsSignIn('consent')).toBe('consent')
  })

  it('reads repeated query keys and stray spaces as one list', () => {
    expect(promptAfterEpdsSignIn(['create', 'consent'])).toBe('consent')
    expect(promptAfterEpdsSignIn('  create   login  ')).toBeUndefined()
  })

  it('gives undefined for no prompt at all', () => {
    expect(promptAfterEpdsSignIn(undefined)).toBeUndefined()
    expect(promptAfterEpdsSignIn('')).toBeUndefined()
  })
})
