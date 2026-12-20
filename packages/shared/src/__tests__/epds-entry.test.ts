import { describe, expect, it } from 'vitest'
import {
  EPDS_ENTRY_PARAM,
  EPDS_ENTRY_SIGNUP,
  parseEpdsEntry,
} from '../epds-entry.js'

describe('parseEpdsEntry', () => {
  it('names the private parameter', () => {
    expect(EPDS_ENTRY_PARAM).toBe('epds_entry')
  })

  it('accepts exactly the values the chooser sets', () => {
    expect(parseEpdsEntry(EPDS_ENTRY_SIGNUP)).toBe('signup')
  })

  it('takes nothing else', () => {
    for (const raw of [
      undefined,
      null,
      '',
      'Signup',
      'signup ',
      ['signup'],
      { 0: 'signup' },
      1,
    ]) {
      expect(parseEpdsEntry(raw)).toBeNull()
    }
  })
})
