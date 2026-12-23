/**
 * Tests for buildOtpInputProps — derives HTML input attributes from OTP config.
 *
 * Covers:
 * 1. Correct pattern and placeholder for numeric charset
 * 2. Correct pattern and placeholder for alphanumeric charset
 * 3. Pattern and placeholder length match the requested otpLength
 * 4. Numeric pattern rejects letters
 * 5. Alphanumeric pattern accepts both letters and digits
 */
import { describe, it, expect } from 'vitest'
import {
  buildOtpInputFilter,
  buildOtpInputProps,
  describeOtpCode,
  resolvePreviewOtpCharset,
} from '../otp-input.js'
import { renderRecoveryOtpForm } from '../routes/recovery.js'

describe('Recovery flow: OTP input props', () => {
  it('numeric charset produces digit-only pattern and zero placeholder', () => {
    const props = buildOtpInputProps(8, 'numeric')
    expect(props.pattern).toBe('[0-9]{8}')
    expect(props.placeholder).toBe('00000000')
    expect(props.inputmode).toBe('numeric')
    expect(props.autocapitalize).toBe('off')
  })

  it('alphanumeric charset produces alphanumeric pattern and X placeholder', () => {
    const props = buildOtpInputProps(8, 'alphanumeric')
    expect(props.pattern).toBe('[A-Z0-9]{8}')
    expect(props.placeholder).toBe('XXXXXXXX')
    expect(props.inputmode).toBe('text')
    expect(props.autocapitalize).toBe('characters')
  })

  it('pattern and placeholder length match otpLength', () => {
    const numeric = buildOtpInputProps(6, 'numeric')
    expect(numeric.pattern).toBe('[0-9]{6}')
    expect(numeric.placeholder).toHaveLength(6)
    const numericRe = new RegExp(`^${numeric.pattern}$`)
    expect(numericRe.test('123456')).toBe(true)
    expect(numericRe.test('12345')).toBe(false) // too short
    expect(numericRe.test('1234567')).toBe(false) // too long

    const alpha = buildOtpInputProps(6, 'alphanumeric')
    expect(alpha.pattern).toBe('[A-Z0-9]{6}')
    expect(alpha.placeholder).toHaveLength(6)
    const alphaRe = new RegExp(`^${alpha.pattern}$`)
    expect(alphaRe.test('A1B2C3')).toBe(true)
    expect(alphaRe.test('A1B2C')).toBe(false) // too short
    expect(alphaRe.test('A1B2C3D')).toBe(false) // too long
  })

  it('numeric pattern does not accept letters', () => {
    const { pattern } = buildOtpInputProps(8, 'numeric')
    const re = new RegExp(`^${pattern}$`)
    expect(re.test('12345678')).toBe(true)
    expect(re.test('1234567A')).toBe(false)
  })

  it('alphanumeric pattern accepts both letters and digits', () => {
    const { pattern } = buildOtpInputProps(8, 'alphanumeric')
    const re = new RegExp(`^${pattern}$`)
    expect(re.test('A1B2C3D4')).toBe(true)
    expect(re.test('12345678')).toBe(true)
    expect(re.test('ABCDEFGH')).toBe(true)
    expect(re.test('abcdefgh')).toBe(false) // lowercase rejected
    expect(re.test('A1B2C3D')).toBe(false) // one short
  })
})

describe('Server-rendered OTP character filter', () => {
  it('removes unsupported characters under the numeric policy', () => {
    expect('a1-!'.replace(buildOtpInputFilter('numeric'), '')).toBe('1')
  })

  it('preserves letters and digits under the alphanumeric policy', () => {
    expect('a1-!'.replace(buildOtpInputFilter('alphanumeric'), '')).toBe('a1')
  })
})

describe('describeOtpCode', () => {
  // Every length OTP_LENGTH allows.
  it.each([
    [4, 'a 4-digit code'],
    [5, 'a 5-digit code'],
    [6, 'a 6-digit code'],
    [7, 'a 7-digit code'],
    [8, 'an 8-digit code'],
    [9, 'a 9-digit code'],
    [10, 'a 10-digit code'],
    [11, 'an 11-digit code'],
    [12, 'a 12-digit code'],
  ])('%i', (length, text) => {
    expect(describeOtpCode(length, 'numeric')).toBe(text)
  })

  it('says character for a code with letters', () => {
    expect(describeOtpCode(8, 'alphanumeric')).toBe('an 8-character code')
  })

  it('is what the recovery page says', () => {
    const html = renderRecoveryOtpForm({
      email: 'user@example.com',
      csrfToken: 'csrf',
      requestUri: 'urn:ietf:params:oauth:request_uri:req-abc',
      otpLength: 8,
      otpCharset: 'numeric',
      heartbeatEnabled: false,
    })
    expect(html).toContain('we sent an 8-digit code to')
  })
})

describe('Recovery preview: OTP charset override', () => {
  it.each(['numeric', 'alphanumeric'] as const)(
    'uses a supported %s override',
    (requested) => {
      expect(resolvePreviewOtpCharset(requested, 'numeric')).toBe(requested)
    },
  )

  it('falls back to the configured policy for unsupported values', () => {
    expect(resolvePreviewOtpCharset('unsupported', 'alphanumeric')).toBe(
      'alphanumeric',
    )
    expect(resolvePreviewOtpCharset(undefined, 'numeric')).toBe('numeric')
  })
})
