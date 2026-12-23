/**
 * The "sign-up is full" page: only for an invite code with no uses left, and
 * only when the operator named an address to write to.
 *
 * Runs against a real account manager and OAuth store from @atproto/pds, on a
 * temporary directory and without a listening server, so a change in how
 * upstream refuses or counts invite codes fails here on a PDS bump. Nothing
 * reaches a PLC directory: a refused code stops the sign-up before that, and
 * the accounts that use codes up are made straight in the database.
 */
import { randomBytes } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest'
import { PDS, envToCfg, envToSecrets } from '@atproto/pds'
import {
  isInviteCodeRefusal,
  isInviteCodeUsedUp,
  isSignupFull,
  renderSignupFullPage,
  resolveInviteContactEmail,
} from '../lib/signup-full.js'

const CONTACT = 'invite@example.com'

let dir: string
let pds: PDS
const logger = { warn: vi.fn(), error: vi.fn() }

beforeAll(async () => {
  dir = mkdtempSync(path.join(tmpdir(), 'signup-full-'))
  const env = {
    hostname: 'pds.example.com',
    dataDirectory: dir,
    blobstoreDiskLocation: path.join(dir, 'blobs'),
    didPlcUrl: 'http://127.0.0.1:1',
    jwtSecret: randomBytes(16).toString('hex'),
    dpopSecret: randomBytes(32).toString('hex'),
    adminPassword: randomBytes(16).toString('hex'),
    plcRotationKeyK256PrivateKeyHex: randomBytes(32).toString('hex'),
    inviteRequired: true,
    devMode: true,
  }
  pds = await PDS.create(envToCfg(env), envToSecrets(env))
  await pds.ctx.accountManager.migrateOrThrow()
}, 60_000)

afterAll(async () => {
  await pds.destroy()
  rmSync(dir, { recursive: true, force: true })
})

let made = 0

/** Make a code with `total` uses and use it `used` times. */
async function inviteCode(total: number, used: number): Promise<string> {
  const code = `code-${randomBytes(4).toString('hex')}`
  const { accountManager } = pds.ctx
  await accountManager.createInviteCodes(
    [{ account: 'admin', codes: [code] }],
    total,
  )
  for (let i = 0; i < used; i++) {
    await accountManager.createAccount({
      did: `did:plc:${randomBytes(12).toString('hex')}`,
      handle: `member${++made}.pds.example.com`,
      // Only ever written to the database as text.
      repoCid: { toString: () => 'bafy-test' } as never,
      repoRev: '3jzfcijpj2z2a',
      inviteCode: code,
    })
  }
  return code
}

/** Sign up through the OAuth provider, as the callback does; the error it throws. */
async function refusal(code: string): Promise<unknown> {
  const provider = pds.ctx.oauthProvider
  if (!provider) throw new Error('OAuth provider not configured')
  try {
    await provider.accountManager.createAccount(
      'dev-00000000000000000000000000000000',
      { ipAddress: '127.0.0.1', userAgent: undefined, port: 0 },
      {
        locale: 'en',
        handle: `new-${randomBytes(3).toString('hex')}.pds.example.com`,
        email: 'new@example.com',
        password: randomBytes(32).toString('hex'),
        inviteCode: code,
      },
    )
  } catch (err) {
    return err
  }
  throw new Error('the sign-up went through')
}

function full(err: unknown, code: string | undefined, contact?: string) {
  return isSignupFull({
    accountManager: pds.ctx.accountManager,
    err,
    inviteCode: code,
    contactEmail: contact,
    logger,
  })
}

describe('isSignupFull, against the real account manager', () => {
  it('is true for a code whose last use is gone', async () => {
    const code = await inviteCode(2, 2)
    const err = await refusal(code)

    expect(isInviteCodeRefusal(err)).toBe(true)
    expect(await full(err, code, CONTACT)).toBe(true)
  })

  it('is false for a code that was disabled with uses left', async () => {
    const code = await inviteCode(2, 1)
    await pds.ctx.accountManager.disableInviteCodes({
      codes: [code],
      accounts: [],
    })
    const err = await refusal(code)

    // Upstream refuses it with the same words as a used-up one.
    expect(isInviteCodeRefusal(err)).toBe(true)
    expect(await full(err, code, CONTACT)).toBe(false)
  })

  it('is false for a code that does not exist', async () => {
    const err = await refusal('no-such-code')

    expect(isInviteCodeRefusal(err)).toBe(true)
    expect(await full(err, 'no-such-code', CONTACT)).toBe(false)
  })

  it('is false for another failure, even with the code used up', async () => {
    const code = await inviteCode(1, 1)

    expect(await full(new Error('disk full'), code, CONTACT)).toBe(false)
  })

  it('is false without an address to write to', async () => {
    const code = await inviteCode(1, 1)

    expect(await full(await refusal(code), code, undefined)).toBe(false)
  })

  it('is false when no code is configured', async () => {
    const code = await inviteCode(1, 1)

    expect(await full(await refusal(code), undefined, CONTACT)).toBe(false)
  })

  it('reads a code that has uses left, or none used, as not used up', async () => {
    const { accountManager } = pds.ctx

    expect(
      await isInviteCodeUsedUp(accountManager, await inviteCode(3, 2)),
    ).toBe(false)
    expect(
      await isInviteCodeUsedUp(accountManager, await inviteCode(3, 0)),
    ).toBe(false)
  })

  it('falls back to the old message when the lookup fails', async () => {
    const code = await inviteCode(1, 1)
    const err = await refusal(code)

    expect(
      await isSignupFull({
        accountManager: {
          getInviteCodesUses: () => Promise.reject(new Error('busy')),
          getInvitedByForAccounts: () => Promise.resolve({}),
        },
        err,
        inviteCode: code,
        contactEmail: CONTACT,
        logger,
      }),
    ).toBe(false)
  })
})

describe('isInviteCodeRefusal', () => {
  it('ends on a cause chain that loops', () => {
    const err = new Error('loop')
    err.cause = err
    expect(isInviteCodeRefusal(err)).toBe(false)
  })

  it('is false for something that is not an error', () => {
    expect(isInviteCodeRefusal('InvalidInviteCode')).toBe(false)
  })
})

describe('renderSignupFullPage', () => {
  it('says sign-up is full, that no account was made, and whom to write to', () => {
    const html = renderSignupFullPage(CONTACT)
    expect(html).toContain('<h1>Sign-up is full for now</h1>')
    expect(html).toContain(
      `Your account was not created. To ask for a place, write to ${CONTACT}.`,
    )
    expect(html).not.toContain('try again')
  })
})

describe('resolveInviteContactEmail', () => {
  it.each([undefined, '', '  '])('reads %j as not set', (raw) => {
    const warn = vi.fn()
    expect(resolveInviteContactEmail(raw, { warn })).toBeUndefined()
    expect(warn).not.toHaveBeenCalled()
  })

  it('trims an address', () => {
    expect(resolveInviteContactEmail(` ${CONTACT} `, { warn: vi.fn() })).toBe(
      CONTACT,
    )
  })

  it.each(['openmeet.net', 'write to invite@example.com'])(
    'warns about %j and ignores it',
    (raw) => {
      const warn = vi.fn()
      expect(resolveInviteContactEmail(raw, { warn })).toBeUndefined()
      expect(warn).toHaveBeenCalledOnce()
    },
  )
})
