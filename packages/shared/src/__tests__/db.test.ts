import { describe, it, expect, beforeEach, afterEach } from 'vitest'
import Database from 'better-sqlite3'
import { EpdsDb } from '../db.js'
import * as fs from 'node:fs'
import * as path from 'node:path'
import * as os from 'node:os'

let db: EpdsDb
let dbPath: string

beforeEach(() => {
  dbPath = path.join(
    os.tmpdir(),
    `epds-test-${Date.now()}-${Math.random().toString(36).slice(2)}.sqlite`,
  )
  db = new EpdsDb(dbPath)
})

afterEach(() => {
  db.close()
  try {
    fs.unlinkSync(dbPath)
    // eslint-disable-next-line no-empty
  } catch {}
  try {
    fs.unlinkSync(dbPath + '-wal')
    // eslint-disable-next-line no-empty
  } catch {}
  try {
    fs.unlinkSync(dbPath + '-shm')
    // eslint-disable-next-line no-empty
  } catch {}
})

describe('Verification Token Operations', () => {
  it('creates and retrieves a token', () => {
    db.createVerificationToken({
      tokenHash: 'abc123',
      email: 'Test@Example.com',
      expiresAt: Date.now() + 60000,
      authRequestId: 'req-1',
      clientId: null,
      deviceInfo: 'Chrome',
      csrfToken: 'csrf-1',
    })

    const row = db.getVerificationToken('abc123')
    expect(row).toBeDefined()
    expect(row!.email).toBe('test@example.com') // lowercased
    expect(row!.authRequestId).toBe('req-1')
    expect(row!.used).toBe(0)
    expect(row!.attempts).toBe(0)
  })

  it('marks token as used', () => {
    db.createVerificationToken({
      tokenHash: 'token1',
      email: 'a@b.com',
      expiresAt: Date.now() + 60000,
      authRequestId: 'req-1',
      clientId: null,
      deviceInfo: null,
      csrfToken: 'csrf-1',
    })

    db.markVerificationTokenUsed('token1')
    const row = db.getVerificationToken('token1')
    expect(row!.used).toBe(1)
  })

  it('increments token attempts', () => {
    db.createVerificationToken({
      tokenHash: 'token2',
      email: 'a@b.com',
      expiresAt: Date.now() + 60000,
      authRequestId: 'req-1',
      clientId: null,
      deviceInfo: null,
      csrfToken: 'csrf-2',
    })

    expect(db.incrementTokenAttempts('token2')).toBe(1)
    expect(db.incrementTokenAttempts('token2')).toBe(2)
    expect(db.incrementTokenAttempts('token2')).toBe(3)
  })

  it('looks up token by CSRF', () => {
    db.createVerificationToken({
      tokenHash: 'token3',
      email: 'poll@test.com',
      expiresAt: Date.now() + 60000,
      authRequestId: 'req-3',
      clientId: 'https://app.example/client-metadata.json',
      deviceInfo: null,
      csrfToken: 'csrf-poll',
    })

    const row = db.getVerificationTokenByCsrf('csrf-poll')
    expect(row).toBeDefined()
    expect(row!.email).toBe('poll@test.com')
    expect(row!.clientId).toBe('https://app.example/client-metadata.json')
  })

  it('cleans up expired tokens', () => {
    db.createVerificationToken({
      tokenHash: 'expired',
      email: 'a@b.com',
      expiresAt: Date.now() - 1000, // already expired
      authRequestId: 'req-1',
      clientId: null,
      deviceInfo: null,
      csrfToken: 'csrf-x',
    })

    const cleaned = db.cleanupExpiredTokens()
    expect(cleaned).toBe(1)
    expect(db.getVerificationToken('expired')).toBeUndefined()
  })
})

describe('Backup Email Operations', () => {
  it('adds and verifies a backup email', () => {
    db.addBackupEmail('did:plc:123', 'backup@test.com', 'verify-hash')

    // Not verified yet
    expect(db.getDidByBackupEmail('backup@test.com')).toBeUndefined()

    // Verify
    expect(db.verifyBackupEmail('verify-hash')).toBe(true)
    expect(db.getDidByBackupEmail('backup@test.com')).toBe('did:plc:123')
  })

  it('lists backup emails for a DID', () => {
    db.addBackupEmail('did:plc:123', 'b1@test.com', 'h1')
    db.addBackupEmail('did:plc:123', 'b2@test.com', 'h2')

    const emails = db.getBackupEmails('did:plc:123')
    expect(emails).toHaveLength(2)
  })

  it('removes a backup email', () => {
    db.addBackupEmail('did:plc:123', 'remove@test.com', 'h3')
    db.removeBackupEmail('did:plc:123', 'remove@test.com')
    expect(db.getBackupEmails('did:plc:123')).toHaveLength(0)
  })
})

describe('Rate Limiting', () => {
  it('records and counts email sends', () => {
    db.recordEmailSend('rate@test.com', '1.2.3.4')
    db.recordEmailSend('rate@test.com', '1.2.3.4')

    expect(db.getEmailSendCount('rate@test.com', 60000)).toBe(2)
    expect(db.getIpSendCount('1.2.3.4', 60000)).toBe(2)
  })

  it('cleans up old rate limit entries', () => {
    // We can't easily test this without manipulating time,
    // but we can verify the method runs without error
    const cleaned = db.cleanupOldRateLimitEntries()
    expect(cleaned).toBeGreaterThanOrEqual(0)
  })
})

describe('Auth Flow Operations', () => {
  it('creates and retrieves an auth flow', () => {
    db.createAuthFlow({
      flowId: 'flow-1',
      requestUri: 'urn:ietf:params:oauth:request_uri:abc123',
      clientId: 'https://app.example/client',
      expiresAt: Date.now() + 600_000, // 10 min
    })

    const flow = db.getAuthFlow('flow-1')
    expect(flow).toBeDefined()
    expect(flow!.requestUri).toBe('urn:ietf:params:oauth:request_uri:abc123')
    expect(flow!.clientId).toBe('https://app.example/client')
    expect(flow!.email).toBeNull()
  })

  it('returns undefined for expired auth flows', () => {
    db.createAuthFlow({
      flowId: 'flow-expired',
      requestUri: 'urn:ietf:params:oauth:request_uri:expired',
      clientId: null,
      expiresAt: Date.now() - 1000, // already expired
    })

    expect(db.getAuthFlow('flow-expired')).toBeUndefined()
  })

  it('deletes an auth flow', () => {
    db.createAuthFlow({
      flowId: 'flow-delete',
      requestUri: 'urn:ietf:params:oauth:request_uri:delete',
      clientId: null,
      expiresAt: Date.now() + 600_000,
    })

    db.deleteAuthFlow('flow-delete')
    expect(db.getAuthFlow('flow-delete')).toBeUndefined()
  })

  it('cleans up expired auth flows', () => {
    db.createAuthFlow({
      flowId: 'flow-cleanup',
      requestUri: 'urn:ietf:params:oauth:request_uri:cleanup',
      clientId: null,
      expiresAt: Date.now() - 1000,
    })

    const cleaned = db.cleanupExpiredAuthFlows()
    expect(cleaned).toBeGreaterThanOrEqual(1)
    expect(db.getAuthFlow('flow-cleanup')).toBeUndefined()
  })
})

describe('Auth flow login_hint email', () => {
  const email = 'alice.private@example.com'

  function createFlow(
    flowId: string,
    extra: { expiresAt?: number; loginHintEmail?: string | null } = {},
  ): void {
    db.createAuthFlow({
      flowId,
      requestUri: `urn:ietf:params:oauth:request_uri:${flowId}`,
      clientId: null,
      expiresAt: extra.expiresAt ?? Date.now() + 600_000,
      loginHintEmail: extra.loginHintEmail,
    })
  }

  function storedEmailColumn(
    flowId: string,
  ): { login_hint_email: string | null } | undefined {
    return db['db']
      .prepare('SELECT login_hint_email FROM auth_flow WHERE flow_id = ?')
      .get(flowId) as { login_hint_email: string | null } | undefined
  }

  it('stores the email given at creation', () => {
    createFlow('lh-create', { loginHintEmail: email })
    expect(db.getAuthFlowLoginHintEmail('lh-create')).toBe(email)
  })

  it('returns null for a flow created without one, and for an unknown flow', () => {
    createFlow('lh-none')
    expect(db.getAuthFlowLoginHintEmail('lh-none')).toBeNull()
    expect(db.getAuthFlowLoginHintEmail('lh-unknown')).toBeNull()
  })

  it('replaces and clears the stored email', () => {
    createFlow('lh-update', { loginHintEmail: email })

    db.setAuthFlowLoginHintEmail('lh-update', 'other@example.com')
    expect(db.getAuthFlowLoginHintEmail('lh-update')).toBe('other@example.com')

    db.setAuthFlowLoginHintEmail('lh-update', null)
    expect(db.getAuthFlowLoginHintEmail('lh-update')).toBeNull()
  })

  it('does not return the email once the flow has expired', () => {
    createFlow('lh-expired', {
      loginHintEmail: email,
      expiresAt: Date.now() - 1000,
    })
    expect(db.getAuthFlowLoginHintEmail('lh-expired')).toBeNull()
  })

  it('keeps the email out of the general AuthFlowRow', () => {
    // Anything that logs or forwards a flow row must not be able to leak it.
    createFlow('lh-row', { loginHintEmail: email })
    expect(JSON.stringify(db.getAuthFlow('lh-row'))).not.toContain(email)
    expect(
      JSON.stringify(
        db.getAuthFlowByRequestUri('urn:ietf:params:oauth:request_uri:lh-row'),
      ),
    ).not.toContain(email)
  })

  it('removes the email with the flow row on delete and expiry cleanup', () => {
    createFlow('lh-delete', { loginHintEmail: email })
    createFlow('lh-cleanup', {
      loginHintEmail: email,
      expiresAt: Date.now() - 1000,
    })
    expect(storedEmailColumn('lh-cleanup')?.login_hint_email).toBe(email)

    db.deleteAuthFlow('lh-delete')
    db.cleanupExpiredAuthFlows()

    expect(storedEmailColumn('lh-delete')).toBeUndefined()
    expect(storedEmailColumn('lh-cleanup')).toBeUndefined()
  })
})

describe('Migration: v10 adds auth_flow.login_hint_email', () => {
  it('upgrades a v9 database in place and keeps existing flows', () => {
    const legacyPath = path.join(
      os.tmpdir(),
      `epds-legacy-${Date.now()}-${Math.random().toString(36).slice(2)}.sqlite`,
    )
    const legacy = new Database(legacyPath)
    legacy.exec(`
      CREATE TABLE schema_version (version INTEGER NOT NULL);
      INSERT INTO schema_version (version) VALUES (9);
      CREATE TABLE auth_flow (
        flow_id TEXT PRIMARY KEY, request_uri TEXT NOT NULL, client_id TEXT,
        email TEXT, handle_mode TEXT, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL
      );
      INSERT INTO auth_flow (flow_id, request_uri, created_at, expires_at)
        VALUES ('legacy-flow', 'urn:legacy', 1, ${Date.now() + 600_000});
    `)
    legacy.close()

    const upgraded = new EpdsDb(legacyPath)
    try {
      expect(upgraded.getAuthFlow('legacy-flow')?.requestUri).toBe('urn:legacy')
      expect(upgraded.getAuthFlowLoginHintEmail('legacy-flow')).toBeNull()

      upgraded.setAuthFlowLoginHintEmail('legacy-flow', 'a@example.com')
      expect(upgraded.getAuthFlowLoginHintEmail('legacy-flow')).toBe(
        'a@example.com',
      )
    } finally {
      upgraded.close()
      for (const suffix of ['', '-wal', '-shm']) {
        fs.rmSync(legacyPath + suffix, { force: true })
      }
    }
  })
})

describe('Migrations run whole or not at all', () => {
  /** An old database at `version`, with `extra` columns already on auth_flow. */
  function legacyDb(version: number, extra: string[]) {
    const legacyPath = path.join(
      os.tmpdir(),
      `epds-atomic-${Date.now()}-${Math.random().toString(36).slice(2)}.sqlite`,
    )
    const legacy = new Database(legacyPath)
    const columns = [
      ...(version >= 10 ? ['login_hint_email TEXT'] : []),
      ...(version >= 11 ? ['connect_provider TEXT'] : []),
      ...(version >= 12
        ? [
            'connect_account_id TEXT',
            'connect_login TEXT',
            'connect_at INTEGER',
            'connect_state TEXT',
          ]
        : []),
      ...extra,
    ]
    legacy.exec(`
      CREATE TABLE schema_version (version INTEGER NOT NULL);
      INSERT INTO schema_version (version) VALUES (${version});
      CREATE TABLE auth_flow (
        flow_id TEXT PRIMARY KEY, request_uri TEXT NOT NULL, client_id TEXT,
        email TEXT, handle_mode TEXT, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL
        ${columns.map((c) => `, ${c}`).join('')}
      );
    `)
    legacy.close()
    return legacyPath
  }

  function inspect(legacyPath: string) {
    const raw = new Database(legacyPath)
    try {
      return {
        version: (
          raw.prepare('SELECT version FROM schema_version').get() as {
            version: number
          }
        ).version,
        columns: (
          raw.prepare('PRAGMA table_info(auth_flow)').all() as {
            name: string
          }[]
        ).map((c) => c.name),
      }
    } finally {
      raw.close()
    }
  }

  function cleanup(legacyPath: string) {
    for (const suffix of ['', '-wal', '-shm']) {
      fs.rmSync(legacyPath + suffix, { force: true })
    }
  }

  it('v13 that fails on its second column leaves no first column and keeps version 12', () => {
    // As if an earlier crash had left the last column of v13 behind.
    const legacyPath = legacyDb(12, ['code_session_at INTEGER'])
    try {
      expect(() => new EpdsDb(legacyPath)).toThrow(/duplicate column/i)
      const after = inspect(legacyPath)
      expect(after.version).toBe(12)
      expect(after.columns).not.toContain('code_session_id')
    } finally {
      cleanup(legacyPath)
    }
  })

  it('v12 that fails on its last column leaves none of its columns and keeps version 11', () => {
    const legacyPath = legacyDb(11, ['connect_state TEXT'])
    try {
      expect(() => new EpdsDb(legacyPath)).toThrow(/duplicate column/i)
      const after = inspect(legacyPath)
      expect(after.version).toBe(11)
      for (const c of ['connect_account_id', 'connect_login', 'connect_at']) {
        expect(after.columns).not.toContain(c)
      }
    } finally {
      cleanup(legacyPath)
    }
  })

  it('a failed migration can be run again once what blocked it is gone', () => {
    const legacyPath = legacyDb(12, ['code_session_at INTEGER'])
    try {
      expect(() => new EpdsDb(legacyPath)).toThrow(/duplicate column/i)
      const raw = new Database(legacyPath)
      raw.exec('ALTER TABLE auth_flow DROP COLUMN code_session_at')
      raw.close()
      new EpdsDb(legacyPath).close()
      const after = inspect(legacyPath)
      expect(after.version).toBeGreaterThanOrEqual(13)
      expect(after.columns).toEqual(
        expect.arrayContaining(['code_session_id', 'code_session_at']),
      )
    } finally {
      cleanup(legacyPath)
    }
  })

  it('upgrades a v10 database through v11, v12 and v13 in order', () => {
    const legacyPath = legacyDb(10, [])
    try {
      new EpdsDb(legacyPath).close()
      const after = inspect(legacyPath)
      expect(after.version).toBeGreaterThanOrEqual(13)
      expect(after.columns).toEqual(
        expect.arrayContaining([
          'connect_provider',
          'connect_account_id',
          'connect_login',
          'connect_at',
          'connect_state',
          'code_session_id',
          'code_session_at',
        ]),
      )
    } finally {
      cleanup(legacyPath)
    }
  })
})

describe('Migration: v9 is a no-op (client_logins preserved)', () => {
  it('client_logins table still exists after all migrations', () => {
    // v9 was originally a DROP but changed to a no-op. The table is no
    // longer used by current code but kept to avoid breaking rollbacks.
    const tables = db['db']
      .prepare(
        `SELECT name FROM sqlite_master WHERE type='table' AND name='client_logins'`,
      )
      .all()
    expect(tables).toHaveLength(1)
  })

  it('schema version is at least 9 after migration', () => {
    const row = db['db']
      .prepare('SELECT version FROM schema_version')
      .get() as { version: number }
    expect(row.version).toBeGreaterThanOrEqual(9)
  })
})

describe('auth_flow pending connect (v11, v12)', () => {
  const GITHUB = { provider: 'github', accountId: '583231', login: 'alice-gh' }

  function createFlow(flowId: string, expiresAt = Date.now() + 600_000): void {
    db.createAuthFlow({
      flowId,
      requestUri: `urn:ietf:params:oauth:request_uri:${flowId}`,
      clientId: null,
      expiresAt,
    })
  }

  it('starts with none, and shows the account on the flow row once set', () => {
    createFlow('c-set')
    expect(db.getAuthFlow('c-set')?.connect).toBeNull()

    const before = Date.now()
    expect(db.setAuthFlowConnect('c-set', GITHUB)).toBe(true)
    const connect = db.getAuthFlow('c-set')?.connect
    expect(connect).toMatchObject({ ...GITHUB, state: 'pending' })
    expect(connect?.at).toBeGreaterThanOrEqual(before)
    expect(
      db.getAuthFlowByRequestUri('urn:ietf:params:oauth:request_uri:c-set')
        ?.connect?.login,
    ).toBe('alice-gh')
  })

  it('writes nothing for an unknown or expired flow', () => {
    createFlow('c-expired', Date.now() - 1000)
    expect(db.setAuthFlowConnect('nobody', GITHUB)).toBe(false)
    expect(db.setAuthFlowConnect('c-expired', GITHUB)).toBe(false)
    expect(db.beginAuthFlowConnect('c-expired', 60_000)).toBeNull()
  })

  it('is begun once: the first caller gets it, later ones nothing', () => {
    createFlow('c-begin')
    expect(db.beginAuthFlowConnect('c-begin', 60_000)).toBeNull()

    db.setAuthFlowConnect('c-begin', GITHUB)
    expect(db.beginAuthFlowConnect('c-begin', 60_000)).toMatchObject({
      ...GITHUB,
      state: 'in-flight',
    })
    expect(db.beginAuthFlowConnect('c-begin', 60_000)).toBeNull()
    expect(db.getAuthFlow('c-begin')?.connect?.state).toBe('in-flight')
  })

  it('cannot be begun once it is older than the lifetime asked for', () => {
    createFlow('c-old')
    db.setAuthFlowConnect('c-old', GITHUB)
    db['db']
      .prepare('UPDATE auth_flow SET connect_at = ? WHERE flow_id = ?')
      .run(Date.now() - 11 * 60_000, 'c-old')
    expect(db.beginAuthFlowConnect('c-old', 10 * 60_000)).toBeNull()
    expect(db.getAuthFlow('c-old')?.connect?.state).toBe('pending')
  })

  it('records a mismatch only for a connect in flight, and can be cleared', () => {
    createFlow('c-mm')
    expect(db.markAuthFlowConnectMismatch('c-mm')).toBe(false)
    db.setAuthFlowConnect('c-mm', GITHUB)
    expect(db.markAuthFlowConnectMismatch('c-mm')).toBe(false)
    db.beginAuthFlowConnect('c-mm', 60_000)
    expect(db.markAuthFlowConnectMismatch('c-mm')).toBe(true)
    expect(db.getAuthFlow('c-mm')?.connect?.state).toBe('mismatch')

    db.clearAuthFlowConnect('c-mm')
    expect(db.getAuthFlow('c-mm')?.connect).toBeNull()
    // A later one starts afresh.
    db.setAuthFlowConnect('c-mm', { ...GITHUB, login: null })
    expect(db.getAuthFlow('c-mm')?.connect).toMatchObject({
      state: 'pending',
      login: null,
    })
  })

  it('stops being begun when the flow expires, and goes with the row', () => {
    createFlow('c-lapse', Date.now() + 50)
    db.setAuthFlowConnect('c-lapse', GITHUB)
    // Move the flow's expiry into the past, as the clock would.
    db['db']
      .prepare('UPDATE auth_flow SET expires_at = ? WHERE flow_id = ?')
      .run(Date.now() - 1, 'c-lapse')
    expect(db.beginAuthFlowConnect('c-lapse', 60_000)).toBeNull()
    expect(db.getAuthFlow('c-lapse')).toBeUndefined()

    createFlow('c-delete')
    db.setAuthFlowConnect('c-delete', GITHUB)
    db.deleteAuthFlow('c-delete')
    expect(db.beginAuthFlowConnect('c-delete', 60_000)).toBeNull()
  })

  it('is per flow', () => {
    createFlow('c-a')
    createFlow('c-b')
    db.setAuthFlowConnect('c-a', GITHUB)
    expect(db.beginAuthFlowConnect('c-b', 60_000)).toBeNull()
    expect(db.beginAuthFlowConnect('c-a', 60_000)?.provider).toBe('github')
  })

  it('records the session an emailed code created on the flow (v13), the latest winning', () => {
    createFlow('c-code')
    expect(db.getAuthFlow('c-code')?.codeSession).toBeNull()
    const before = Date.now()
    expect(db.recordAuthFlowCodeSession('c-code', 'sess-1')).toBe(true)
    expect(db.getAuthFlow('c-code')?.codeSession).toMatchObject({
      sessionId: 'sess-1',
    })
    expect(db.getAuthFlow('c-code')?.codeSession?.at).toBeGreaterThanOrEqual(
      before,
    )
    db.recordAuthFlowCodeSession('c-code', 'sess-2')
    expect(db.getAuthFlow('c-code')?.codeSession?.sessionId).toBe('sess-2')
    // It is not the pending connect, and clearing that leaves it.
    db.clearAuthFlowConnect('c-code')
    expect(db.getAuthFlow('c-code')?.codeSession?.sessionId).toBe('sess-2')
  })

  it('records no code session for an unknown or expired flow', () => {
    createFlow('c-code-old', Date.now() - 1000)
    expect(db.recordAuthFlowCodeSession('nobody', 's')).toBe(false)
    expect(db.recordAuthFlowCodeSession('c-code-old', 's')).toBe(false)
  })

  it('upgrades a v10 database in place and keeps existing flows', () => {
    const legacyPath = path.join(
      os.tmpdir(),
      `epds-legacy-${Date.now()}-${Math.random().toString(36).slice(2)}.sqlite`,
    )
    const legacy = new Database(legacyPath)
    legacy.exec(`
      CREATE TABLE schema_version (version INTEGER NOT NULL);
      INSERT INTO schema_version (version) VALUES (10);
      CREATE TABLE auth_flow (
        flow_id TEXT PRIMARY KEY, request_uri TEXT NOT NULL, client_id TEXT,
        email TEXT, handle_mode TEXT, login_hint_email TEXT,
        created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL
      );
      INSERT INTO auth_flow (flow_id, request_uri, created_at, expires_at)
        VALUES ('legacy-flow', 'urn:legacy', 1, ${Date.now() + 600_000});
    `)
    legacy.close()

    const upgraded = new EpdsDb(legacyPath)
    try {
      expect(upgraded.getAuthFlow('legacy-flow')?.connect).toBeNull()
      expect(upgraded.setAuthFlowConnect('legacy-flow', GITHUB)).toBe(true)
      expect(
        upgraded.beginAuthFlowConnect('legacy-flow', 60_000),
      ).toMatchObject({ provider: 'github', accountId: '583231' })
    } finally {
      upgraded.close()
      for (const suffix of ['', '-wal', '-shm']) {
        fs.rmSync(legacyPath + suffix, { force: true })
      }
    }
  })
})
