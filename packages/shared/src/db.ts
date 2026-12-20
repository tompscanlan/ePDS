import Database from 'better-sqlite3'
import * as path from 'node:path'
import * as fs from 'node:fs'
import type { HandleMode } from './handle.js'

export interface VerificationTokenRow {
  tokenHash: string
  email: string
  createdAt: number
  expiresAt: number
  used: number
  authRequestId: string
  clientId: string | null
  deviceInfo: string | null
  csrfToken: string
  codeHash: string | null
  attempts: number
}

export interface BackupEmailRow {
  id: number
  did: string
  email: string
  verified: number
  verificationTokenHash: string | null
  createdAt: number
}

export interface EmailRateLimitRow {
  email: string
  ipAddress: string | null
  sentAt: number
}

export interface AuthFlowRow {
  flowId: string
  requestUri: string
  clientId: string | null
  email: string | null
  handleMode: HandleMode | null
  /**
   * The social account this sign-in is waiting to connect once the person
   * has proved their email by code, or null. See
   * {@link EpdsDb.setAuthFlowConnect}.
   */
  connect: AuthFlowConnect | null
  /**
   * The session an emailed code created on this flow, or null. See
   * {@link EpdsDb.recordAuthFlowCodeSession}.
   */
  codeSession: { sessionId: string; at: number } | null
  createdAt: number
  expiresAt: number
}

/**
 * Where a pending "connect this social account" stands:
 * - `pending`: noted by the provider's callback; nothing has been asked of
 *   the person yet;
 * - `in-flight`: the person said yes and the browser was sent to the
 *   provider to prove the account;
 * - `mismatch`: the provider answered with a different account than the one
 *   noted, and it was not connected.
 */
export type AuthFlowConnectState = 'pending' | 'in-flight' | 'mismatch'

export interface AuthFlowConnect {
  state: AuthFlowConnectState
  provider: string
  /** The provider's stable user id of the account that was refused. */
  accountId: string
  /** That account's display name at the provider, for showing back to the person. */
  login: string | null
  /** When the provider's callback noted it (ms since the epoch). */
  at: number
}

/** An auth_flow row as selected, before the connect columns are grouped. */
type AuthFlowRowRaw = Omit<AuthFlowRow, 'connect' | 'codeSession'> & {
  codeSessionId: string | null
  codeSessionAt: number | null
  connectProvider: string | null
  connectAccountId: string | null
  connectLogin: string | null
  connectAt: number | null
  connectState: string | null
}

function toAuthFlowRow(raw: AuthFlowRowRaw): AuthFlowRow {
  const {
    connectProvider,
    connectAccountId,
    connectLogin,
    connectAt,
    connectState,
    codeSessionId,
    codeSessionAt,
    ...row
  } = raw
  const known =
    connectState === 'pending' ||
    connectState === 'in-flight' ||
    connectState === 'mismatch'
  const connect: AuthFlowConnect | null =
    connectProvider && connectAccountId && connectAt != null && known
      ? {
          state: connectState,
          provider: connectProvider,
          accountId: connectAccountId,
          login: connectLogin,
          at: connectAt,
        }
      : null
  const codeSession =
    codeSessionId && codeSessionAt != null
      ? { sessionId: codeSessionId, at: codeSessionAt }
      : null
  return { ...row, connect, codeSession }
}

export class EpdsDb {
  private db: Database.Database

  constructor(dbLocation: string) {
    const dir = path.dirname(dbLocation)
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true })
    }
    this.db = new Database(dbLocation)
    this.db.pragma('journal_mode = WAL')
    this.db.pragma('foreign_keys = ON')
    this.migrate()
  }

  private migrate(): void {
    // Versioned migration system
    this.db.exec(
      'CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL)',
    )
    const row = this.db.prepare('SELECT version FROM schema_version').get() as
      | { version: number }
      | undefined
    const currentVersion = row?.version ?? 0

    if (currentVersion === 0 && !row) {
      this.db.prepare('INSERT INTO schema_version (version) VALUES (0)').run()
    }

    const migrations: Array<() => void> = [
      // v1: Initial schema
      () => {
        this.db.exec(`
          CREATE TABLE IF NOT EXISTS verification_token (
            token_hash       TEXT PRIMARY KEY,
            email            TEXT NOT NULL,
            created_at       INTEGER NOT NULL,
            expires_at       INTEGER NOT NULL,
            used             INTEGER NOT NULL DEFAULT 0,
            auth_request_id  TEXT NOT NULL,
            client_id        TEXT,
            device_info      TEXT,
            csrf_token       TEXT NOT NULL,
            attempts         INTEGER NOT NULL DEFAULT 0
          );
          CREATE INDEX IF NOT EXISTS idx_vt_email ON verification_token(email);
          CREATE INDEX IF NOT EXISTS idx_vt_expires ON verification_token(expires_at);

          CREATE TABLE IF NOT EXISTS backup_email (
            id                      INTEGER PRIMARY KEY AUTOINCREMENT,
            did                     TEXT NOT NULL,
            email                   TEXT NOT NULL,
            verified                INTEGER NOT NULL DEFAULT 0,
            verification_token_hash TEXT,
            created_at              INTEGER NOT NULL,
            UNIQUE(did, email)
          );
          CREATE INDEX IF NOT EXISTS idx_be_did ON backup_email(did);

          CREATE TABLE IF NOT EXISTS account_session (
            session_id       TEXT PRIMARY KEY,
            did              TEXT NOT NULL,
            email            TEXT NOT NULL,
            created_at       INTEGER NOT NULL,
            expires_at       INTEGER NOT NULL,
            user_agent       TEXT,
            ip_address       TEXT
          );
          CREATE INDEX IF NOT EXISTS idx_as_did ON account_session(did);
          CREATE INDEX IF NOT EXISTS idx_as_expires ON account_session(expires_at);

          CREATE TABLE IF NOT EXISTS email_rate_limit (
            email            TEXT NOT NULL,
            ip_address       TEXT,
            sent_at          INTEGER NOT NULL
          );
          CREATE INDEX IF NOT EXISTS idx_erl_email_time ON email_rate_limit(email, sent_at);
          CREATE INDEX IF NOT EXISTS idx_erl_ip_time ON email_rate_limit(ip_address, sent_at);
        `)
      },

      // v2: Add code_hash column for OTP support
      () => {
        this.db.exec('ALTER TABLE verification_token ADD COLUMN code_hash TEXT')
      },

      // v3: Per-client login tracking for welcome vs sign-in emails
      () => {
        this.db.exec(`
          CREATE TABLE IF NOT EXISTS client_logins (
            email      TEXT NOT NULL,
            client_id  TEXT NOT NULL,
            first_login_at INTEGER NOT NULL,
            PRIMARY KEY (email, client_id)
          );
        `)
      },

      // v4: Per-email OTP failure tracking for brute-force lockout
      () => {
        this.db.exec(`
          CREATE TABLE IF NOT EXISTS otp_failed_attempts (
            email      TEXT NOT NULL,
            failed_at  INTEGER NOT NULL
          );
          CREATE INDEX IF NOT EXISTS idx_ofa_email_time ON otp_failed_attempts(email, failed_at);
        `)
      },

      // v5: Drop account_email mirror table — pds-core now queries account.sqlite via
      // accountManager.getAccountByEmail() directly; auth-service uses /_internal/account-by-email.
      () => {
        this.db.exec(`
          DROP TABLE IF EXISTS account_email;
        `)
      },

      // v6: Add auth_flow table for threading AT Protocol request_uri through better-auth flows.
      () => {
        this.db.exec(`
          CREATE TABLE IF NOT EXISTS auth_flow (
            flow_id      TEXT PRIMARY KEY,
            request_uri  TEXT NOT NULL,
            client_id    TEXT,
            email        TEXT,
            created_at   INTEGER NOT NULL,
            expires_at   INTEGER NOT NULL
          );
          CREATE INDEX IF NOT EXISTS idx_af_expires ON auth_flow(expires_at);
        `)
      },

      // v7: Drop account_session table — session management is now handled by better-auth.
      () => {
        this.db.exec(`DROP TABLE IF EXISTS account_session;`)
      },

      // v8: Add handle_mode column to auth_flow for per-flow handle assignment strategy
      () => {
        this.db.exec(`ALTER TABLE auth_flow ADD COLUMN handle_mode TEXT;`)
      },

      // v9: no-op. PR #21 originally dropped client_logins here, but
      // changed to a no-op since the table is harmless to keep and dropping
      // it prevents rollback. The table is no longer used by current code.
      () => {},

      // v10: Server-held account email for handle/DID login_hints. The login
      // page must not render an address the caller did not supply, so the
      // resolved email lives on the flow row (deleted with it) and the
      // better-auth OTP endpoints read it back via `useFlowEmail`.
      () => {
        this.db.exec(`ALTER TABLE auth_flow ADD COLUMN login_hint_email TEXT;`)
      },

      // v11: A pending "connect this provider after the email code" on the
      // flow, set when a connect-only provider (GitHub) came back not yet
      // connected to any account. Server-side and per flow, so it is bound
      // to the browser that holds the flow cookie and goes with the row.
      () => {
        this.db.exec(`ALTER TABLE auth_flow ADD COLUMN connect_provider TEXT;`)
      },

      // v12: What the pending connect names and how far it has got: which
      // account at the provider (id, and its login to show back), when it
      // was noted (it lapses after a few minutes), and its state.
      () => {
        this.db.exec(`
          ALTER TABLE auth_flow ADD COLUMN connect_account_id TEXT;
          ALTER TABLE auth_flow ADD COLUMN connect_login TEXT;
          ALTER TABLE auth_flow ADD COLUMN connect_at INTEGER;
          ALTER TABLE auth_flow ADD COLUMN connect_state TEXT;
        `)
      },

      // v13: The session an emailed code created on this flow, so that
      // /auth/complete can tell a session proved in this flow from one that
      // was already in the browser (or came from another sign-in method).
      () => {
        this.db.exec(`
          ALTER TABLE auth_flow ADD COLUMN code_session_id TEXT;
          ALTER TABLE auth_flow ADD COLUMN code_session_at INTEGER;
        `)
      },
    ]

    // Each migration and its version bump are one transaction (SQLite's DDL
    // is transactional): a crash or an error part way leaves neither, rather
    // than some added columns under the old version, which would fail on the
    // next start with "duplicate column name", every start.
    for (let i = currentVersion; i < migrations.length; i++) {
      this.db.transaction(() => {
        migrations[i]()
        this.db.prepare('UPDATE schema_version SET version = ?').run(i + 1)
      })()
    }
  }

  // ── Verification Token Operations ──

  createVerificationToken(data: {
    tokenHash: string
    email: string
    expiresAt: number
    authRequestId: string
    clientId: string | null
    deviceInfo: string | null
    csrfToken: string
    codeHash?: string | null
  }): void {
    const now = Date.now()
    this.db
      .prepare(
        `
      INSERT INTO verification_token (token_hash, email, created_at, expires_at, auth_request_id, client_id, device_info, csrf_token, code_hash)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `,
      )
      .run(
        data.tokenHash,
        data.email.toLowerCase(),
        now,
        data.expiresAt,
        data.authRequestId,
        data.clientId,
        data.deviceInfo,
        data.csrfToken,
        data.codeHash || null,
      )
  }

  getVerificationToken(tokenHash: string): VerificationTokenRow | undefined {
    return this.db
      .prepare(
        `
      SELECT
        token_hash as tokenHash, email, created_at as createdAt,
        expires_at as expiresAt, used, auth_request_id as authRequestId,
        client_id as clientId, device_info as deviceInfo, csrf_token as csrfToken, code_hash as codeHash, attempts
      FROM verification_token WHERE token_hash = ?
    `,
      )
      .get(tokenHash) as VerificationTokenRow | undefined
  }

  markVerificationTokenUsed(tokenHash: string): void {
    this.db
      .prepare(`UPDATE verification_token SET used = 1 WHERE token_hash = ?`)
      .run(tokenHash)
  }

  incrementTokenAttempts(tokenHash: string): number {
    this.db
      .prepare(
        `UPDATE verification_token SET attempts = attempts + 1 WHERE token_hash = ?`,
      )
      .run(tokenHash)
    const row = this.db
      .prepare(`SELECT attempts FROM verification_token WHERE token_hash = ?`)
      .get(tokenHash) as { attempts: number } | undefined
    return row?.attempts ?? 0
  }

  cleanupExpiredTokens(): number {
    const result = this.db
      .prepare(`DELETE FROM verification_token WHERE expires_at < ?`)
      .run(Date.now())
    return result.changes
  }

  // ── Backup Email Operations ──

  addBackupEmail(
    did: string,
    email: string,
    verificationTokenHash: string,
  ): void {
    this.db
      .prepare(
        `INSERT INTO backup_email (did, email, verification_token_hash, created_at) VALUES (?, ?, ?, ?)`,
      )
      .run(did, email.toLowerCase(), verificationTokenHash, Date.now())
  }

  verifyBackupEmail(verificationTokenHash: string): boolean {
    const result = this.db
      .prepare(
        `UPDATE backup_email SET verified = 1, verification_token_hash = NULL
       WHERE verification_token_hash = ? AND verified = 0`,
      )
      .run(verificationTokenHash)
    return result.changes > 0
  }

  getBackupEmails(did: string): BackupEmailRow[] {
    return this.db
      .prepare(
        `SELECT id, did, email, verified, verification_token_hash as verificationTokenHash,
       created_at as createdAt FROM backup_email WHERE did = ?`,
      )
      .all(did) as BackupEmailRow[]
  }

  getDidByBackupEmail(email: string): string | undefined {
    const row = this.db
      .prepare(`SELECT did FROM backup_email WHERE email = ? AND verified = 1`)
      .get(email.toLowerCase()) as { did: string } | undefined
    return row?.did
  }

  removeBackupEmail(did: string, email: string): void {
    this.db
      .prepare(`DELETE FROM backup_email WHERE did = ? AND email = ?`)
      .run(did, email.toLowerCase())
  }

  // ── Rate Limiting ──

  recordEmailSend(email: string, ipAddress: string | null): void {
    this.db
      .prepare(
        `INSERT INTO email_rate_limit (email, ip_address, sent_at) VALUES (?, ?, ?)`,
      )
      .run(email.toLowerCase(), ipAddress, Date.now())
  }

  getEmailSendCount(email: string, sinceMs: number): number {
    const row = this.db
      .prepare(
        `SELECT COUNT(*) as count FROM email_rate_limit WHERE email = ? AND sent_at > ?`,
      )
      .get(email.toLowerCase(), Date.now() - sinceMs) as { count: number }
    return row.count
  }

  getIpSendCount(ipAddress: string, sinceMs: number): number {
    const row = this.db
      .prepare(
        `SELECT COUNT(*) as count FROM email_rate_limit WHERE ip_address = ? AND sent_at > ?`,
      )
      .get(ipAddress, Date.now() - sinceMs) as { count: number }
    return row.count
  }

  cleanupOldRateLimitEntries(): number {
    const oneDayAgo = Date.now() - 24 * 60 * 60 * 1000
    const result = this.db
      .prepare(`DELETE FROM email_rate_limit WHERE sent_at < ?`)
      .run(oneDayAgo)
    return result.changes
  }

  // ── Per-email OTP failure lockout ──

  /** Record a failed OTP verification attempt for an email. */
  recordOtpFailure(email: string): void {
    this.db
      .prepare(
        `INSERT INTO otp_failed_attempts (email, failed_at) VALUES (?, ?)`,
      )
      .run(email.toLowerCase(), Date.now())
  }

  /**
   * Count OTP failures for an email within the given time window (ms).
   * Used to enforce per-email lockout independent of per-token attempt limits.
   */
  getOtpFailureCount(email: string, sinceMs: number): number {
    const row = this.db
      .prepare(
        `SELECT COUNT(*) as count FROM otp_failed_attempts WHERE email = ? AND failed_at > ?`,
      )
      .get(email.toLowerCase(), Date.now() - sinceMs) as { count: number }
    return row.count
  }

  /** Remove old OTP failure records (call during periodic cleanup). */
  cleanupOldOtpFailures(): number {
    const oneDayAgo = Date.now() - 24 * 60 * 60 * 1000
    const result = this.db
      .prepare(`DELETE FROM otp_failed_attempts WHERE failed_at < ?`)
      .run(oneDayAgo)
    return result.changes
  }

  // ── Verification Token by CSRF (for polling) ──

  getVerificationTokenByCsrf(
    csrfToken: string,
  ): VerificationTokenRow | undefined {
    return this.db
      .prepare(
        `
      SELECT
        token_hash as tokenHash, email, created_at as createdAt,
        expires_at as expiresAt, used, auth_request_id as authRequestId,
        client_id as clientId, device_info as deviceInfo, csrf_token as csrfToken, code_hash as codeHash, attempts
      FROM verification_token WHERE csrf_token = ? ORDER BY created_at DESC LIMIT 1
    `,
      )
      .get(csrfToken) as VerificationTokenRow | undefined
  }

  // Delete all data for a DID (account deletion / GDPR).
  // Note: email-specific cleanup (verification_token, email_rate_limit) is best-effort
  // since the primary email is now owned by the PDS (account.sqlite), not by us.
  deleteAccountData(did: string): void {
    this.db.prepare('DELETE FROM backup_email WHERE did = ?').run(did)
  }

  // ── Auth Flow Operations ──
  // Short-lived records that thread the AT Protocol request_uri through better-auth flows.

  createAuthFlow(data: {
    flowId: string
    requestUri: string
    clientId: string | null
    handleMode?: HandleMode | null
    /** See {@link EpdsDb.setAuthFlowLoginHintEmail}. */
    loginHintEmail?: string | null
    expiresAt: number
  }): void {
    this.db
      .prepare(
        `INSERT INTO auth_flow (flow_id, request_uri, client_id, handle_mode, login_hint_email, created_at, expires_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        data.flowId,
        data.requestUri,
        data.clientId,
        data.handleMode ?? null,
        data.loginHintEmail ?? null,
        Date.now(),
        data.expiresAt,
      )
  }

  /**
   * Store (or clear, with `null`) the account email that a handle/DID
   * `login_hint` resolved to. The browser never receives this address; the
   * OTP endpoints substitute it server-side from the flow cookie.
   *
   * Deliberately not part of {@link AuthFlowRow}: keeping it out of the
   * general row means code that logs or forwards a flow cannot leak it.
   * It lives and dies with the row, so flow deletion and expiry cleanup
   * remove it.
   */
  setAuthFlowLoginHintEmail(flowId: string, email: string | null): void {
    this.db
      .prepare(`UPDATE auth_flow SET login_hint_email = ? WHERE flow_id = ?`)
      .run(email, flowId)
  }

  /** The email stored by {@link setAuthFlowLoginHintEmail}; null for unknown, expired, or email-less flows. */
  getAuthFlowLoginHintEmail(flowId: string): string | null {
    const row = this.db
      .prepare(
        `SELECT login_hint_email as email FROM auth_flow WHERE flow_id = ? AND expires_at > ?`,
      )
      .get(flowId, Date.now()) as { email: string | null } | undefined
    return row?.email ?? null
  }

  /**
   * Record that this flow's sign-in is waiting to connect a social account
   * once the person has proved their email by code: the connect-only
   * provider's identity (`accountId`, and its `login` to show back) was not
   * connected to any account when they came back from it. Replaces an
   * earlier one, and restarts its clock. Returns false, writing nothing, for
   * an unknown or expired flow.
   *
   * It lives on the flow row, so it is bound to the browser that holds the
   * flow cookie, and it expires and is deleted with the flow. Nothing here
   * is a credential: the identity that gets connected is the one the person
   * proves at the provider in a new round trip, and only if it is this one
   * (see lib/connect-intent.ts).
   */
  setAuthFlowConnect(
    flowId: string,
    connect: { provider: string; accountId: string; login: string | null },
  ): boolean {
    const now = Date.now()
    return (
      this.db
        .prepare(
          `UPDATE auth_flow SET connect_provider = ?, connect_account_id = ?, connect_login = ?,
           connect_at = ?, connect_state = 'pending' WHERE flow_id = ? AND expires_at > ?`,
        )
        .run(
          connect.provider,
          connect.accountId,
          connect.login,
          now,
          flowId,
          now,
        ).changes === 1
    )
  }

  /**
   * Take a `pending` connect that is at most `maxAgeMs` old and mark it
   * `in-flight`: returns it, for exactly one caller, which then owns it;
   * null when none is pending, it has lapsed, or the flow is unknown or
   * expired. Marking it before acting on it means a failure cannot loop, and
   * two requests at once cannot both act.
   */
  beginAuthFlowConnect(
    flowId: string,
    maxAgeMs: number,
  ): AuthFlowConnect | null {
    const now = Date.now()
    const changed =
      this.db
        .prepare(
          `UPDATE auth_flow SET connect_state = 'in-flight'
           WHERE flow_id = ? AND expires_at > ? AND connect_state = 'pending' AND connect_at > ?`,
        )
        .run(flowId, now, now - maxAgeMs).changes === 1
    return changed ? (this.getAuthFlow(flowId)?.connect ?? null) : null
  }

  /**
   * Mark an `in-flight` connect `mismatch`: the provider answered with an
   * account other than the one noted. Returns whether one was in flight.
   */
  markAuthFlowConnectMismatch(flowId: string): boolean {
    return (
      this.db
        .prepare(
          `UPDATE auth_flow SET connect_state = 'mismatch' WHERE flow_id = ? AND connect_state = 'in-flight'`,
        )
        .run(flowId).changes === 1
    )
  }

  /**
   * Record that an emailed code was just verified on this flow and created
   * session `sessionId`. The latest one wins. Returns false, writing
   * nothing, for an unknown or expired flow.
   *
   * It is what ties a session to a sign-in done on this flow: a session
   * that was already in the browser, or that came from another method (a
   * Google sign-in on the same page), is not this one.
   */
  recordAuthFlowCodeSession(flowId: string, sessionId: string): boolean {
    const now = Date.now()
    return (
      this.db
        .prepare(
          `UPDATE auth_flow SET code_session_id = ?, code_session_at = ? WHERE flow_id = ? AND expires_at > ?`,
        )
        .run(sessionId, now, flowId, now).changes === 1
    )
  }

  /** Remove the pending connect from the flow, whatever its state. */
  clearAuthFlowConnect(flowId: string): void {
    this.db
      .prepare(
        `UPDATE auth_flow SET connect_provider = NULL, connect_account_id = NULL, connect_login = NULL,
         connect_at = NULL, connect_state = NULL WHERE flow_id = ?`,
      )
      .run(flowId)
  }

  getAuthFlow(flowId: string): AuthFlowRow | undefined {
    const row = this.db
      .prepare(
        `SELECT flow_id as flowId, request_uri as requestUri, client_id as clientId,
       email, handle_mode as handleMode, connect_provider as connectProvider,
       connect_account_id as connectAccountId, connect_login as connectLogin,
       connect_at as connectAt, connect_state as connectState,
       code_session_id as codeSessionId, code_session_at as codeSessionAt,
       created_at as createdAt, expires_at as expiresAt
       FROM auth_flow WHERE flow_id = ? AND expires_at > ?`,
      )
      .get(flowId, Date.now()) as AuthFlowRowRaw | undefined
    return row ? toAuthFlowRow(row) : undefined
  }

  /** Look up a non-expired auth_flow by request_uri (for idempotency on duplicate GETs). */
  getAuthFlowByRequestUri(requestUri: string): AuthFlowRow | undefined {
    const row = this.db
      .prepare(
        `SELECT flow_id as flowId, request_uri as requestUri, client_id as clientId,
       email, handle_mode as handleMode, connect_provider as connectProvider,
       connect_account_id as connectAccountId, connect_login as connectLogin,
       connect_at as connectAt, connect_state as connectState,
       code_session_id as codeSessionId, code_session_at as codeSessionAt,
       created_at as createdAt, expires_at as expiresAt
       FROM auth_flow WHERE request_uri = ? AND expires_at > ?
       ORDER BY created_at DESC LIMIT 1`,
      )
      .get(requestUri, Date.now()) as AuthFlowRowRaw | undefined
    return row ? toAuthFlowRow(row) : undefined
  }

  deleteAuthFlow(flowId: string): void {
    this.db.prepare(`DELETE FROM auth_flow WHERE flow_id = ?`).run(flowId)
  }

  cleanupExpiredAuthFlows(): number {
    const result = this.db
      .prepare(`DELETE FROM auth_flow WHERE expires_at < ?`)
      .run(Date.now())
    return result.changes
  }

  // ── Metrics ──

  getMetrics(): {
    pendingTokens: number
    backupEmails: number
    rateLimitEntries: number
  } {
    const now = Date.now()
    const pendingTokens = (
      this.db
        .prepare(
          'SELECT COUNT(*) as c FROM verification_token WHERE used = 0 AND expires_at > ?',
        )
        .get(now) as { c: number }
    ).c
    const backupEmails = (
      this.db
        .prepare('SELECT COUNT(*) as c FROM backup_email WHERE verified = 1')
        .get() as { c: number }
    ).c
    const rateLimitEntries = (
      this.db.prepare('SELECT COUNT(*) as c FROM email_rate_limit').get() as {
        c: number
      }
    ).c
    return { pendingTokens, backupEmails, rateLimitEntries }
  }

  close(): void {
    this.db.close()
  }
}
