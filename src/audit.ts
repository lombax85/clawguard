import Database from 'better-sqlite3';
import { randomUUID } from 'crypto';
import { serviceApprovalHash } from './temporary-approval';
import { AuditEntry, Approval, DashboardStats, FtpAccessMode, ServiceConfig, ServiceProposal, TemporaryServiceApproval, ScopedApproval } from './types';

export type SshSessionAction = 'shell' | 'exec';

export interface SshSessionStart {
  id: string;
  startedAt?: string;
  service: string;
  clientIp: string;
  targetHost?: string | null;
  targetPort?: number | null;
  upstreamUser?: string | null;
  action: SshSessionAction;
  approved?: boolean;
  outcome?: string;
  leaseExpiresAt?: string | null;
  // Approved exec command exactly as shown in Telegram (placeholders, never secret values).
  command?: string | null;
  commandSha256?: string | null;
}

export interface SshSessionUpdate {
  targetHost?: string | null;
  targetPort?: number | null;
  upstreamUser?: string | null;
  approved?: boolean;
  outcome?: string;
  leaseExpiresAt?: string | null;
  exitStatus?: number | null;
  closeReason?: string | null;
}

export interface SshSessionFinalize extends SshSessionUpdate {
  endedAt?: string;
  outcome: string;
}

export interface SshSessionRecord {
  id: string;
  startedAt: string;
  updatedAt: string;
  endedAt: string | null;
  durationMs: number | null;
  service: string;
  clientIp: string;
  targetHost: string | null;
  targetPort: number | null;
  upstreamUser: string | null;
  action: SshSessionAction;
  approved: boolean;
  outcome: string;
  leaseExpiresAt: string | null;
  exitStatus: number | null;
  closeReason: string | null;
  command: string | null;
  commandSha256: string | null;
}

export interface FtpSessionStart {
  id: string;
  startedAt?: string;
  service: string;
  protocol: 'ftp' | 'ftps';
  accessMode?: FtpAccessMode | null;
  clientIp: string;
  targetHost?: string | null;
  targetPort?: number | null;
  upstreamUser?: string | null;
  controlPort?: number | null;
  approved?: boolean;
  outcome?: string;
  leaseExpiresAt?: string | null;
}

export interface FtpSessionUpdate {
  accessMode?: FtpAccessMode | null;
  targetHost?: string | null;
  targetPort?: number | null;
  upstreamUser?: string | null;
  controlPort?: number | null;
  approved?: boolean;
  outcome?: string;
  leaseExpiresAt?: string | null;
  closeReason?: string | null;
}

export interface FtpSessionFinalize extends FtpSessionUpdate {
  endedAt?: string;
  outcome: string;
}

export interface FtpSessionRecord {
  id: string;
  startedAt: string;
  updatedAt: string;
  endedAt: string | null;
  durationMs: number | null;
  service: string;
  protocol: 'ftp' | 'ftps';
  accessMode: FtpAccessMode | null;
  clientIp: string;
  targetHost: string | null;
  targetPort: number | null;
  upstreamUser: string | null;
  controlPort: number | null;
  approved: boolean;
  outcome: string;
  leaseExpiresAt: string | null;
  closeReason: string | null;
}

function normalizeCloseReason(value: string | null | undefined): string | null | undefined {
  if (value === undefined || value === null) return value;
  // Close reasons are metadata, not a transcript. Keep them single-line and
  // bounded so accidental error dumps cannot turn the audit DB into a stream log.
  return value.replace(/\s+/g, ' ').trim().slice(0, 1024);
}

export class AuditLogger {
  private db: Database.Database;

  constructor(dbPath: string) {
    this.db = new Database(dbPath);
    this.db.pragma('journal_mode = WAL');
    this.init();
  }

  private init(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS requests (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT NOT NULL,
        service TEXT NOT NULL,
        method TEXT NOT NULL,
        path TEXT NOT NULL,
        approved INTEGER NOT NULL,
        response_status INTEGER,
        agent_ip TEXT,
        request_body TEXT,
        response_body TEXT
      );

      -- Dashboard queries are synchronous (better-sqlite3). Keep their week
      -- and service scans inside covering indexes so they cannot monopolize
      -- the Node event loop and delay unrelated admin/Telegram work.
      CREATE INDEX IF NOT EXISTS idx_requests_timestamp_service_method_approved
      ON requests(timestamp, service, method, approved);

      CREATE INDEX IF NOT EXISTS idx_requests_service_timestamp_method_approved
      ON requests(service, timestamp, method, approved);

      CREATE TABLE IF NOT EXISTS approvals (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT NOT NULL,
        service TEXT NOT NULL,
        method TEXT NOT NULL DEFAULT '*',
        approved_by TEXT NOT NULL,
        ttl_seconds INTEGER NOT NULL,
        expires_at TEXT NOT NULL,
        revoked INTEGER NOT NULL DEFAULT 0
      );

      CREATE TABLE IF NOT EXISTS scoped_approvals (
        id TEXT PRIMARY KEY,
        service TEXT NOT NULL,
        approval_json TEXT NOT NULL,
        expires_at INTEGER NOT NULL,
        revoked INTEGER NOT NULL DEFAULT 0
      );

      CREATE TABLE IF NOT EXISTS telegram_paired_users (
        chat_id TEXT PRIMARY KEY,
        user_name TEXT,
        paired_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS notification_preferences (
        channel TEXT PRIMARY KEY,
        enabled INTEGER NOT NULL CHECK (enabled IN (0, 1))
      );

      CREATE TABLE IF NOT EXISTS services_override (
        service_name TEXT PRIMARY KEY,
        config_json TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS service_revisions (
        name TEXT PRIMARY KEY, revision TEXT NOT NULL, fingerprint TEXT
      );
      CREATE TABLE IF NOT EXISTS service_proposals (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        proposal_json TEXT NOT NULL,
        status TEXT NOT NULL CHECK (status IN ('pending', 'approving', 'approved', 'rejected', 'stale')),
        created_at TEXT NOT NULL,
        decided_at TEXT
      );
      CREATE UNIQUE INDEX IF NOT EXISTS idx_service_proposals_pending_name
        ON service_proposals(name) WHERE status IN ('pending', 'approving');
      CREATE TABLE IF NOT EXISTS admin_upstreams (
        hostname TEXT PRIMARY KEY,
        proposal_id TEXT NOT NULL,
        approved_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS ssh_host_identities (
        service TEXT NOT NULL,
        upstream TEXT NOT NULL,
        public_key TEXT NOT NULL,
        learned_at TEXT NOT NULL,
        PRIMARY KEY (service, upstream)
      );
      CREATE TABLE IF NOT EXISTS temporary_service_approvals (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        service TEXT NOT NULL,
        approval_json TEXT NOT NULL,
        expires_at INTEGER NOT NULL,
        revoked INTEGER NOT NULL DEFAULT 0
      );
      CREATE INDEX IF NOT EXISTS idx_temporary_approvals_service_expiry
        ON temporary_service_approvals(service, expires_at, revoked);

      CREATE TABLE IF NOT EXISTS ssh_sessions (
        id TEXT PRIMARY KEY,
        started_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        ended_at TEXT,
        service TEXT NOT NULL,
        client_ip TEXT NOT NULL,
        target_host TEXT,
        target_port INTEGER,
        upstream_user TEXT,
        action TEXT NOT NULL CHECK (action IN ('shell', 'exec')),
        approved INTEGER NOT NULL DEFAULT 0,
        outcome TEXT NOT NULL,
        lease_expires_at TEXT,
        exit_status INTEGER,
        close_reason TEXT
      );

      CREATE INDEX IF NOT EXISTS idx_ssh_sessions_started_at
      ON ssh_sessions(started_at DESC);

      CREATE TABLE IF NOT EXISTS ftp_sessions (
        id TEXT PRIMARY KEY,
        started_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        ended_at TEXT,
        service TEXT NOT NULL,
        protocol TEXT NOT NULL CHECK (protocol IN ('ftp', 'ftps')),
        access_mode TEXT CHECK (access_mode IN ('read_only', 'read_write')),
        client_ip TEXT NOT NULL,
        target_host TEXT,
        target_port INTEGER,
        upstream_user TEXT,
        control_port INTEGER,
        approved INTEGER NOT NULL DEFAULT 0,
        outcome TEXT NOT NULL,
        lease_expires_at TEXT,
        close_reason TEXT
      );

      CREATE INDEX IF NOT EXISTS idx_ftp_sessions_started_at
      ON ftp_sessions(started_at DESC);

    `);

    // Add columns if they don't exist (migration for existing DBs)
    try { this.db.exec('ALTER TABLE requests ADD COLUMN request_body TEXT'); } catch { /* already exists */ }
    try { this.db.exec('ALTER TABLE requests ADD COLUMN response_body TEXT'); } catch { /* already exists */ }
    try { this.db.exec('ALTER TABLE approvals ADD COLUMN revoked INTEGER NOT NULL DEFAULT 0'); } catch { /* already exists */ }
    try { this.db.exec("ALTER TABLE approvals ADD COLUMN method TEXT NOT NULL DEFAULT '*'"); } catch { /* already exists */ }
    // NULL path = method-wide approval; non-null = path-scoped (exact match on pathname + querystring)
    try { this.db.exec('ALTER TABLE approvals ADD COLUMN path TEXT'); } catch { /* already exists */ }
    try { this.db.exec('ALTER TABLE scoped_approvals ADD COLUMN permanent INTEGER NOT NULL DEFAULT 0'); } catch { /* already exists */ }
    try { this.db.exec('ALTER TABLE telegram_paired_users ADD COLUMN showlog INTEGER NOT NULL DEFAULT 0'); } catch { /* already exists */ }
    // Optional request provenance (multi-user): who triggered the call and why.
    try { this.db.exec('ALTER TABLE requests ADD COLUMN request_user TEXT'); } catch { /* already exists */ }
    try { this.db.exec('ALTER TABLE requests ADD COLUMN request_reason TEXT'); } catch { /* already exists */ }
    try { this.db.exec('ALTER TABLE ssh_sessions ADD COLUMN command TEXT'); } catch { /* already exists */ }
    try { this.db.exec('ALTER TABLE ssh_sessions ADD COLUMN command_sha256 TEXT'); } catch { /* already exists */ }
    try { this.db.exec("ALTER TABLE ftp_sessions ADD COLUMN access_mode TEXT CHECK (access_mode IN ('read_only', 'read_write'))"); } catch { /* already exists */ }
  }

  // ─── Request logging ──────────────────────────────────────

  logRequest(entry: AuditEntry): void {
    this.db.prepare(`
      INSERT INTO requests (timestamp, service, method, path, approved, response_status, agent_ip, request_body, response_body, request_user, request_reason)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      entry.timestamp,
      entry.service,
      entry.method,
      entry.path,
      entry.approved ? 1 : 0,
      entry.responseStatus,
      entry.agentIp,
      entry.requestBody || null,
      entry.responseBody || null,
      entry.requestUser || null,
      entry.requestReason || null
    );
  }

  // ─── Approval logging ─────────────────────────────────────

  saveScopedApproval(approval: ScopedApproval): void {
    // Keep the existing NOT NULL expiry column compatible with older databases.
    this.db.prepare('INSERT INTO scoped_approvals(id, service, approval_json, expires_at, permanent) VALUES (?, ?, ?, ?, ?)')
      .run(approval.id, approval.service, JSON.stringify(approval), approval.expiresAt ?? 0, approval.expiresAt === null ? 1 : 0);
  }

  getScopedApprovals(): ScopedApproval[] {
    return (this.db.prepare('SELECT approval_json FROM scoped_approvals WHERE revoked = 0 AND (permanent = 1 OR expires_at > ?)')
      .all(Date.now()) as { approval_json: string }[]).map(row => JSON.parse(row.approval_json));
  }

  revokeScopedApprovals(service?: string, id?: string): number {
    if (id !== undefined) return this.db.prepare('UPDATE scoped_approvals SET revoked = 1 WHERE service = ? AND id = ? AND revoked = 0')
      .run(service, id).changes;
    if (service !== undefined) return this.db.prepare('UPDATE scoped_approvals SET revoked = 1 WHERE service = ? AND revoked = 0')
      .run(service).changes;
    return this.db.prepare('UPDATE scoped_approvals SET revoked = 1 WHERE revoked = 0').run().changes;
  }

  logApproval(service: string, method: string, approvedBy: string, ttlSeconds: number, path?: string | null): void {
    const now = new Date();
    const expiresAt = new Date(now.getTime() + ttlSeconds * 1000);
    this.db.prepare(`
      INSERT INTO approvals (timestamp, service, method, path, approved_by, ttl_seconds, expires_at)
      VALUES (?, ?, ?, ?, ?, ?, ?)
    `).run(now.toISOString(), service, method.toUpperCase(), path ?? null, approvedBy, ttlSeconds, expiresAt.toISOString());
  }

  /**
   * Load approvals that haven't expired yet and haven't been revoked
   * (for restoring state after restart).
   */
  getActiveApprovals(): Approval[] {
    const now = new Date().toISOString();

    // Clean up expired approvals first
    this.db.prepare(`DELETE FROM approvals WHERE expires_at <= ?`).run(now);

    const rows = this.db.prepare(`
      SELECT service, method, path, approved_by, ttl_seconds, expires_at, timestamp
      FROM approvals
      WHERE expires_at > ? AND revoked = 0
      ORDER BY id DESC
    `).all(now) as { service: string; method: string; path: string | null; approved_by: string; ttl_seconds: number; expires_at: string; timestamp: string }[];

    // Deduplicate — keep only the latest approval per service+method+path
    const seen = new Set<string>();
    const approvals: Approval[] = [];
    for (const row of rows) {
      const method = (row.method || '*').toUpperCase();
      const key = `${row.service}::${method}::${row.path ?? '*'}`;
      if (seen.has(key)) continue;
      seen.add(key);
      approvals.push({
        service: row.service,
        method,
        path: row.path,
        approvedAt: new Date(row.timestamp).getTime(),
        expiresAt: new Date(row.expires_at).getTime(),
        approvedBy: row.approved_by,
      });
    }
    return approvals;
  }

  /**
   * Mark an approval as revoked in the database so it won't be restored on restart.
   * - path=undefined: revoke all approvals for service+method (both method-wide and path-scoped)
   * - path=null: revoke only the method-wide approval
   * - path=string: revoke only the exact path-scoped approval
   */
  revokeApprovalInDb(service: string, method?: string, path?: string | null): void {
    if (method && path === null) {
      this.db.prepare(`
        UPDATE approvals SET revoked = 1 WHERE service = ? AND method = ? AND path IS NULL AND revoked = 0
      `).run(service, method.toUpperCase());
      return;
    }
    if (method && typeof path === 'string') {
      this.db.prepare(`
        UPDATE approvals SET revoked = 1 WHERE service = ? AND method = ? AND path = ? AND revoked = 0
      `).run(service, method.toUpperCase(), path);
      return;
    }
    if (method) {
      this.db.prepare(`
        UPDATE approvals SET revoked = 1 WHERE service = ? AND method = ? AND revoked = 0
      `).run(service, method.toUpperCase());
      return;
    }
    this.db.prepare(`
      UPDATE approvals SET revoked = 1 WHERE service = ? AND revoked = 0
    `).run(service);
  }

  // ─── Telegram pairing ─────────────────────────────────────

  isPairedUser(chatId: string): boolean {
    const row = this.db.prepare('SELECT 1 FROM telegram_paired_users WHERE chat_id = ?').get(chatId);
    return !!row;
  }

  pairUser(chatId: string, userName: string): void {
    this.db.prepare(`
      INSERT OR REPLACE INTO telegram_paired_users (chat_id, user_name, paired_at)
      VALUES (?, ?, ?)
    `).run(chatId, userName, new Date().toISOString());
  }

  unpairUser(chatId: string): void {
    this.db.prepare('DELETE FROM telegram_paired_users WHERE chat_id = ?').run(chatId);
  }

  getPairedUsers(): { chatId: string; userName: string; pairedAt: string }[] {
    return this.db.prepare('SELECT chat_id as chatId, user_name as userName, paired_at as pairedAt FROM telegram_paired_users').all() as { chatId: string; userName: string; pairedAt: string }[];
  }

  setShowlog(chatId: string, enabled: boolean): void {
    this.db.prepare('UPDATE telegram_paired_users SET showlog = ? WHERE chat_id = ?')
      .run(enabled ? 1 : 0, chatId);
  }

  isShowlogEnabled(chatId: string): boolean {
    const row = this.db.prepare('SELECT showlog FROM telegram_paired_users WHERE chat_id = ?').get(chatId) as { showlog: number } | undefined;
    return !!row && row.showlog === 1;
  }

  getShowlogEnabledChatIds(): string[] {
    const rows = this.db.prepare('SELECT chat_id as chatId FROM telegram_paired_users WHERE showlog = 1').all() as { chatId: string }[];
    return rows.map(r => r.chatId);
  }

  getWebhookAlertsEnabled(): boolean {
    const row = this.db.prepare("SELECT enabled FROM notification_preferences WHERE channel = 'webhook'")
      .get() as { enabled: number } | undefined;
    return row === undefined || row.enabled === 1;
  }

  setWebhookAlertsEnabled(enabled: boolean): void {
    this.db.prepare(`
      INSERT INTO notification_preferences (channel, enabled) VALUES ('webhook', ?)
      ON CONFLICT(channel) DO UPDATE SET enabled = excluded.enabled
    `).run(enabled ? 1 : 0);
  }

  // ─── Service overrides (admin API) ────────────────────────

  getSshHostIdentity(service: string, upstream: string): { publicKey: string; learnedAt: string } | undefined {
    return this.db.prepare('SELECT public_key AS publicKey, learned_at AS learnedAt FROM ssh_host_identities WHERE service = ? AND upstream = ?')
      .get(service, upstream) as { publicKey: string; learnedAt: string } | undefined;
  }

  rememberSshHostIdentity(service: string, upstream: string, publicKey: string): string {
    // First writer wins. A concurrent connection must use the stored key.
    this.db.prepare('INSERT OR IGNORE INTO ssh_host_identities VALUES (?, ?, ?, ?)')
      .run(service, upstream, publicKey, new Date().toISOString());
    return this.getSshHostIdentity(service, upstream)!.publicKey;
  }

  saveTemporaryServiceApproval(approval: TemporaryServiceApproval): void {
    this.db.transaction(() => {
      this.revokeTemporaryServiceApprovals(approval.service);
      // A shorter /allow must replace earlier HTTP approvals, including on restart.
      this.revokeApprovalInDb(approval.service);
      this.revokeScopedApprovals(approval.service);
      this.db.prepare('INSERT INTO temporary_service_approvals(service, approval_json, expires_at) VALUES (?, ?, ?)')
        .run(approval.service, JSON.stringify(approval), approval.expiresAt);
      this.setShowlog(approval.chatId, true);
    })();
  }

  getTemporaryServiceApprovals(): TemporaryServiceApproval[] {
    return (this.db.prepare('SELECT approval_json FROM temporary_service_approvals WHERE revoked = 0 AND expires_at > ? ORDER BY id')
      .all(Date.now()) as { approval_json: string }[]).map(row => JSON.parse(row.approval_json));
  }

  revokeTemporaryServiceApprovals(service?: string): number {
    return service === undefined
      ? this.db.prepare('UPDATE temporary_service_approvals SET revoked = 1 WHERE revoked = 0').run().changes
      : this.db.prepare('UPDATE temporary_service_approvals SET revoked = 1 WHERE service = ? AND revoked = 0').run(service).changes;
  }

  private migrateProposalStatuses(): void {
    const row = this.db.prepare("SELECT sql FROM sqlite_master WHERE name = 'service_proposals'").get() as { sql: string };
    if (row.sql.includes("'stale'")) return;
    this.db.transaction(() => {
      this.db.exec(`DROP INDEX idx_service_proposals_pending_name;
        ALTER TABLE service_proposals RENAME TO service_proposals_old;
        CREATE TABLE service_proposals (
          id TEXT PRIMARY KEY, name TEXT NOT NULL, proposal_json TEXT NOT NULL,
          status TEXT NOT NULL CHECK (status IN ('pending', 'approving', 'approved', 'rejected', 'stale')),
          created_at TEXT NOT NULL, decided_at TEXT);
        INSERT INTO service_proposals SELECT * FROM service_proposals_old;
        DROP TABLE service_proposals_old;
        CREATE UNIQUE INDEX idx_service_proposals_pending_name ON service_proposals(name)
          WHERE status IN ('pending', 'approving');`);
    })();
  }

  /** Opaque revision, including changes to credentials and delete/recreate cycles. */
  getServiceRevision(name: string, service: ServiceConfig | undefined): string {
    const fingerprint = service ? serviceApprovalHash(service) : 'absent';
    const row = this.db.prepare('SELECT revision, fingerprint FROM service_revisions WHERE name = ?').get(name) as
      { revision: string; fingerprint: string | null } | undefined;
    if (row && row.fingerprint === fingerprint) return row.revision;
    const revision = row?.fingerprint === null ? row.revision : randomUUID();
    this.db.prepare(`INSERT INTO service_revisions VALUES (?, ?, ?)
      ON CONFLICT(name) DO UPDATE SET revision = excluded.revision, fingerprint = excluded.fingerprint`)
      .run(name, revision, fingerprint);
    return revision;
  }

  private bumpServiceRevision(name: string): void {
    this.db.prepare(`INSERT INTO service_revisions VALUES (?, ?, NULL)
      ON CONFLICT(name) DO UPDATE SET revision = excluded.revision, fingerprint = NULL`).run(name, randomUUID());
  }

  staleServiceProposal(id: string): void {
    this.migrateProposalStatuses();
    this.db.prepare("UPDATE service_proposals SET status = 'stale', decided_at = ? WHERE id = ? AND status IN ('pending', 'approving')")
      .run(new Date().toISOString(), id);
  }

  getServiceProposal(id: string): ServiceProposal | undefined {
    const row = this.db.prepare('SELECT proposal_json, status, decided_at FROM service_proposals WHERE id = ?')
      .get(id) as { proposal_json: string; status: ServiceProposal['status']; decided_at: string | null } | undefined;
    return row ? { ...JSON.parse(row.proposal_json), status: row.status, decidedAt: row.decided_at } : undefined;
  }

  getServiceProposals(): ServiceProposal[] {
    const rows = this.db.prepare(`SELECT id FROM service_proposals
      ORDER BY CASE WHEN status IN ('pending', 'approving') THEN 0 ELSE 1 END, created_at DESC LIMIT 500`)
      .all() as { id: string }[];
    return rows.map((row) => this.getServiceProposal(row.id)!);
  }

  getPendingServiceProposal(name: string): ServiceProposal | undefined {
    const row = this.db.prepare("SELECT id FROM service_proposals WHERE name = ? AND status IN ('pending', 'approving')")
      .get(name) as { id: string } | undefined;
    return row ? this.getServiceProposal(row.id) : undefined;
  }

  saveServiceProposal(proposal: ServiceProposal): void {
    const count = this.db.prepare("SELECT COUNT(*) AS count FROM service_proposals WHERE status IN ('pending', 'approving')")
      .get() as { count: number };
    if (count.count >= 100) throw new Error('Pending proposal limit reached (100); review existing proposals first');
    this.db.prepare(`INSERT INTO service_proposals (id, name, proposal_json, status, created_at)
      VALUES (?, ?, ?, 'pending', ?)`)
      .run(proposal.id, proposal.name, JSON.stringify(proposal), proposal.createdAt);
  }

  claimServiceProposal(id: string): boolean {
    return this.db.prepare("UPDATE service_proposals SET status = 'approving' WHERE id = ? AND status = 'pending'")
      .run(id).changes === 1;
  }

  releaseServiceProposal(id: string): void {
    this.db.prepare("UPDATE service_proposals SET status = 'pending' WHERE id = ? AND status = 'approving'").run(id);
  }

  recoverServiceProposals(): void {
    this.migrateProposalStatuses();
    this.db.prepare("UPDATE service_proposals SET status = 'pending' WHERE status = 'approving'").run();
  }

  rejectServiceProposal(id: string): boolean {
    return this.db.prepare("UPDATE service_proposals SET status = 'rejected', decided_at = ? WHERE id = ? AND status = 'pending'")
      .run(new Date().toISOString(), id).changes === 1;
  }

  approveServiceProposal(id: string, name: string, service: ServiceConfig, upstreams: string[], update = false): void {
    this.db.transaction(() => {
      const updated = this.db.prepare("UPDATE service_proposals SET status = 'approved', decided_at = ? WHERE id = ? AND status = 'approving'")
        .run(new Date().toISOString(), id);
      if (updated.changes !== 1) throw new Error('Proposal is no longer awaiting approval');
      this.saveServiceOverride(name, service);
      if (update) {
        this.revokeApprovalInDb(name);
        this.revokeScopedApprovals(name);
        this.revokeTemporaryServiceApprovals(name);
      }
      const insert = this.db.prepare('INSERT OR IGNORE INTO admin_upstreams VALUES (?, ?, ?)');
      for (const hostname of upstreams) insert.run(hostname, id, new Date().toISOString());
    })();
  }

  getAdminUpstreams(): string[] {
    return (this.db.prepare('SELECT hostname FROM admin_upstreams ORDER BY hostname').all() as { hostname: string }[])
      .map((row) => row.hostname);
  }

  getServiceOverrides(): Record<string, ServiceConfig> {
    const rows = this.db.prepare('SELECT service_name, config_json FROM services_override').all() as { service_name: string; config_json: string }[];
    const result: Record<string, ServiceConfig> = {};
    for (const row of rows) {
      try {
        result[row.service_name] = JSON.parse(row.config_json);
      } catch { /* skip invalid */ }
    }
    return result;
  }

  saveServiceOverride(name: string, config: ServiceConfig): void {
    this.bumpServiceRevision(name);
    const now = new Date().toISOString();
    this.db.prepare(`
      INSERT INTO services_override (service_name, config_json, created_at, updated_at)
      VALUES (?, ?, ?, ?)
      ON CONFLICT(service_name) DO UPDATE SET config_json = ?, updated_at = ?
    `).run(name, JSON.stringify(config), now, now, JSON.stringify(config), now);
  }

  deleteServiceOverride(name: string): void {
    this.bumpServiceRevision(name);
    this.db.prepare('DELETE FROM services_override WHERE service_name = ?').run(name);
  }

  // ─── Queries ───────────────────────────────────────────────

  startSshSession(entry: SshSessionStart): void {
    if (!entry.id.trim()) throw new Error('SSH session id is required');
    if (entry.action !== 'shell' && entry.action !== 'exec') {
      throw new Error(`Invalid SSH session action: ${entry.action}`);
    }
    if (entry.targetPort !== undefined && entry.targetPort !== null
      && (!Number.isInteger(entry.targetPort) || entry.targetPort < 1 || entry.targetPort > 65535)) {
      throw new Error(`Invalid SSH target port: ${entry.targetPort}`);
    }

    const now = entry.startedAt ?? new Date().toISOString();
    this.db.prepare(`
      INSERT INTO ssh_sessions (
        id, started_at, updated_at, service, client_ip, target_host, target_port,
        upstream_user, action, approved, outcome, lease_expires_at, command, command_sha256
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      entry.id, now, now, entry.service, entry.clientIp, entry.targetHost ?? null,
      entry.targetPort ?? null, entry.upstreamUser ?? null, entry.action, entry.approved ? 1 : 0,
      entry.outcome ?? 'pending_approval', entry.leaseExpiresAt ?? null,
      entry.command ?? null, entry.commandSha256 ?? null
    );
  }

  updateSshSession(id: string, update: SshSessionUpdate): boolean {
    return this.applySshSessionUpdate(id, update, undefined);
  }

  finalizeSshSession(id: string, final: SshSessionFinalize): boolean {
    return this.applySshSessionUpdate(id, final, final.endedAt ?? new Date().toISOString());
  }

  private applySshSessionUpdate(
    id: string,
    update: SshSessionUpdate,
    endedAt: string | undefined
  ): boolean {
    const assignments = ['updated_at = ?'];
    const values: unknown[] = [new Date().toISOString()];

    if (endedAt !== undefined) {
      assignments.push('ended_at = ?');
      values.push(endedAt);
    }
    if (update.approved !== undefined) {
      assignments.push('approved = ?');
      values.push(update.approved ? 1 : 0);
    }
    if (update.targetHost !== undefined) {
      assignments.push('target_host = ?');
      values.push(update.targetHost);
    }
    if (update.targetPort !== undefined) {
      if (update.targetPort !== null
        && (!Number.isInteger(update.targetPort) || update.targetPort < 1 || update.targetPort > 65535)) {
        throw new Error(`Invalid SSH target port: ${update.targetPort}`);
      }
      assignments.push('target_port = ?');
      values.push(update.targetPort);
    }
    if (update.upstreamUser !== undefined) {
      assignments.push('upstream_user = ?');
      values.push(update.upstreamUser);
    }
    if (update.outcome !== undefined) {
      assignments.push('outcome = ?');
      values.push(update.outcome);
    }
    if (update.leaseExpiresAt !== undefined) {
      assignments.push('lease_expires_at = ?');
      values.push(update.leaseExpiresAt);
    }
    if (update.exitStatus !== undefined) {
      assignments.push('exit_status = ?');
      values.push(update.exitStatus);
    }
    if (update.closeReason !== undefined) {
      assignments.push('close_reason = ?');
      values.push(normalizeCloseReason(update.closeReason));
    }

    values.push(id);
    const result = this.db.prepare(`
      UPDATE ssh_sessions SET ${assignments.join(', ')} WHERE id = ?
    `).run(...values);
    return result.changes > 0;
  }

  getRecentSshSessions(limit: number = 50): SshSessionRecord[] {
    const safeLimit = Math.max(1, Math.min(Math.trunc(limit) || 50, 1000));
    const rows = this.db.prepare(`
      SELECT
        id,
        started_at AS startedAt,
        updated_at AS updatedAt,
        ended_at AS endedAt,
        CASE
          WHEN ended_at IS NULL THEN NULL
          ELSE CAST(ROUND((julianday(ended_at) - julianday(started_at)) * 86400000) AS INTEGER)
        END AS durationMs,
        service,
        client_ip AS clientIp,
        target_host AS targetHost,
        target_port AS targetPort,
        upstream_user AS upstreamUser,
        action,
        approved,
        outcome,
        lease_expires_at AS leaseExpiresAt,
        exit_status AS exitStatus,
        close_reason AS closeReason,
        command,
        command_sha256 AS commandSha256
      FROM ssh_sessions
      ORDER BY started_at DESC
      LIMIT ?
    `).all(safeLimit) as Array<Omit<SshSessionRecord, 'approved'> & { approved: number }>;

    return rows.map((row) => ({ ...row, approved: row.approved === 1 }));
  }

  startFtpSession(entry: FtpSessionStart): void {
    if (!entry.id.trim()) throw new Error('FTP session id is required');
    if (entry.protocol !== 'ftp' && entry.protocol !== 'ftps') throw new Error('Invalid FTP session protocol');
    if (entry.accessMode !== undefined && entry.accessMode !== null
      && entry.accessMode !== 'read_only' && entry.accessMode !== 'read_write') {
      throw new Error('Invalid FTP access mode');
    }
    for (const [label, port] of [['target', entry.targetPort], ['control', entry.controlPort]] as const) {
      if (port !== undefined && port !== null
        && (!Number.isInteger(port) || port < 1 || port > 65535)) {
        throw new Error(`Invalid FTP ${label} port: ${port}`);
      }
    }
    const now = entry.startedAt ?? new Date().toISOString();
    this.db.prepare(`
      INSERT INTO ftp_sessions (
        id, started_at, updated_at, service, protocol, access_mode, client_ip, target_host,
        target_port, upstream_user, control_port, approved, outcome, lease_expires_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      entry.id, now, now, entry.service, entry.protocol, entry.accessMode ?? null, entry.clientIp,
      entry.targetHost ?? null, entry.targetPort ?? null, entry.upstreamUser ?? null,
      entry.controlPort ?? null, entry.approved ? 1 : 0,
      entry.outcome ?? 'pending_approval', entry.leaseExpiresAt ?? null
    );
  }

  updateFtpSession(id: string, update: FtpSessionUpdate): boolean {
    return this.applyFtpSessionUpdate(id, update, undefined);
  }

  finalizeFtpSession(id: string, final: FtpSessionFinalize): boolean {
    return this.applyFtpSessionUpdate(id, final, final.endedAt ?? new Date().toISOString());
  }

  private applyFtpSessionUpdate(
    id: string,
    update: FtpSessionUpdate,
    endedAt: string | undefined
  ): boolean {
    const assignments = ['updated_at = ?'];
    const values: unknown[] = [new Date().toISOString()];
    if (endedAt !== undefined) { assignments.push('ended_at = ?'); values.push(endedAt); }
    if (update.approved !== undefined) { assignments.push('approved = ?'); values.push(update.approved ? 1 : 0); }
    if (update.accessMode !== undefined) {
      if (update.accessMode !== null
        && update.accessMode !== 'read_only'
        && update.accessMode !== 'read_write') throw new Error('Invalid FTP access mode');
      assignments.push('access_mode = ?');
      values.push(update.accessMode);
    }
    if (update.targetHost !== undefined) { assignments.push('target_host = ?'); values.push(update.targetHost); }
    for (const [field, column, port] of [
      ['target', 'target_port', update.targetPort],
      ['control', 'control_port', update.controlPort],
    ] as const) {
      if (port !== undefined) {
        if (port !== null && (!Number.isInteger(port) || port < 1 || port > 65535)) {
          throw new Error(`Invalid FTP ${field} port: ${port}`);
        }
        assignments.push(`${column} = ?`);
        values.push(port);
      }
    }
    if (update.upstreamUser !== undefined) { assignments.push('upstream_user = ?'); values.push(update.upstreamUser); }
    if (update.outcome !== undefined) { assignments.push('outcome = ?'); values.push(update.outcome); }
    if (update.leaseExpiresAt !== undefined) { assignments.push('lease_expires_at = ?'); values.push(update.leaseExpiresAt); }
    if (update.closeReason !== undefined) { assignments.push('close_reason = ?'); values.push(normalizeCloseReason(update.closeReason)); }
    values.push(id);
    const result = this.db.prepare(`UPDATE ftp_sessions SET ${assignments.join(', ')} WHERE id = ?`).run(...values);
    return result.changes > 0;
  }

  getRecentFtpSessions(limit: number = 50): FtpSessionRecord[] {
    const safeLimit = Math.max(1, Math.min(Math.trunc(limit) || 50, 1000));
    const rows = this.db.prepare(`
      SELECT id, started_at AS startedAt, updated_at AS updatedAt, ended_at AS endedAt,
        CASE WHEN ended_at IS NULL THEN NULL
          ELSE CAST(ROUND((julianday(ended_at) - julianday(started_at)) * 86400000) AS INTEGER)
        END AS durationMs,
        service, protocol, access_mode AS accessMode, client_ip AS clientIp, target_host AS targetHost,
        target_port AS targetPort, upstream_user AS upstreamUser, control_port AS controlPort,
        approved, outcome, lease_expires_at AS leaseExpiresAt, close_reason AS closeReason
      FROM ftp_sessions ORDER BY started_at DESC LIMIT ?
    `).all(safeLimit) as Array<Omit<FtpSessionRecord, 'approved'> & { approved: number }>;
    return rows.map((row) => ({ ...row, approved: row.approved === 1 }));
  }

  getRecentRequests(limit: number = 50): unknown[] {
    return this.db.prepare(`
      SELECT id, timestamp, service, method, path, approved, response_status, agent_ip, request_body, response_body, request_user, request_reason
      FROM requests ORDER BY id DESC LIMIT ?
    `).all(limit);
  }

  getRecentApprovals(limit: number = 20): unknown[] {
    const legacy = this.db.prepare(`
      SELECT * FROM approvals ORDER BY id DESC LIMIT ?
    `).all(limit) as { timestamp: string }[];
    const scoped = (this.db.prepare('SELECT approval_json, revoked FROM scoped_approvals ORDER BY rowid DESC LIMIT ?')
      .all(limit) as { approval_json: string; revoked: number }[]).map(row => {
        const a: ScopedApproval = JSON.parse(row.approval_json);
        return { id: a.id, service: a.service, method: a.scope.methods.join(', '), scope: a.scope,
          timestamp: new Date(a.approvedAt).toISOString(), approved_by: a.approvedBy,
          ttl_seconds: a.expiresAt === null ? null : (a.expiresAt - a.approvedAt) / 1000, revoked: row.revoked };
      });
    return [...legacy, ...scoped].sort((a, b) => b.timestamp.localeCompare(a.timestamp)).slice(0, limit);
  }

  // ─── Dashboard aggregations ───────────────────────────────

  getRequestCountByService(sinceISO: string): { service: string; count: number }[] {
    return this.db.prepare(`
      SELECT service, COUNT(*) as count
      FROM requests
      WHERE timestamp >= ?
      GROUP BY service
      ORDER BY count DESC
    `).all(sinceISO) as { service: string; count: number }[];
  }

  getRequestsByHour(sinceISO: string, service?: string): { hour: number; count: number }[] {
    if (service) {
      return this.db.prepare(`
        SELECT CAST(strftime('%H', timestamp) AS INTEGER) as hour, COUNT(*) as count
        FROM requests
        WHERE timestamp >= ? AND service = ?
        GROUP BY hour
        ORDER BY hour
      `).all(sinceISO, service) as { hour: number; count: number }[];
    }
    return this.db.prepare(`
      SELECT CAST(strftime('%H', timestamp) AS INTEGER) as hour, COUNT(*) as count
      FROM requests
      WHERE timestamp >= ?
      GROUP BY hour
      ORDER BY hour
    `).all(sinceISO) as { hour: number; count: number }[];
  }

  getApprovalStats(sinceISO: string, service?: string): { approved: number; denied: number } {
    const query = service
      ? `SELECT SUM(CASE WHEN approved = 1 THEN 1 ELSE 0 END) as approved, SUM(CASE WHEN approved = 0 THEN 1 ELSE 0 END) as denied FROM requests WHERE timestamp >= ? AND service = ?`
      : `SELECT SUM(CASE WHEN approved = 1 THEN 1 ELSE 0 END) as approved, SUM(CASE WHEN approved = 0 THEN 1 ELSE 0 END) as denied FROM requests WHERE timestamp >= ?`;
    const row = (service
      ? this.db.prepare(query).get(sinceISO, service)
      : this.db.prepare(query).get(sinceISO)
    ) as { approved: number; denied: number } | undefined;
    return { approved: row?.approved || 0, denied: row?.denied || 0 };
  }

  getMethodBreakdown(sinceISO: string, service?: string): { method: string; count: number }[] {
    if (service) {
      return this.db.prepare(`
        SELECT method, COUNT(*) as count
        FROM requests
        WHERE timestamp >= ? AND service = ?
        GROUP BY method
        ORDER BY count DESC
      `).all(sinceISO, service) as { method: string; count: number }[];
    }
    return this.db.prepare(`
      SELECT method, COUNT(*) as count
      FROM requests
      WHERE timestamp >= ?
      GROUP BY method
      ORDER BY count DESC
    `).all(sinceISO) as { method: string; count: number }[];
  }

  getTotalRequests(sinceISO: string, service?: string): number {
    if (service) {
      const row = this.db.prepare(`
        SELECT COUNT(*) as total FROM requests WHERE timestamp >= ? AND service = ?
      `).get(sinceISO, service) as { total: number };
      return row.total;
    }
    const row = this.db.prepare(`
      SELECT COUNT(*) as total FROM requests WHERE timestamp >= ?
    `).get(sinceISO) as { total: number };
    return row.total;
  }

  getDistinctServices(): string[] {
    return (this.db.prepare(`SELECT DISTINCT service FROM requests ORDER BY service`).all() as { service: string }[]).map(r => r.service);
  }

  getDashboardStats(activeApprovals: number, configuredServices: number, filterService?: string): DashboardStats {
    const now = new Date();
    const todayStart = new Date(now.getFullYear(), now.getMonth(), now.getDate()).toISOString();
    const weekStart = new Date(now.getTime() - 7 * 24 * 60 * 60 * 1000).toISOString();

    const approvalStats = this.getApprovalStats(weekStart, filterService);

    return {
      totalRequestsToday: this.getTotalRequests(todayStart, filterService),
      totalRequestsWeek: this.getTotalRequests(weekStart, filterService),
      activeApprovals,
      configuredServices,
      requestsByService: this.getRequestCountByService(weekStart),
      requestsByHour: this.getRequestsByHour(weekStart, filterService),
      approvalStats: { ...approvalStats, timeout: 0 },
      methodBreakdown: this.getMethodBreakdown(weekStart, filterService),
      availableServices: this.getDistinctServices(),
    };
  }

  // ─── Lifecycle ─────────────────────────────────────────────

  close(): void {
    this.db.close();
  }
}
