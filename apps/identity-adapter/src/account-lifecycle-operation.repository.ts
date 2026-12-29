import { schemaInitializer } from "./schema-initializer.js";
import { createHash } from "node:crypto";
import { Injectable, OnModuleDestroy } from "@nestjs/common";
import mysql, { Pool, ResultSetHeader, RowDataPacket } from "mysql2/promise";
import { loadConfig } from "./config.js";
import { mysqlServerKey } from "./mysql-server-key.js";
import { LegacyUserReadModel } from "./legacy-identity.reader.js";

export interface AccountLifecycleOperationInput {
  operationKey: string;
  operationType: string;
  username: string | null;
  email: string | null;
  metadata?: Record<string, unknown> | null;
}

export interface AccountLifecycleOperationCompletion extends AccountLifecycleOperationInput {
  user: LegacyUserReadModel;
}

export class AccountLifecycleOperationInProgressError extends Error {
  constructor(readonly operationKey: string) {
    super(`account lifecycle operation ${operationKey} is already pending`);
    this.name = "AccountLifecycleOperationInProgressError";
  }
}

@Injectable()
export class AccountLifecycleOperationRepository implements OnModuleDestroy {
  private readonly config = loadConfig();
  private readonly pool: Pool | null;
  private readonly initializeSchema = schemaInitializer(() => this.createSchema());

  constructor() {
    this.pool = this.createPool();
  }

  async onModuleDestroy(): Promise<void> {
    await this.pool?.end();
  }

  isConfigured(): boolean {
    return this.pool !== null;
  }

  async findCompleted(operationKey: string): Promise<LegacyUserReadModel | null> {
    const pool = this.requirePool();
    await this.ensureSchema();

    const [rows] = await pool.execute<RowDataPacket[]>(
      `SELECT legacy_user_id AS legacyUserId,
              username,
              email,
              metadata
         FROM account_lifecycle_operations
        WHERE operation_key = ? AND status = 'completed'
        LIMIT 1`,
      [operationKey]
    );
    const row = rows[0];
    if (!row?.legacyUserId) {
      return null;
    }

    const metadata = parseJsonMaybe(row.metadata);
    const roles = Array.isArray(metadata?.roles) ? metadata.roles.filter((role): role is string => typeof role === "string") : ["user"];

    return {
      id: Number(row.legacyUserId),
      username: row.username ?? null,
      email: row.email ?? null,
      status: 10,
      nickname: null,
      emailVerifiedAt: null,
      createdAt: null,
      updatedAt: null,
      userInfo: null,
      roles,
      organizations: [],
      source: "legacy"
    };
  }

  async begin(input: AccountLifecycleOperationInput): Promise<void> {
    const pool = this.requirePool();
    await this.ensureSchema();

    const now = new Date();
    const [result] = await pool.execute<ResultSetHeader>(
      `INSERT IGNORE INTO account_lifecycle_operations
        (operation_key, operation_type, username, email, status, requested_at, metadata)
       VALUES (?, ?, ?, ?, 'pending', ?, ?)`,
      [input.operationKey, input.operationType, input.username, input.email, now, stringifyJson(input.metadata)]
    );
    if (result.affectedRows > 0) {
      return;
    }

    // Only the caller that changed failed -> pending owns this retry.
    const [retry] = await pool.execute<ResultSetHeader>(
      `UPDATE account_lifecycle_operations
          SET status = 'pending',
              requested_at = ?,
              completed_at = NULL,
              failed_at = NULL,
              error_code = NULL,
              username = ?,
              email = ?,
              metadata = ?
        WHERE operation_key = ? AND status = 'failed'`,
      [now, input.username, input.email, stringifyJson(input.metadata), input.operationKey]
    );
    if (retry.affectedRows !== 1) {
      throw new AccountLifecycleOperationInProgressError(input.operationKey);
    }
  }

  async complete(input: AccountLifecycleOperationCompletion, pendingRevoke = false): Promise<void> {
    const pool = this.requirePool();
    await this.ensureSchema();

    await pool.execute(
      `UPDATE account_lifecycle_operations
          SET status = ?,
              legacy_user_id = ?,
              username = ?,
              email = ?,
              completed_at = ?,
              failed_at = NULL,
              error_code = NULL,
              metadata = ?
        WHERE operation_key = ?`,
      [
        pendingRevoke ? "revoke_pending" : "completed",
        input.user.id,
        input.user.username ?? input.username,
        input.user.email ?? input.email,
        pendingRevoke ? null : new Date(),
        stringifyJson({
          ...(input.metadata ?? {}),
          ...(pendingRevoke ? { pendingRevocations: [input.user.id] } : {}),
          roles: input.user.roles
        }),
        input.operationKey
      ]
    );
  }

  async fail(input: AccountLifecycleOperationInput & { errorCode: string }): Promise<void> {
    const pool = this.requirePool();
    await this.ensureSchema();

    await pool.execute(
      `UPDATE account_lifecycle_operations
          SET status = 'failed',
              failed_at = ?,
              error_code = ?,
              metadata = ?
        WHERE operation_key = ? AND status = 'pending'`,
      [new Date(), input.errorCode, stringifyJson(input.metadata), input.operationKey]
    );
  }

  // Use the existing UNIQUE operation_key. Never bootstrap or alter schemas in
  // a shared write request. A lost connection after dispatch must not unlock it.
  async reserveShared(key: string, action: string, fingerprint: string): Promise<string> {
    const pool = this.requirePool();
    try {
      await pool.execute(
        `INSERT INTO account_lifecycle_operations
           (operation_key, operation_type, status, requested_at, metadata)
         VALUES (?, ?, 'pending', UTC_TIMESTAMP(3), JSON_OBJECT('fingerprint', ?))`,
        [key, action, fingerprint]
      );
      return "reserved";
    } catch (err) {
      if ((err as { code?: string }).code !== "ER_DUP_ENTRY") throw err;
    }
    const [rows] = await pool.execute<RowDataPacket[]>(
      `SELECT status, JSON_UNQUOTE(JSON_EXTRACT(metadata, '$.fingerprint')) AS fingerprint
         FROM account_lifecycle_operations WHERE operation_key = ?`, [key]
    );
    return rows[0]?.fingerprint === fingerprint ? String(rows[0].status) : "conflict";
  }

  // Persist the recovery scope before the business commit. Pending still means
  // the outcome is unknown and must be reconciled, never automatically retried.
  async stageRevocations(key: string, ids: number[]): Promise<void> {
    const [result] = await this.requirePool().execute<ResultSetHeader>(
      `UPDATE account_lifecycle_operations
          SET metadata = JSON_SET(COALESCE(metadata, JSON_OBJECT()), '$.pendingRevocations', CAST(? AS JSON))
        WHERE operation_key = ? AND status = 'pending'`,
      [JSON.stringify(ids), key]
    );
    if (result.affectedRows !== 1) throw new Error("Shared operation not reserved");
  }

  async finishShared(key: string, status: "completed" | "rejected" | "revoke_pending", ids: number[] = []): Promise<void> {
    const [result] = await this.requirePool().execute<ResultSetHeader>(
      `UPDATE account_lifecycle_operations
       SET status = ?, completed_at = IF(? = 'completed', UTC_TIMESTAMP(3), NULL),
           metadata = JSON_SET(metadata, '$.pendingRevocations', CAST(? AS JSON))
       WHERE operation_key = ? AND status IN ('pending', 'revoke_pending')`,
      [status, status, JSON.stringify(ids), key]
    );
    if (result.affectedRows !== 1) throw new Error("Shared operation state changed");
  }

  async pendingRevocations(key: string): Promise<number[] | null> {
    const [rows] = await this.requirePool().execute<RowDataPacket[]>(
      `SELECT metadata FROM account_lifecycle_operations WHERE operation_key = ? AND status='revoke_pending'`, [key]
    );
    const ids = parseJsonMaybe(rows[0]?.metadata)?.pendingRevocations;
    return Array.isArray(ids) && ids.length && ids.every(id => Number.isSafeInteger(id) && id > 0) ? ids : null;
  }

  private async ensureSchema(): Promise<void> {
    // Shared deployments are provisioned separately and have DML-only grants.
    if (this.config.sharedWritePhase !== "off") return;
    return this.initializeSchema();
  }

  private async createSchema(): Promise<void> {
    const pool = this.requirePool();

    await pool.query(`
      CREATE TABLE IF NOT EXISTS account_lifecycle_operations (
        id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
        operation_key VARCHAR(160) NOT NULL,
        operation_type VARCHAR(64) NOT NULL,
        legacy_user_id BIGINT NULL,
        identity_user_id VARCHAR(128) NULL,
        username VARCHAR(255) NULL,
        email VARCHAR(255) NULL,
        status VARCHAR(32) NOT NULL DEFAULT 'pending',
        requested_at DATETIME(3) NOT NULL,
        completed_at DATETIME(3) NULL,
        failed_at DATETIME(3) NULL,
        error_code VARCHAR(128) NULL,
        metadata JSON NULL,
        created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
        updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
        PRIMARY KEY (id),
        UNIQUE KEY idx_account_lifecycle_operations_key (operation_key),
        KEY idx_account_lifecycle_operations_legacy_user (legacy_user_id, requested_at),
        KEY idx_account_lifecycle_operations_type_status (operation_type, status, requested_at),
        KEY idx_account_lifecycle_operations_email (email, requested_at)
      ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    `);
  }

  private requirePool(): Pool {
    if (!this.pool) {
      throw new Error("identity database is not configured");
    }

    return this.pool;
  }

  private createPool(): Pool | null {
    const { identityDb } = this.config;
    if (!identityDb.host || !identityDb.user) {
      return null;
    }

    return mysql.createPool({
      ...mysqlServerKey("IDENTITY_DB"),
      host: identityDb.host,
      port: identityDb.port,
      database: identityDb.name,
      user: identityDb.user,
      password: identityDb.password,
      waitForConnections: true,
      connectionLimit: 5,
      namedPlaceholders: false
    });
  }
}

export function operationKeyForRegister(kind: "standard" | "wechat" | "mini-dev", parts: string[]): string {
  const digest = createHash("sha256").update(parts.map((part) => part.trim().toLowerCase()).join("\u001f")).digest("hex");
  return `register:${kind}:${digest.slice(0, 48)}`;
}

export function operationKeyForPasswordChange(userId: number, oldPassword: string, newPassword: string): string {
  const digest = createHash("sha256").update([String(userId), oldPassword, newPassword].join("\u001f")).digest("hex");
  return `password:change:${digest.slice(0, 48)}`;
}

export function operationKeyForPasswordReset(email: string, code: string, newPassword: string): string {
  const digest = createHash("sha256").update([email.trim().toLowerCase(), code, newPassword].join("\u001f")).digest("hex");
  return `password:reset:${digest.slice(0, 48)}`;
}

function stringifyJson(value: Record<string, unknown> | null | undefined): string {
  return JSON.stringify(value ?? {});
}

function parseJsonMaybe(value: unknown): Record<string, unknown> | null {
  if (!value) {
    return null;
  }
  if (typeof value === "object" && !Array.isArray(value)) {
    return value as Record<string, unknown>;
  }
  if (typeof value !== "string") {
    return null;
  }

  try {
    const parsed = JSON.parse(value);
    return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? (parsed as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}
