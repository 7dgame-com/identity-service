import { randomBytes } from "node:crypto";
import { Injectable, OnModuleDestroy } from "@nestjs/common";
import mysql, { Pool, PoolConnection, ResultSetHeader, RowDataPacket } from "mysql2/promise";
import { type IdentityConfig, loadConfig } from "./config.js";
import { mysqlServerKey } from "./mysql-server-key.js";
import { hashLegacyPassword } from "./legacy-password.js";
import { LegacyUserReadModel } from "./legacy-identity.reader.js";
import { hasExistingAccountData } from "./shared-user-permissions.js";

export interface NativeRegisterInput {
  username: string;
  password: string;
  email?: string | null;
}

export interface NativeWechatRegisterInput extends NativeRegisterInput {
  wechatToken: string;
}

export interface NativeMiniDevRegisterInput extends NativeRegisterInput {
  subjectHash: string;
  unionHash: string | null;
  unionExactHash?: string;
}

export function miniDevRegistrationEnabled(config: IdentityConfig): boolean {
  return config.sharedWritePhase === "access" &&
    config.legacyDb.name === "bujiaban_development" && config.legacyWriteDb.name === "bujiaban_development";
}

export class NativeRegistrationError extends Error {
  constructor(
    readonly status: number,
    readonly body: string | Record<string, unknown>
  ) {
    super(typeof body === "string" ? body : JSON.stringify(body));
    this.name = "NativeRegistrationError";
  }
}

@Injectable()
export class AccountRegistrationRepository implements OnModuleDestroy {
  private readonly config = loadConfig();
  private readonly pool: Pool | null;

  constructor() {
    this.pool = this.createPool();
  }

  async onModuleDestroy(): Promise<void> {
    await this.pool?.end();
  }

  isConfigured(): boolean {
    return this.pool !== null;
  }

  async register(input: NativeRegisterInput): Promise<LegacyUserReadModel> {
    const connection = await this.requireConnection();
    try {
      await connection.beginTransaction();
      const user = await this.insertUser(connection, input);
      await connection.commit();

      return user;
    } catch (error) {
      await rollbackQuietly(connection);
      throw normalizeWriteError(error);
    } finally {
      connection.release();
    }
  }

  // Check the operator-provisioned opt-in before reserving an operation in Identity.
  async miniDevReady(): Promise<boolean> {
    if (!this.pool || !miniDevRegistrationEnabled(this.config)) return false;
    await this.pool.execute("SELECT user_id, subject_hash, union_hash FROM wechat_mini_dev_binding LIMIT 0");
    return true;
  }

  async registerMiniDev(input: NativeMiniDevRegisterInput): Promise<LegacyUserReadModel> {
    if (!miniDevRegistrationEnabled(this.config)) throw new NativeRegistrationError(404, "Not found");
    const connection = await this.requireConnection();
    const conflict = () => new NativeRegistrationError(409, { code: "REGISTRATION_CONFLICT", message: "无法注册或绑定此账号" });
    try {
      await connection.beginTransaction();
      const [bound] = await connection.execute<RowDataPacket[]>(
        "SELECT 1 FROM wechat_mini_dev_binding WHERE subject_hash = ? OR union_hash = ? LIMIT 1",
        [input.subjectHash, input.unionHash]
      );
      if (bound.length) throw conflict();
      if (input.unionExactHash !== undefined) {
        if (!input.unionHash || !await unclaimedOfficialScan(connection, input.unionHash, input.unionExactHash)) throw conflict();
      } else if (input.unionHash !== null) {
        const [official] = await connection.execute<RowDataPacket[]>(
          "SELECT 1 FROM wechat WHERE SHA2(LOWER(TRIM(unionid)),256) = ? LIMIT 1 FOR UPDATE",
          [input.unionHash]
        );
        if (official.length) throw conflict();
      }

      const user = await this.insertUser(connection, input);
      // The two unique constraints also protect concurrent attempts after the checks above.
      await connection.execute(
        "INSERT INTO wechat_mini_dev_binding (user_id, subject_hash, union_hash) VALUES (?, ?, ?)",
        [user.id, input.subjectHash, input.unionHash]
      );
      await connection.commit();
      return user;
    } catch (error) {
      await rollbackQuietly(connection);
      if (error instanceof NativeRegistrationError || isDuplicateKeyError(error)) throw conflict();
      throw new NativeRegistrationError(503, { code: "REGISTRATION_UNAVAILABLE", message: "注册服务暂时不可用" });
    } finally {
      connection.release();
    }
  }

  async registerWechat(input: NativeWechatRegisterInput): Promise<LegacyUserReadModel> {
    const connection = await this.requireConnection();
    try {
      await connection.beginTransaction();
      const wechat = await this.findWechatForUpdate(connection, input.wechatToken);
      if (!wechat) {
        throw new NativeRegistrationError(400, "no wechat");
      }
      if (wechat.userId !== null) {
        throw new NativeRegistrationError(400, `already registered,${wechat.userId}`);
      }

      const user = await this.insertUser(connection, input);
      await connection.execute(
        `UPDATE wechat
            SET user_id = ?, updated_at = NOW()
          WHERE id = ?`,
        [user.id, wechat.id]
      );
      await connection.commit();

      return user;
    } catch (error) {
      await rollbackQuietly(connection);
      throw normalizeWriteError(error);
    } finally {
      connection.release();
    }
  }

  private async insertUser(connection: PoolConnection, input: NativeRegisterInput): Promise<LegacyUserReadModel> {
    const username = input.username.trim();
    const email = input.email?.trim().toLowerCase() || null;
    const now = unixNow();
    const existing = await this.findUserByUsername(connection, username);
    if (existing) {
      throw new NativeRegistrationError(400, {
        username: [`Username "${username}" has already been taken.`],
        message: "username already exists"
      });
    }

    const passwordHash = await hashLegacyPassword(input.password);
    const authKey = randomBytes(24).toString("base64url").slice(0, 32);
    const [result] = await connection.execute<ResultSetHeader>(
      `INSERT INTO user
        (username, auth_key, password_hash, email, status, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
      [username, authKey, passwordHash, email, 10, now, now]
    );
    const userId = Number(result.insertId);
    if (this.config.sharedWritePhase !== "off" && await hasExistingAccountData(connection, userId)) {
      throw new NativeRegistrationError(409, {
        code: "REGISTRATION_ACCOUNT_CONFLICT",
        message: "无法创建账号，请重试"
      });
    }

    await connection.execute(`INSERT INTO user_info (user_id) VALUES (?)`, [userId]);
    const [assigned] = await connection.execute<ResultSetHeader>(
      `INSERT IGNORE INTO auth_assignment (item_name, user_id, created_at)
       VALUES (?, ?, ?)`,
      ["user", String(userId), now]
    );
    if ("subjectHash" in input && assigned.affectedRows !== 1) {
      throw new Error("Expected the standard user role assignment");
    }

    return {
      id: userId,
      username,
      email,
      status: 10,
      nickname: null,
      emailVerifiedAt: null,
      createdAt: now,
      updatedAt: now,
      userInfo: null,
      roles: ["user"],
      organizations: [],
      source: "legacy"
    };
  }

  private async findUserByUsername(connection: PoolConnection, username: string): Promise<number | null> {
    const [rows] = await connection.execute<RowDataPacket[]>(
      `SELECT id
         FROM user
        WHERE username = ?
        LIMIT 1`,
      [username]
    );

    return rows[0] ? Number(rows[0].id) : null;
  }

  private async findWechatForUpdate(
    connection: PoolConnection,
    token: string
  ): Promise<{ id: number; userId: number | null } | null> {
    const [rows] = await connection.execute<RowDataPacket[]>(
      `SELECT id, user_id AS userId
         FROM wechat
        WHERE token = ?
        LIMIT 1
        FOR UPDATE`,
      [token]
    );
    const row = rows[0];
    if (!row) {
      return null;
    }

    return {
      id: Number(row.id),
      userId: row.userId === null || row.userId === undefined ? null : Number(row.userId)
    };
  }

  private async requireConnection(): Promise<PoolConnection> {
    if (!this.pool) {
      throw new NativeRegistrationError(503, {
        code: "LEGACY_WRITE_DB_NOT_CONFIGURED",
        message: "Legacy write database is not configured."
      });
    }

    return this.pool.getConnection();
  }

  private createPool(): Pool | null {
    const { legacyWriteDb } = this.config;
    if (!legacyWriteDb.host || !legacyWriteDb.user) {
      return null;
    }

    return mysql.createPool({
      ...mysqlServerKey("LEGACY_WRITE_DB"),
      host: legacyWriteDb.host,
      port: legacyWriteDb.port,
      database: legacyWriteDb.name,
      user: legacyWriteDb.user,
      password: legacyWriteDb.password,
      waitForConnections: true,
      connectionLimit: 5,
      namedPlaceholders: false
    });
  }
}

// A legacy QR scan can create a wechat row before a user signs up. The caller
// must have seen exactly that UnionID. Recheck ownership under the write lock
// without reading raw identifiers into the service or changing the scan.
async function unclaimedOfficialScan(connection: PoolConnection, unionHash: string, exactHash: string): Promise<boolean> {
  const [rows] = await connection.execute<RowDataPacket[]>(
    `SELECT id, user_id, SHA2(unionid,256) AS exact_hash, SHA2(LOWER(TRIM(openid)),256) AS open_hash,
            (CHAR_LENGTH(openid) > 0 AND openid NOT REGEXP '[[:space:]]'
             AND unionid NOT REGEXP '[[:space:]]') AS valid_ids
       FROM wechat WHERE SHA2(LOWER(TRIM(unionid)),256) = ? LIMIT 2 FOR UPDATE`,
    [unionHash]
  );
  if (rows.length !== 1) return false;
  const row = rows[0];
  if (row.user_id !== null || row.exact_hash !== exactHash || row.valid_ids !== 1 || !row.open_hash) return false;

  const exists = async (sql: string, params: (string | number)[]) => {
    const [matches] = await connection.execute<RowDataPacket[]>(sql + " LIMIT 1 FOR UPDATE", params);
    return matches.length > 0;
  };
  // Hash each column independently: the legacy tables may use different collations.
  if (await exists("SELECT 1 FROM wechat WHERE id <> ? AND SHA2(LOWER(TRIM(openid)),256) = ?", [row.id, row.open_hash])) return false;
  // The guard replaces historical scans. An empty result is authoritative.
  // Only a deployment that has not installed it yet may consult the old table.
  try {
    if (await exists("SELECT 1 FROM wechat_dev_owner_guard WHERE open_hash = ?", [row.open_hash])) return false;
  } catch (error) {
    if (!(error instanceof Error && "code" in error && error.code === "ER_NO_SUCH_TABLE")) throw error;
    if (await exists("SELECT 1 FROM wx WHERE user_id IS NOT NULL AND SHA2(LOWER(TRIM(wx_openid)),256) = ?", [row.open_hash])) return false;
  }
  if (await exists("SELECT 1 FROM user WHERE SHA2(LOWER(TRIM(wx_openid)),256) = ?", [row.open_hash])) return false;
  try {
    return !await exists(
      "SELECT 1 FROM auth_identities WHERE SHA2(LOWER(TRIM(openid)),256) = ? OR SHA2(LOWER(TRIM(unionid)),256) = ?",
      [row.open_hash, unionHash]
    );
  } catch (error) {
    // Only the optional OAuth schema may be absent. Denied access is not evidence of absence.
    if (error instanceof Error && "code" in error && error.code === "ER_NO_SUCH_TABLE") return true;
    throw error;
  }
}

function unixNow(): number {
  return Math.floor(Date.now() / 1000);
}

async function rollbackQuietly(connection: PoolConnection): Promise<void> {
  try {
    await connection.rollback();
  } catch {
    // Nothing useful to recover here; the original error is more important.
  }
}

function normalizeWriteError(error: unknown): Error {
  if (error instanceof NativeRegistrationError) {
    return error;
  }

  if (isDuplicateKeyError(error)) {
    return new NativeRegistrationError(400, {
      username: ["Username has already been taken."],
      message: "username already exists"
    });
  }

  return error instanceof Error ? error : new Error(String(error));
}

function isDuplicateKeyError(error: unknown): boolean {
  return typeof error === "object" && error !== null && "code" in error && (error as { code?: string }).code === "ER_DUP_ENTRY";
}
