import { legacyUserBatch } from "./legacy-user-batch.js";
import { managedUserOrder, managedUserPage, managedUserSearch, type ManagedUserListInput } from "./managed-user-list.js";
import { Injectable, OnModuleDestroy, ServiceUnavailableException, UnauthorizedException } from "@nestjs/common";
import mysql, { Pool, RowDataPacket } from "mysql2/promise";
import { loadConfig } from "./config.js";
import { mysqlServerKey } from "./mysql-server-key.js";
import { assertReadonlySql } from "./readonly-write.guard.js";

export interface LegacyRole {
  name: string;
  description: string | null;
  createdAt: number | null;
  updatedAt: number | null;
}

export interface LegacyPermission {
  name: string;
  description: string | null;
  source: "direct" | "role-child";
}

export interface LegacyRbacPolicyItem {
  name: string;
  type: "role" | "permission";
  description: string | null;
}

export interface LegacyRbacPolicyRelation {
  parent: string;
  child: string;
}

export interface LegacyRbacPolicySnapshot {
  items: LegacyRbacPolicyItem[];
  relations: LegacyRbacPolicyRelation[];
}

export interface LegacyRbacAssignment {
  name: string;
  type: "role" | "permission";
}

export interface LegacyOrganization {
  id: number;
  name: string;
  title: string;
  createdAt: number | null;
  updatedAt: number | null;
}

export interface LegacyUserReadModel {
  id: number;
  username: string | null;
  email: string | null;
  status: number;
  nickname: string | null;
  emailVerifiedAt: number | null;
  createdAt: number | null;
  updatedAt: number | null;
  userInfo: unknown;
  roles: string[];
  organizations: LegacyOrganization[];
  source: "legacy";
}

interface LegacyRoleAssignmentRow extends RowDataPacket {
  role: unknown;
  type: unknown;
}

export interface LegacyUserCredential {
  id: number;
  username: string | null;
  email: string | null;
  status: number;
  nickname: string | null;
  passwordHash: string | null;
}

export type LegacyAuditMember = Pick<LegacyUserReadModel, "id" | "username" | "nickname" | "roles" | "organizations">;

export interface LegacyUserListInput {
  afterId: number;
  limit: number;
}

export const LEGACY_ORGANIZATION_CANDIDATE_SOURCE_SNAPSHOT_CONTRACT =
  "legacy-organization-candidate-source-snapshot/v1" as const;

export interface LegacyOrganizationCandidateSourceSnapshot {
  readonly contract: typeof LEGACY_ORGANIZATION_CANDIDATE_SOURCE_SNAPSHOT_CONTRACT;
  readonly users: readonly LegacyOrganizationCandidateSourceUser[];
}

export interface LegacyOrganizationCandidateSourceUser {
  readonly id: number;
  readonly username: string | null;
  readonly status: number;
  readonly roles: readonly string[];
  readonly organizations: readonly Readonly<LegacyOrganization>[];
}

export type LegacyManagedUserListInput = ManagedUserListInput;

export interface LegacyManagedUserListResult {
  users: LegacyUserReadModel[];
  page: number;
  pageSize: number;
  total: number;
  totalPages: number;
}

@Injectable()
export class LegacyIdentityReader implements OnModuleDestroy {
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

  /** Must use the authoritative legacy writer, never an asynchronously replicated reader. */
  async assertDeviceSnAuthorized(deviceSnId: number, userId: number, requireEnabled = true): Promise<void> {
    if (!this.pool) throw new ServiceUnavailableException("Authoritative device authorization database is not configured.");
    const rows = await this.query<RowDataPacket[]>(
      `SELECT sn.id, sn.device_uuid AS deviceUuid
         FROM device_sn sn
         JOIN user u ON u.id = sn.user_id
        WHERE sn.id = ? AND sn.user_id = ? AND sn.activated_at IS NOT NULL
          AND sn.device_uuid IS NOT NULL AND CHAR_LENGTH(TRIM(sn.device_uuid)) > 0
          AND u.status = 10 AND (? = 0 OR sn.enabled = 1)
          AND NOT EXISTS (SELECT 1 FROM auth_assignment aa
            WHERE aa.user_id = CAST(u.id AS BINARY) AND aa.item_name IN ('root', 'admin', 'manager'))
        LIMIT 1`,
      [deviceSnId, userId, requireEnabled ? 1 : 0]
    );
    const uuid = rows[0]?.deviceUuid;
    // Exact match avoids collation-dependent acceptance and JavaScript '$' accepting a trailing newline.
    const validUuid = typeof uuid === "string" && uuid.match(/^[a-z0-9][a-z0-9._:-]{0,254}$/u)?.[0] === uuid;
    if (!rows.length || !validUuid) throw new UnauthorizedException({ code: "DEVICE_SN_UNAVAILABLE", message: "Device authorization is unavailable." });
  }

  async deviceSnReadiness(): Promise<boolean> {
    if (!this.pool) return false;
    try {
      await this.query(`SELECT sn.id, sn.user_id, sn.device_uuid, sn.enabled, sn.activated_at, u.status, aa.item_name
        FROM device_sn sn JOIN user u ON u.id = sn.user_id
        LEFT JOIN auth_assignment aa ON aa.user_id = CAST(u.id AS BINARY) LIMIT 0`);
      return true;
    } catch { return false; }
  }

  /** One readonly snapshot: profiles, roles and ALL memberships of current organization members. */
  async listOrganizationAuditMembers(organizationId: number): Promise<LegacyAuditMember[]> {
    if (!this.pool) throw new Error("Legacy database is not configured for organization audit.");
    const connection = await this.pool.getConnection();
    try {
      await connection.query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ");
      await connection.query("START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY");
      const scope = `EXISTS (SELECT 1 FROM user_organization scope
        WHERE scope.user_id = u.id AND scope.organization_id = ?)`;
      const [users] = await connection.query<RowDataPacket[]>(
        `SELECT u.id, u.username, u.nickname FROM user u WHERE ${scope}`, [organizationId]
      );
      const [roles] = await connection.query<RowDataPacket[]>(
        `SELECT u.id AS userId, aa.item_name AS role FROM user u
          JOIN auth_assignment aa ON aa.user_id = CAST(u.id AS BINARY)
          JOIN auth_item ai ON ai.name = aa.item_name AND ai.type = 1
          WHERE ${scope}`, [organizationId]
      );
      const [memberships] = await connection.query<RowDataPacket[]>(
        `SELECT u.id AS userId, o.id, o.name, o.title,
                o.created_at AS createdAt, o.updated_at AS updatedAt
           FROM user u JOIN user_organization uo ON uo.user_id = u.id
           JOIN organization o ON o.id = uo.organization_id WHERE ${scope}`, [organizationId]
      );
      const byId = new Map<number, LegacyAuditMember>(users.map((row) => [Number(row.id), {
        id: Number(row.id), username: row.username ?? null, nickname: row.nickname ?? null,
        roles: [], organizations: []
      }]));
      for (const row of roles) byId.get(Number(row.userId))?.roles.push(String(row.role));
      for (const row of memberships) byId.get(Number(row.userId))?.organizations.push(normalizeOrganization(row));
      await connection.commit();
      return [...byId.values()];
    } catch (error) {
      await connection.rollback();
      throw error;
    } finally {
      connection.release();
    }
  }

  async health(): Promise<"configured" | "not_configured" | "unavailable"> {
    if (!this.pool) {
      return "not_configured";
    }

    try {
      await this.query("SELECT 1 AS ok");
      return "configured";
    } catch {
      return "unavailable";
    }
  }

  /** One authoritative read. A missing or disabled account is distinct from an active user with no memberships. */
  async activeSessionOrganizations(userId: number): Promise<number[] | null> {
    if (!this.pool) throw new ServiceUnavailableException();
    const rows = await this.query<RowDataPacket[]>(
      `SELECT DISTINCT o.id AS organizationId
         FROM user u
         LEFT JOIN user_organization uo ON uo.user_id = u.id
         LEFT JOIN organization o ON o.id = uo.organization_id
        WHERE u.id = ? AND u.status = 10
        ORDER BY o.id`,
      [userId]
    );
    if (!rows.length) return null;
    return rows.flatMap(row => row.organizationId === null ? [] : [positiveSafeInteger(row.organizationId, "organizationId")]);
  }

  async getUserById(id: number): Promise<LegacyUserReadModel | null> {
    if (!this.pool) {
      return null;
    }

    const users = await this.query<RowDataPacket[]>(
      `SELECT u.id, u.username, u.email, u.status, u.nickname,
              u.email_verified_at AS emailVerifiedAt,
              u.created_at AS createdAt,
              u.updated_at AS updatedAt,
              ui.info AS userInfo
         FROM user u
    LEFT JOIN user_info ui ON ui.user_id = u.id
        WHERE u.id = ?${this.config.sharedWritePhase !== "off" ? " ORDER BY ui.id ASC" : ""}
        LIMIT 1`,
      [id]
    );

    if (users.length === 0) {
      return null;
    }

    const user = users[0];
    const [roles, organizations] = await Promise.all([
      this.getUserRoles(id),
      this.getUserOrganizations(id)
    ]);

    return normalizeUser(user, roles, organizations);
  }

  async getUserCredentialByUsername(username: string): Promise<LegacyUserCredential | null> {
    if (!this.pool) {
      return null;
    }

    const users = await this.query<RowDataPacket[]>(
      `SELECT id, username, email, status, nickname, password_hash AS passwordHash
         FROM user
        WHERE username = ?
        LIMIT 1`,
      [username]
    );

    if (users.length === 0) {
      return null;
    }

    const user = users[0];
    return {
      id: Number(user.id),
      username: user.username ?? null,
      email: user.email ?? null,
      status: Number(user.status),
      nickname: user.nickname ?? null,
      passwordHash: user.passwordHash ?? null
    };
  }

  private async readUserList(ids: number[]): Promise<LegacyUserReadModel[]> {
    if (!ids.length) return [];
    const options = {
      firstProfile: this.config.sharedWritePhase !== "off",
      includeOrganizations: await this.tableExists("organization") && await this.tableExists("user_organization")
    };
    const users: LegacyUserReadModel[] = [];
    // Management pages contain at most 100 users. Cursor and organization
    // reads can be larger, so keep their IN lists and pool usage bounded too.
    const batchSize = 100;
    for (let i = 0; i < ids.length; i += batchSize) {
      const batch = await legacyUserBatch(ids.slice(i, i + batchSize),
        (sql, params) => this.query<RowDataPacket[]>(sql, params), options);
      for (const { user, roles, organizations } of batch) {
        users.push(normalizeUser(user, legacyRoleNamesFromAssignments(roles), organizations.map(normalizeOrganization)));
      }
    }
    return users;
  }

  async listUsers(input: LegacyUserListInput): Promise<LegacyUserReadModel[]> {
    if (!this.pool) {
      return [];
    }

    const safeLimit = Math.max(1, Math.min(input.limit, 5000));
    const rows = await this.query<RowDataPacket[]>(
      `SELECT id
         FROM user
        WHERE id > ?
        ORDER BY id ASC
        LIMIT ${safeLimit}`,
      [input.afterId]
    );

    return this.readUserList(rows.map(row => Number(row.id)));
  }

  async listUsersByOrganization(organizationId: number): Promise<LegacyUserReadModel[]> {
    if (!this.pool || !(await this.tableExists("user_organization"))) {
      return [];
    }

    const rows = await this.query<RowDataPacket[]>(
      `SELECT user_id AS userId
         FROM user_organization
        WHERE organization_id = ?
        ORDER BY user_id ASC`,
      [organizationId]
    );
    return this.readUserList(rows.map(row => Number(row.userId)));
  }

  async readOrganizationCandidateSourceSnapshot(): Promise<LegacyOrganizationCandidateSourceSnapshot> {
    if (!this.pool) {
      return Object.freeze({
        contract: LEGACY_ORGANIZATION_CANDIDATE_SOURCE_SNAPSHOT_CONTRACT,
        users: Object.freeze([])
      });
    }

    const connection = await this.pool.getConnection();
    let transactionStarted = false;
    try {
      await connection.query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ");
      await connection.query("START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY");
      transactionStarted = true;
      const [userRows] = await connection.query<RowDataPacket[]>(
        "SELECT id, username, status FROM user ORDER BY id ASC LIMIT 5001"
      );
      if (userRows.length === 0 || userRows.length > 5000) {
        throw new Error("Legacy organization source subject count is outside the reviewed bound.");
      }
      const [roleRows] = await connection.query<RowDataPacket[]>(
        `SELECT u.id AS legacyUserId, aa.item_name AS role
           FROM user u
           JOIN auth_assignment aa ON aa.user_id = CAST(u.id AS CHAR)
           JOIN auth_item ai ON ai.name = aa.item_name AND ai.type = 1
          ORDER BY u.id ASC, CAST(aa.item_name AS BINARY) ASC
          LIMIT 100001`
      );
      if (roleRows.length > 100000) throw new Error("Legacy role assignment count exceeds the reviewed bound.");
      const [organizationRows] = await connection.query<RowDataPacket[]>(
        `SELECT u.id AS legacyUserId, o.id, o.name, o.title,
                o.created_at AS createdAt, o.updated_at AS updatedAt
           FROM user u
           JOIN user_organization uo ON uo.user_id = u.id
           JOIN organization o ON o.id = uo.organization_id
          ORDER BY u.id ASC, o.id ASC
          LIMIT 100001`
      );
      if (organizationRows.length > 100000) throw new Error("Legacy membership count exceeds the reviewed bound.");

      const byId = new Map<number, LegacyUserReadModel>();
      for (const row of userRows) {
        const id = positiveSafeInteger(row.id, "Legacy user id");
        const status = Number(row.status);
        if (!Number.isSafeInteger(status)) throw new Error("Legacy user status is invalid.");
        if (byId.has(id)) throw new Error("Legacy subject snapshot contains a duplicate user id.");
        byId.set(id, {
          id,
          username: row.username === null || row.username === undefined ? null : String(row.username),
          email: null,
          status,
          nickname: null,
          emailVerifiedAt: null,
          createdAt: null,
          updatedAt: null,
          userInfo: {},
          roles: [],
          organizations: [],
          source: "legacy"
        });
      }
      for (const row of roleRows) {
        const user = byId.get(positiveSafeInteger(row.legacyUserId, "Legacy role subject id"));
        if (!user) throw new Error("Legacy role assignment references an unknown subject.");
        const role = String(row.role ?? "").trim();
        if (!role) throw new Error("Legacy role assignment contains an empty role.");
        if (user.roles.includes(role)) throw new Error("Legacy role assignment snapshot contains a duplicate role.");
        user.roles.push(role);
      }
      for (const row of organizationRows) {
        const user = byId.get(positiveSafeInteger(row.legacyUserId, "Legacy membership subject id"));
        if (!user) throw new Error("Legacy membership references an unknown subject.");
        const organization = normalizeOrganization(row);
        if (user.organizations.some((candidate) => candidate.id === organization.id)) {
          throw new Error("Legacy membership snapshot contains a duplicate organization.");
        }
        user.organizations.push(organization);
      }
      const users: LegacyOrganizationCandidateSourceUser[] = [...byId.values()].map((user) => Object.freeze({
        id: user.id,
        username: user.username,
        status: user.status,
        roles: Object.freeze([...user.roles]),
        organizations: Object.freeze(user.organizations.map((organization) => Object.freeze({ ...organization })))
      }));
      return Object.freeze({
        contract: LEGACY_ORGANIZATION_CANDIDATE_SOURCE_SNAPSHOT_CONTRACT,
        users: Object.freeze(users)
      });
    } finally {
      let rollbackError: Error | null = null;
      if (transactionStarted) {
        try {
          await connection.query("ROLLBACK");
        } catch {
          connection.destroy();
          rollbackError = new Error("Legacy organization source snapshot rollback failed.");
        }
      }
      if (!rollbackError) connection.release();
      if (rollbackError) throw rollbackError;
    }
  }

  async listManagedUsers(input: LegacyManagedUserListInput): Promise<LegacyManagedUserListResult> {
    if (!this.pool) {
      return {
        users: [],
        page: input.page,
        pageSize: input.pageSize,
        total: 0,
        totalPages: 0
      };
    }

    const where: string[] = [];
    const params: unknown[] = [];

    const pattern = managedUserSearch(input.search);
    if (pattern) {
      where.push("(u.username LIKE ? OR u.email LIKE ?)");
      params.push(pattern, pattern);
    }
    if (input.status !== undefined) {
      where.push("u.status = ?");
      params.push(input.status);
    }

    const whereSql = where.length > 0 ? `WHERE ${where.join(" AND ")}` : "";
    const totalRows = await this.query<RowDataPacket[]>(
      `SELECT COUNT(*) AS total
         FROM user u
        ${whereSql}`,
      params
    );
    const total = Number(totalRows[0]?.total ?? 0);
    const pagination = managedUserPage(input, total);
    const { page, pageSize, totalPages } = pagination;
    if (page > totalPages) return { users: [], ...pagination };
    const offset = (page - 1) * pageSize;
    const roleSort = input.sort === "roles";
    const rows = await this.query<RowDataPacket[]>(
      `SELECT u.id
         FROM user u
         ${roleSort ? "LEFT JOIN auth_assignment aa ON aa.user_id = u.id" : ""}
         ${whereSql}
         ${roleSort ? "GROUP BY u.id" : ""}
        ORDER BY ${managedUserOrder(input, "legacy")}
        LIMIT ${pageSize} OFFSET ${offset}`,
      params
    );

    return { users: await this.readUserList(rows.map(row => Number(row.id))), ...pagination };
  }

  async listRoles(): Promise<LegacyRole[]> {
    if (!this.pool) {
      return [];
    }

    const rows = await this.query<RowDataPacket[]>(
      `SELECT name, description, created_at AS createdAt, updated_at AS updatedAt
         FROM auth_item
        WHERE type = 1
        ORDER BY name ASC`
    );

    return rows.map((row) => ({
      name: String(row.name),
      description: row.description ?? null,
      createdAt: numberOrNull(row.createdAt),
      updatedAt: numberOrNull(row.updatedAt)
    }));
  }

  async listOrganizations(): Promise<LegacyOrganization[]> {
    if (!this.pool || !(await this.tableExists("organization"))) {
      return [];
    }

    const rows = await this.query<RowDataPacket[]>(
      `SELECT id, name, title, created_at AS createdAt, updated_at AS updatedAt
         FROM organization
        ORDER BY title ASC, id ASC`
    );

    return rows.map(normalizeOrganization);
  }

  async listUserPermissions(userId: number): Promise<LegacyPermission[]> {
    if (!this.pool) {
      return [];
    }

    const assignments = await this.query<RowDataPacket[]>(
      `SELECT item_name AS itemName
         FROM auth_assignment
        WHERE user_id = ?`,
      [String(userId)]
    );

    if (assignments.length === 0) {
      return [];
    }

    const items = await this.query<RowDataPacket[]>(
      `SELECT name, description, type
         FROM auth_item`
    );
    const children = await this.query<RowDataPacket[]>(
      `SELECT parent, child
         FROM auth_item_child`
    );

    const itemByName = new Map(items.map((row) => [String(row.name), row]));
    const childrenByParent = new Map<string, string[]>();
    for (const row of children) {
      const parent = String(row.parent);
      const list = childrenByParent.get(parent) ?? [];
      list.push(String(row.child));
      childrenByParent.set(parent, list);
    }

    const assignedNames = assignments.map((row) => String(row.itemName));
    const queue = [...assignedNames];
    const visited = new Set<string>();
    const directAssignments = new Set(assignedNames);
    const permissions = new Map<string, LegacyPermission>();

    while (queue.length > 0) {
      const name = queue.shift()!;
      if (visited.has(name)) {
        continue;
      }
      visited.add(name);

      const item = itemByName.get(name);
      if (item && Number(item.type) === 2) {
        permissions.set(name, {
          name,
          description: item.description ?? null,
          source: directAssignments.has(name) ? "direct" : "role-child"
        });
      }

      for (const child of childrenByParent.get(name) ?? []) {
        if (!visited.has(child)) {
          queue.push(child);
        }
      }
    }

    return [...permissions.values()].sort((a, b) => a.name.localeCompare(b.name));
  }

  async readRbacPolicySnapshot(): Promise<LegacyRbacPolicySnapshot> {
    if (!this.pool) {
      return { items: [], relations: [] };
    }

    const [items, relations] = await Promise.all([
      this.query<RowDataPacket[]>(
        `SELECT name, description, type
           FROM auth_item
          WHERE type IN (1, 2)
          ORDER BY name ASC`
      ),
      this.query<RowDataPacket[]>(
        `SELECT parent, child
           FROM auth_item_child
          ORDER BY parent ASC, child ASC`
      )
    ]);

    return {
      items: items.map((row) => ({
        name: String(row.name),
        type: Number(row.type) === 1 ? "role" : "permission",
        description: row.description ?? null
      })),
      relations: relations.map((row) => ({
        parent: String(row.parent),
        child: String(row.child)
      }))
    };
  }

  async listUserRbacAssignments(userId: number): Promise<LegacyRbacAssignment[]> {
    if (!this.pool) {
      return [];
    }

    const rows = await this.query<RowDataPacket[]>(
      `SELECT aa.item_name AS name, ai.type
         FROM auth_assignment aa
         JOIN auth_item ai ON ai.name = aa.item_name
        WHERE aa.user_id = ?
          AND ai.type IN (1, 2)
        ORDER BY aa.item_name ASC`,
      [String(userId)]
    );

    return rows.map((row) => ({
      name: String(row.name),
      type: Number(row.type) === 1 ? "role" : "permission"
    }));
  }

  async diagnostics(): Promise<Record<string, unknown>> {
    const tables = await Promise.all(
      ["user", "user_info", "auth_item", "auth_assignment", "organization", "user_organization"].map(
        async (table) => [table, this.pool ? await this.tableExists(table) : false] as const
      )
    );

    return {
      legacyDatabaseConfigured: this.isConfigured(),
      tables: Object.fromEntries(tables)
    };
  }

  private createPool(): Pool | null {
    const { legacyDb } = this.config;
    if (!legacyDb.host || !legacyDb.user) {
      return null;
    }

    return mysql.createPool({
      ...mysqlServerKey("LEGACY_DB"),
      host: legacyDb.host,
      port: legacyDb.port,
      database: legacyDb.name,
      user: legacyDb.user,
      password: legacyDb.password,
      waitForConnections: true,
      connectionLimit: 5,
      namedPlaceholders: false
    });
  }

  private async getUserRoles(userId: number): Promise<string[]> {
    const rows = await this.query<LegacyRoleAssignmentRow[]>(
      `SELECT aa.item_name AS role, ai.type AS type
         FROM auth_assignment aa
         JOIN auth_item ai ON ai.name = aa.item_name
        WHERE aa.user_id = ?
          AND ai.type = 1
        ORDER BY aa.item_name ASC`,
      [String(userId)]
    );

    return legacyRoleNamesFromAssignments(rows);
  }

  private async getUserOrganizations(userId: number): Promise<LegacyOrganization[]> {
    if (!(await this.tableExists("organization")) || !(await this.tableExists("user_organization"))) {
      return [];
    }

    const rows = await this.query<RowDataPacket[]>(
      `SELECT o.id, o.name, o.title, o.created_at AS createdAt, o.updated_at AS updatedAt
         FROM organization o
   INNER JOIN user_organization uo ON uo.organization_id = o.id
        WHERE uo.user_id = ?
        ORDER BY o.title ASC, o.id ASC`,
      [userId]
    );

    return rows.map(normalizeOrganization);
  }

  private async tableExists(tableName: string): Promise<boolean> {
    if (!this.pool) {
      return false;
    }

    const rows = await this.query<RowDataPacket[]>("SHOW TABLES LIKE ?", [tableName]);
    return rows.length > 0;
  }

  private async query<T extends RowDataPacket[]>(sql: string, params: unknown[] = []): Promise<T> {
    assertReadonlySql(sql);
    if (!this.pool) {
      return [] as unknown as T;
    }

    const [rows] = await this.pool.query<T>(sql, params);
    return rows;
  }
}

export function legacyRoleNamesFromAssignments(rows: Array<{ role: unknown; type: unknown }>): string[] {
  return rows
    .filter((row) => Number(row.type) === 1)
    .map((row) => String(row.role).trim())
    .filter(Boolean);
}

function normalizeUser(user: RowDataPacket, roles: string[], organizations: LegacyOrganization[]): LegacyUserReadModel {
  return {
    id: Number(user.id),
    username: user.username ?? null,
    email: user.email ?? null,
    status: Number(user.status),
    nickname: user.nickname ?? null,
    emailVerifiedAt: numberOrNull(user.emailVerifiedAt),
    createdAt: numberOrNull(user.createdAt),
    updatedAt: numberOrNull(user.updatedAt),
    userInfo: parseJsonMaybe(user.userInfo),
    roles,
    organizations,
    source: "legacy"
  };
}

function normalizeOrganization(row: RowDataPacket): LegacyOrganization {
  return {
    id: Number(row.id),
    name: String(row.name),
    title: String(row.title),
    createdAt: numberOrNull(row.createdAt),
    updatedAt: numberOrNull(row.updatedAt)
  };
}

function positiveSafeInteger(value: unknown, label: string): number {
  const parsed = Number(value);
  if (!Number.isSafeInteger(parsed) || parsed <= 0) throw new Error(`${label} is invalid.`);
  return parsed;
}

function numberOrNull(value: unknown): number | null {
  if (value === null || value === undefined || value === "") {
    return null;
  }

  const parsed = Number(value);
  return Number.isFinite(parsed) ? parsed : null;
}

function parseJsonMaybe(value: unknown): unknown {
  if (typeof value !== "string") {
    return value ?? null;
  }

  try {
    return JSON.parse(value);
  } catch {
    return value;
  }
}
