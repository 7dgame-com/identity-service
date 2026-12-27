import {
  BadRequestException, ConflictException, HttpException, Inject, Injectable, NotFoundException,
  OnModuleDestroy, ServiceUnavailableException, UnauthorizedException
} from "@nestjs/common";
import { createHash, createHmac, randomUUID, timingSafeEqual } from "node:crypto";
import mysql, { type Pool, type PoolConnection } from "mysql2/promise";
import { AccountLifecycleOperationRepository } from "./account-lifecycle-operation.repository.js";
import { loadConfig } from "./config.js";
import { mysqlServerKey } from "./mysql-server-key.js";
import { IdentitySessionRepository } from "./identity-session.repository.js";
import { JwtIssuerService } from "./jwt-issuer.service.js";
import { LegacySessionRevocationService } from "./legacy-session-revocation.service.js";
import { finishRevocation } from "./shared-session-revocation.js";
import { authorizeSharedPermission, executeSharedCommand } from "./shared-user-commands.js";
import { sharedInvitation } from "./shared-user-invitations.js";

const invitations = new Set(["v1/plugin-user/create-invitation", "v1/plugin-user/delete-invitation"]);
const accounts = new Set([
  "v1/user/update", "v1/person/update", "v1/person/delete", "v1/plugin-campus/password",
  "v1/plugin-user/create-user", "v1/plugin-user/batch-create-users", "v1/plugin-user/update-user",
  "v1/plugin-user/delete-user", "v1/auth/touch", ...invitations
]);
const access = new Set([
  "v1/plugin-user/change-role", "v1/person/auth", "v1/organization/create",
  "v1/organization/update", "v1/organization/bind-user", "v1/organization/unbind-user"
]);
const readPermissions = new Map([
  ["v1/plugin-user/users", ["user-management.list-users", "user-management.view-user"]],
  ["v1/plugin-user/invitations", ["user-management.manage-invitations"]],
  ["v1/plugin-user/invitation-records", ["user-management.manage-invitations"]],
  ["v1/organization/list", ["organization.list"]]
]);
type Dict = Record<string, unknown>;
export type SharedRequest = { headers: Record<string, string | string[] | undefined>; body?: unknown };
export type SharedResponse = { status(code: number): unknown; setHeader(key: string, value: string): unknown };
function object(value: unknown): value is Dict {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}
function canonical(value: unknown): string {
  if (Array.isArray(value)) return "[" + value.map(canonical).join(",") + "]";
  if (object(value)) return "{" + Object.keys(value).sort().map(k => JSON.stringify(k) + ":" + canonical(value[k])).join(",") + "}";
  return JSON.stringify(value);
}
function unavailable() {
  return new ServiceUnavailableException({ code: "SHARED_WRITE_UNAVAILABLE", message: "服务暂不可用，请核对操作结果后再试" });
}

@Injectable()
export class SharedUserService implements OnModuleDestroy {
  private readonly config = loadConfig();
  readonly phase = this.config.sharedWritePhase;
  private pool?: Pool;

  constructor(
    @Inject(JwtIssuerService) private readonly jwt: JwtIssuerService,
    @Inject(AccountLifecycleOperationRepository) private readonly operations: AccountLifecycleOperationRepository,
    @Inject(IdentitySessionRepository) private readonly sessions: IdentitySessionRepository,
    @Inject(LegacySessionRevocationService) private readonly legacy: LegacySessionRevocationService
  ) {}

  async onModuleDestroy() { await this.pool?.end(); }

  owns(action: string) {
    return this.phase !== "off" && (accounts.has(action) || (this.phase === "access" && access.has(action)));
  }

  private async transaction<T extends { status: number }>(run: (conn: PoolConnection) => Promise<T>) {
    const db = this.config.legacyWriteDb;
    if (this.phase === "off" || !db.host || !db.user || db.name !== this.config.legacyDb.name) throw unavailable();
    this.pool ??= mysql.createPool({
      ...mysqlServerKey("LEGACY_WRITE_DB"),
      host: db.host, port: db.port, user: db.user, password: db.password,
      database: db.name, connectionLimit: 8, queueLimit: 32, connectTimeout: 3000
    });
    const conn = await this.pool.getConnection();
    try {
      await conn.query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED");
      await conn.beginTransaction();
      const result = await run(conn);
      if (result.status >= 200 && result.status < 300) await conn.commit();
      else await conn.rollback();
      return result;
    } catch (e) {
      try { await conn.rollback(); } catch { conn.destroy(); }
      throw e;
    } finally {
      conn.release();
    }
  }

  async authorize(actorId: number, action: string, permission: string) {
    if (this.phase !== "access") return false;
    try {
      const result = await this.transaction(async conn => ({
        status: 200, allowed: await authorizeSharedPermission(conn, actorId, action, permission)
      }));
      return result.allowed;
    } catch { throw unavailable(); }
  }

  private actor(request: SharedRequest) {
    const header = request.headers.authorization;
    const token = typeof header === "string" && /^Bearer\s+(\S+)$/i.exec(header)?.[1];
    if (!token || token.split(".").length !== 3) throw new UnauthorizedException();
    try {
      const claims = this.jwt.verifyAccessToken(token);
      return { actorId: claims.uid, device: claims.authMethod === "device_sn" };
    } catch { throw new UnauthorizedException(); }
  }

  private internal(request: SharedRequest) {
    if (this.phase === "off") throw new NotFoundException();
    const secret = this.config.iam.internalToken;
    if (!secret) throw unavailable();
    const token = request.headers["x-identity-internal-token"];
    if (typeof token !== "string" || Buffer.byteLength(secret) !== Buffer.byteLength(token) ||
        !timingSafeEqual(Buffer.from(secret), Buffer.from(token))) throw new UnauthorizedException();
    const phase = request.headers["x-identity-shared-phase"];
    if (phase !== undefined && phase !== this.phase) {
      throw new ServiceUnavailableException({ code: "SHARED_PHASE_MISMATCH", message: "身份服务与主站阶段不一致" });
    }
    const envelope = request.body;
    if (!object(envelope) || typeof envelope.action !== "string") throw new BadRequestException();
    return { ...envelope, action: envelope.action } as Dict & { action: string };
  }

  async checkInternal(request: SharedRequest) {
    const { action, permission } = this.internal(request);
    if (this.phase !== "access" || typeof permission !== "string" || !readPermissions.get(action)?.includes(permission)) {
      throw new NotFoundException();
    }
    const { actorId } = this.actor(request);
    return { allowed: await this.authorize(actorId, action, permission) };
  }

  async executeInternal(request: SharedRequest, response: SharedResponse) {
    const { action, body, params = {} } = this.internal(request);
    if (!this.owns(action)) throw new NotFoundException();
    if (!object(body) || !object(params) || Object.values(params).some(value => typeof value !== "string")) {
      throw new BadRequestException();
    }
    const touch = action === "v1/auth/touch";
    if (touch && (!Number.isSafeInteger(body.id) || Number(body.id) <= 0 || request.headers.authorization)) {
      throw new BadRequestException();
    }
    const actor = touch ? { actorId: Number(body.id), device: false } : this.actor(request);
    return this.run(request, response, { ...actor, action, body, params: params as Record<string, string> });
  }

  async direct(request: SharedRequest, response: SharedResponse, action: string) {
    if (!this.owns(action) || action === "v1/auth/touch" || action === "v1/plugin-campus/password") throw new NotFoundException();
    const actor = this.actor(request);
    if (!object(request.body)) throw new BadRequestException();
    return this.run(request, response, { ...actor, action, body: request.body, params: {} });
  }

  private async run(request: SharedRequest, response: SharedResponse, command: Parameters<typeof executeSharedCommand>[1]) {
    const { action, actorId, body, device } = command;
    const secret = this.config.iam.internalToken;
    if (!secret || !this.operations.isConfigured()) throw unavailable();
    const id = request.headers["idempotency-key"] ?? randomUUID();
    if (typeof id !== "string" || !/^[\x21-\x7e]{1,160}$/.test(id)) throw new BadRequestException("Invalid Idempotency-Key");
    const key = "shared-v1:" + createHash("sha256").update(actorId + ":" + id).digest("hex");
    const fingerprint = createHmac("sha256", secret).update(canonical(command)).digest("hex");
    response.setHeader("X-Identity-Shared-Write", this.phase);
    response.setHeader("Idempotency-Key", id);
    try {
      const state = await this.operations.reserveShared(key, action, fingerprint);
      if (state === "revoke_pending") {
        const ids = await this.operations.pendingRevocations(key);
        if (!ids) throw unavailable();
        await finishRevocation(this.operations, this.sessions, this.legacy, key, ids);
      }
      if (state !== "reserved") {
        const applied = state === "completed" || state === "revoke_pending";
        throw new ConflictException({
          code: applied ? "ALREADY_APPLIED" : state === "pending" ? "RESULT_PENDING" : "IDEMPOTENCY_KEY_CONFLICT",
          message: applied ? "操作已提交，请刷新核对" : "操作标识已使用，请核对原操作"
        });
      }
      const result = await this.transaction<Awaited<ReturnType<typeof executeSharedCommand>>>(async conn => {
        const outcome = invitations.has(action)
          ? await sharedInvitation(conn, this.config.invitationDiagnostics.redisUrl, action, actorId, body, device)
          : await executeSharedCommand(conn, command);
        if ("revokeUserIds" in outcome && outcome.revokeUserIds?.length) {
          if (!this.sessions.isConfigured() || !this.legacy.isConfigured()) throw unavailable();
          await this.operations.stageRevocations(key, outcome.revokeUserIds);
        }
        return outcome;
      });
      if (result.revokeUserIds?.length) {
        // Never let loss of the ledger connection skip both session stores.
        // finishRevocation also persists the final status, or leaves pending.
        await this.operations.finishShared(key, "revoke_pending", result.revokeUserIds).catch(() => undefined);
        await finishRevocation(this.operations, this.sessions, this.legacy, key, result.revokeUserIds);
      } else {
        await this.operations.finishShared(key, result.status >= 200 && result.status < 300 ? "completed" : "rejected");
      }
      response.status(result.status);
      return result.body;
    } catch (error) {
      // A lost commit acknowledgement must leave the reservation unresolved.
      if (error instanceof HttpException) throw error;
      throw unavailable();
    }
  }
}
