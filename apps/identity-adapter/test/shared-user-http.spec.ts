import "reflect-metadata";
import { type INestApplication } from "@nestjs/common";
import { Test } from "@nestjs/testing";
import mysql from "mysql2/promise";
import request from "supertest";
import { listenTestApp } from "./listen-test-app.js";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { AppModule } from "../src/app.module.js";
import { AccountLifecycleOperationRepository } from "../src/account-lifecycle-operation.repository.js";
import { IdentitySessionRepository } from "../src/identity-session.repository.js";
import { LegacySessionRevocationService } from "../src/legacy-session-revocation.service.js";
import { JwtIssuerService } from "../src/jwt-issuer.service.js";
import { RedisClient } from "../src/invitation-redis.reader.js";
import { SharedUserService } from "../src/shared-user.service.js";
import * as commands from "../src/shared-user-commands.js";

const path = "/internal/shared-user/execute";
const secret = "test-service-only";
const token = "Bearer fake.test.subject";
const action = "v1/plugin-user/update-user";
const body = { id: 21, nickname: "public", password: "Only-for-Unit99" };
const key = "test-901";
const envelope = { body, action, params: {} };
const internal = { "x-identity-internal-token": secret, authorization: token, "idempotency-key": key };
const conn = {
  query: vi.fn(), beginTransaction: vi.fn(), commit: vi.fn(), rollback: vi.fn(), release: vi.fn(), destroy: vi.fn()
};
const pool = { getConnection: vi.fn(async () => conn), end: vi.fn() };
const ledger = {
  isConfigured: () => true, reserveShared: vi.fn(), finishShared: vi.fn(), pendingRevocations: vi.fn(), stageRevocations: vi.fn()
};
const current = { isConfigured: () => true, revokeUserSessions: vi.fn() };
const legacy = { isConfigured: () => true, revokeUserSessions: vi.fn() };
const jwt = { verifyAccessToken: vi.fn((value: string) => {
  if (value !== token.slice(7)) throw new Error("invalid");
  return { uid: 7, roles: ["root"] };
}) };
let app: INestApplication;
async function start(phase: "accounts" | "access" | "off" = "access") {
  vi.stubEnv("IDENTITY_SHARED_WRITE_PHASE", phase);
  const module = await Test.createTestingModule({ imports: [AppModule] })
    .overrideProvider(JwtIssuerService).useValue(jwt)
    .overrideProvider(AccountLifecycleOperationRepository).useValue(ledger)
    .overrideProvider(IdentitySessionRepository).useValue(current)
    .overrideProvider(LegacySessionRevocationService).useValue(legacy)
    .compile();
  app = module.createNestApplication();
  await listenTestApp(app);
  return request(app.getHttpServer());
}

describe("shared user ingress", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.stubEnv("IDENTITY_IAM_INTERNAL_API_TOKEN", secret);
    vi.stubEnv("IDENTITY_INVITATION_REDIS_URL", "redis://127.0.0.1:6379/1");
    vi.spyOn(RedisClient.prototype, "connect").mockResolvedValue(undefined);
    vi.spyOn(RedisClient.prototype, "command").mockResolvedValue(null);
    vi.stubEnv("LEGACY_WRITE_DB_HOST", "127.0.0.1");
    vi.stubEnv("LEGACY_WRITE_DB_USER", "test");
    vi.stubEnv("IDENTITY_ACCOUNT_LIFECYCLE_ENABLED", "true");
    vi.stubEnv("IDENTITY_ACCOUNT_LIFECYCLE_MODE", "legacy-proxy");
    vi.stubEnv("IDENTITY_ACCOUNT_REGISTER_ENABLED", "true");
    vi.stubEnv("IDENTITY_ACCOUNT_PASSWORD_ENABLED", "true");
    vi.stubEnv("IDENTITY_ACCOUNT_INVITATION_ENABLED", "false");
    vi.spyOn(mysql, "createPool").mockReturnValue(pool as never);
    ledger.reserveShared.mockResolvedValue("reserved");
    ledger.finishShared.mockResolvedValue(undefined);
    legacy.revokeUserSessions.mockResolvedValue({ attempted: true, ok: true, revoked: 0 });
    vi.spyOn(commands, "executeSharedCommand").mockResolvedValue({ status: 200, body: { code: 0 } });
  });
  afterEach(async () => {
    await app?.close();
    vi.unstubAllEnvs();
    vi.restoreAllMocks();
  });

  it("keeps new commands unavailable by default", async () => {
    const api = await start("off");
    await api.post(path).set(internal).send(envelope).expect(404);
    expect(ledger.reserveShared).not.toHaveBeenCalled();
  });

  it.each(["off", "accounts", "access"] as const)("owns only the intended writes during %s", async phase => {
    await start(phase);
    const service = app.get(SharedUserService);
    const accounts = [
      "auth/touch", "user/update", "plugin-campus/password", "person/update", "person/delete",
      "plugin-user/create-user", "plugin-user/batch-create-users", "plugin-user/update-user",
      "plugin-user/delete-user", "plugin-user/create-invitation", "plugin-user/delete-invitation"
    ];
    const access = [
      "person/auth", "plugin-user/change-role", "organization/create", "organization/update",
      "organization/bind-user", "organization/unbind-user"
    ];
    for (const route of accounts) expect(service.owns("v1/" + route), route).toBe(phase !== "off");
    for (const route of access) expect(service.owns("v1/" + route), route).toBe(phase === "access");
    for (const route of ["v1/person/create", "v1/organization/delete", "v1/plugin-user/register", "constructor"]) {
      expect(service.owns(route), route).toBe(false);
    }
  });

  it("requires service authentication as well as the user's token and a resolved action", async () => {
    const api = await start("accounts");
    await api.post(path).set("Authorization", token).send(envelope).expect(401);
    await api.post(path).set(internal).set("Authorization", "Bearer invalid").send(envelope).expect(401);
    await api.post(path).set(internal).set("X-Identity-Shared-Phase", "access").send(envelope).expect(503);
    await api.post(path).set(internal).send({ ...envelope, action: "v1/plugin-user/change-role" }).expect(404);
    await api.post(path).set(internal).send({ ...envelope, action: "v1/person/create" }).expect(404);
    await api.post(path).set(internal).send({ action: "v1/auth/touch", body: { id: 9 } }).expect(400);
    await api.post("/v1/plugin-user/update-user").set("X-Identity-Internal-Token", secret).send(body).expect(401);
    expect(commands.executeSharedCommand).not.toHaveBeenCalled();
    expect(ledger.reserveShared).not.toHaveBeenCalled();
  });

  it("rejects revoked user tokens before dispatching internal, direct and plugin requests", async () => {
    const api = await start();
    vi.mocked(RedisClient.prototype.command).mockResolvedValue("1");
    await api.post(path).set(internal).send(envelope).expect(401);
    await api.post("/" + action).set(internal).send(body).expect(401);
    await api.get("/v1/email/status").set(internal).expect(401);
    await api.post("/v1/password/change").set(internal).send({}).expect(401);
    await api.post("/internal/iam/plugin/verify-token").send({ token: token.slice(7) }).expect(401);
    expect(RedisClient.prototype.command).toHaveBeenCalledTimes(5);
    expect(ledger.reserveShared).not.toHaveBeenCalled();
    expect(commands.executeSharedCommand).not.toHaveBeenCalled();
  });

  it("uses the same reservation across both entrances and never stores the input", async () => {
    const api = await start();
    ledger.reserveShared.mockResolvedValueOnce("reserved").mockResolvedValueOnce("completed");
    await api.post("/" + action).set(internal).send(body).expect("X-Identity-Shared-Write", "access").expect(200, { code: 0 });
    const repeated = await api.post(path).set(internal).send({ ...envelope, body: {
      password: body.password, nickname: body.nickname, id: body.id
    } }).expect(409);
    expect(repeated.body.code).toBe("ALREADY_APPLIED");
    expect(ledger.reserveShared.mock.calls[0]).toEqual(ledger.reserveShared.mock.calls[1]);
    expect(JSON.stringify(ledger.reserveShared.mock.calls)).not.toContain(body.password);
    expect(commands.executeSharedCommand).toHaveBeenCalledWith(conn, { ...envelope, actorId: 7, device: false });
    expect(conn.commit).toHaveBeenCalledTimes(1);
    expect(conn.release).toHaveBeenCalledTimes(1);
  });

  it("rejects unrelated actions and permissions at the read boundary", async () => {
    const api = await start();
    const url = "/internal/shared-user/authorize";
    const item = { action: "v1/plugin-user/users", permission: "user-management.list-users" };
    const auth = vi.spyOn(commands, "authorizeSharedPermission").mockResolvedValue(false);
    await api.post(url).set(internal).send({ ...item, permission: "organization.list" }).expect(404);
    await api.post(url).set(internal).send({ ...item, actorId: 1 }).expect(200, { allowed: false });
    expect(auth).toHaveBeenCalledWith(conn, 7, item.action, item.permission);
  });

  it.each(["create", "delete"])("dispatches authorized invitation %s writes to the correct Redis command", async operation => {
    const api = await start("accounts");
    const action = "v1/plugin-user/" + operation + "-invitation";
    const queryRows = ["/*", "user-management.manage-invitations"].map(name => ({ name, item_name: name }));
    conn.query.mockResolvedValueOnce(undefined).mockResolvedValueOnce([[{ id: 7, status: 10 }]]).mockResolvedValueOnce([queryRows]);
    vi.mocked(RedisClient.prototype.command).mockImplementation(async op => op === "DEL" || op === "EVAL" ? 1 : null);
    await api.post(path).set(internal).send({ action, body: { quota: 1, code: "test" } }).expect(200);
    expect(conn.query).toHaveBeenCalledWith("SET TRANSACTION ISOLATION LEVEL READ COMMITTED");
    expect(vi.mocked(RedisClient.prototype.command).mock.calls.at(-1)?.[0]).toBe(operation === "create" ? "EVAL" : "DEL");
    expect(commands.executeSharedCommand).not.toHaveBeenCalled();
    expect(conn.commit).toHaveBeenCalledTimes(1);
  });

  it.each(["v1/person/delete", "v1/plugin-user/delete-user"])("%s protects reference ranges until rollback", async action => {
    const api = await start("accounts");
    vi.mocked(commands.executeSharedCommand).mockResolvedValueOnce({ status: 409, body: { code: 4091 } });
    await api.post(path).set(internal).send({ action, body: { id: 21 }, params: { id: "21" } }).expect(409);
    expect(conn.query).toHaveBeenCalledWith("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ");
    expect(conn.query).toHaveBeenCalledBefore(conn.beginTransaction);
    expect(conn.rollback).toHaveBeenCalledOnce();
    expect(ledger.stageRevocations).not.toHaveBeenCalled();
    expect(ledger.finishShared).toHaveBeenCalledWith(expect.any(String), "rejected");
  });

  it("discards an uncertain rollback on denial and leaves the reservation unresolved", async () => {
    const api = await start();
    vi.mocked(commands.executeSharedCommand).mockResolvedValueOnce({ status: 403, body: { code: 2003 } });
    conn.rollback.mockRejectedValueOnce(new Error("lost rollback acknowledgement"));
    await api.post(path).set(internal).send(envelope).expect(503);
    expect(conn.query).toHaveBeenCalledWith("SET TRANSACTION ISOLATION LEVEL READ COMMITTED");
    expect(commands.executeSharedCommand).toHaveBeenCalledOnce();
    expect(ledger.finishShared).not.toHaveBeenCalled();
    expect(conn.rollback).toHaveBeenCalledOnce();
    expect(conn.destroy).toHaveBeenCalledOnce();
    expect(conn.release).not.toHaveBeenCalled();
  });

  it("rolls back denied commands and leaves an uncertain commit pending", async () => {
    const api = await start();
    vi.mocked(commands.executeSharedCommand).mockResolvedValueOnce({ status: 403, body: { code: 2003 } });
    await api.post(path).set(internal).send(envelope).expect(403, { code: 2003 });
    expect(conn.rollback).toHaveBeenCalledTimes(1);
    expect(ledger.finishShared).toHaveBeenCalledWith(expect.any(String), "rejected");
    conn.commit.mockRejectedValueOnce(new Error("lost acknowledgement"));
    await api.post(path).set(internal).set("Idempotency-Key", "second").send(envelope).expect(503);
    ledger.reserveShared.mockResolvedValueOnce("pending");
    await api.post(path).set(internal).set("Idempotency-Key", "second").send(envelope).expect(409);
    expect(ledger.finishShared).toHaveBeenCalledTimes(1);
    expect(commands.executeSharedCommand).toHaveBeenCalledTimes(2);
  });

  it("only repeats revocation when the legacy session service fails after commit", async () => {
    const api = await start();
    vi.mocked(commands.executeSharedCommand).mockResolvedValueOnce({ status: 200, body: { code: 0 }, revokeUserIds: [21] });
    legacy.revokeUserSessions.mockResolvedValueOnce({ attempted: true, ok: false });
    const res = await api.post(path).set(internal).send(envelope).expect(503);
    expect(res.body.code).toBe("SESSION_REVOCATION_PENDING");
    expect(ledger.finishShared).toHaveBeenCalledWith(expect.any(String), "revoke_pending", [21]);
    ledger.reserveShared.mockResolvedValueOnce("revoke_pending");
    ledger.pendingRevocations.mockResolvedValueOnce([21]);
    await api.post(path).set(internal).send(envelope).expect(409);
    expect(current.revokeUserSessions).toHaveBeenCalledTimes(2);
    expect(legacy.revokeUserSessions).toHaveBeenCalledTimes(2);
    expect(commands.executeSharedCommand).toHaveBeenCalledTimes(1);
    expect(ledger.finishShared).toHaveBeenLastCalledWith(expect.any(String), "completed");
  });

  it("persists recovery targets before commit and still revokes sessions if the ledger goes offline", async () => {
    const api = await start();
    vi.mocked(commands.executeSharedCommand).mockResolvedValue({ status: 200, body: { code: 0 }, revokeUserIds: [21] });
    ledger.stageRevocations.mockRejectedValueOnce(new Error("no durable intent"));
    await api.post(path).set(internal).send(envelope).expect(503);
    expect(conn.commit).not.toHaveBeenCalled();
    expect(current.revokeUserSessions).not.toHaveBeenCalled();
    ledger.finishShared.mockRejectedValue(new Error("lost ledger"));
    await api.post(path).set(internal).set("Idempotency-Key", "new-key").send(envelope).expect(503);
    expect(conn.commit).toHaveBeenCalledTimes(1);
    expect(ledger.stageRevocations.mock.invocationCallOrder[1]).toBeLessThan(conn.commit.mock.invocationCallOrder[0]);
    expect(current.revokeUserSessions).toHaveBeenCalledWith(21);
    expect(legacy.revokeUserSessions).toHaveBeenCalledWith(21, "password.change");
  });

  it("never reopens blocked registration or proxies shared credentials back to the main API", async () => {
    const api = await start();
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockRejectedValue(new Error("unexpected network"));
    for (const route of ["auth/register", "wechat/register", "plugin-user/register", "plugin-user/register-send-code"]) {
      await api.post("/v1/" + route).send({}).expect(403, {
        code: "FEATURE_DISABLED", feature: "web-registration", message: "请通过微信小程序完成注册"
      });
    }
    await api.get("/v1/plugin-user/check-invitation").expect(403);
    await api.post("/v1/plugin-user/create-invitation").send({}).expect(404);
    await api.post("/v1/password/change").set("Authorization", token).send({}).expect(503);
    expect(fetchSpy).not.toHaveBeenCalled();
  });
});
