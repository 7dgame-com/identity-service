import "reflect-metadata";
import { Test } from "@nestjs/testing";
import mysql from "mysql2/promise";
import request from "supertest";
import { listenTestApp } from "./listen-test-app.js";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AccountLifecycleOperationInProgressError } from "../src/account-lifecycle-operation.repository.js";
import { AccountLifecycleService } from "../src/account-lifecycle.service.js";
import { AccountRegistrationRepository } from "../src/account-registration.repository.js";
import { AccountRegistrationService } from "../src/account-registration.service.js";
import { MiniDevRegistrationController } from "../src/mini-dev-registration.controller.js";

vi.mock("../src/legacy-password.js", () => ({ hashLegacyPassword: async () => "fixture-hash" }));

const secret = "fixture-internal-writer";
const dev = "bujiaban_development";
const payload = { username: "visitor", password: "Spring!9485", subjectHash: "a".repeat(64), unionHash: "b".repeat(64) };
const exact = { ...payload, unionExactHash: "c".repeat(64) };
const scan = { id: 2, user_id: null, valid_ids: 1, exact_hash: exact.unionExactHash, open_hash: "d".repeat(64) };
const token = { accessToken: "fixture-access", refreshToken: "fixture-refresh", expires: "2099-01-01" };

afterEach(() => {
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
});

function fixture(overrides: Record<string, string | undefined> = {}) {
  const settings = {
    IDENTITY_SHARED_WRITE_PHASE: "access", LEGACY_DB_NAME: dev, LEGACY_WRITE_DB_NAME: dev,
    LEGACY_WRITE_DB_HOST: "127.0.0.1", LEGACY_WRITE_DB_USER: "fixture",
    IDENTITY_IAM_INTERNAL_API_TOKEN: secret, IDENTITY_TOKEN_ISSUANCE_ENABLED: "true",
    IDENTITY_ACCOUNT_LIFECYCLE_ENABLED: "true", IDENTITY_ACCOUNT_LIFECYCLE_MODE: "native",
    IDENTITY_ACCOUNT_REGISTER_ENABLED: "true", IDENTITY_SHARED_STANDARD_REGISTER_ENABLED: "false",
    IDENTITY_SHARED_WECHAT_REGISTER_ENABLED: "false", ...overrides
  };
  for (const [key, value] of Object.entries(settings)) vi.stubEnv(key, value);
  const conn = {
    beginTransaction: vi.fn(), release: vi.fn(), destroy: vi.fn(), commit: vi.fn(), rollback: vi.fn(),
    query: vi.fn(async () => [[]]),
    execute: vi.fn(async (sql: string, _params: unknown[]): Promise<unknown[]> => {
      if (sql.includes("SELECT")) return [[]];
      return [{ insertId: 41, affectedRows: 1 }];
    })
  };
  const pool = { execute: vi.fn(async () => [[]]), getConnection: vi.fn(async () => conn), end: vi.fn() };
  vi.spyOn(mysql, "createPool").mockReturnValue(pool as never);
  const repository = new AccountRegistrationRepository();
  const operations = {
    isConfigured: () => true, findCompleted: vi.fn(), begin: vi.fn(), complete: vi.fn(), fail: vi.fn()
  };
  const issuer = { issueRegisteredUser: vi.fn(async () => ({ token: { ...token, token: "alias", tokenType: "Bearer" } })) };
  const registration = new AccountRegistrationService(repository, operations as never, issuer as never);
  return { registration, repository, issuer, operations, conn, pool };
}

describe("internal mini program development registration", () => {
  it("accepts only an authenticated POST and returns the native issuer's public token fields", async () => {
    const { registration, issuer, conn, operations } = fixture();
    const module = await Test.createTestingModule({
      controllers: [MiniDevRegistrationController],
      providers: [{ provide: AccountRegistrationService, useValue: registration }]
    }).compile();
    const app = module.createNestApplication();
    await listenTestApp(app);
    try {
      const client = request(app.getHttpServer());
      const path = "/internal/account/mini-dev-register";
      const header = "x-identity-internal-token";
      await client.get(path).expect(404);
      await client.post(path).send(payload).expect(401);
      await client.post(path).set(header, secret.slice(0, -1) + "x").send(payload).expect(401);
      await client.post(path).set(header, secret).set("x-identity-shared-phase", "accounts").send(payload).expect(503);
      expect(operations.begin).not.toHaveBeenCalled();
      const response = await client.post(path).set(header, secret).send(payload).expect(200);
      expect(response.headers["cache-control"]).toContain("no-store");
      expect(response.body).toEqual({ success: true, uid: 41, token });
      expect(conn.execute).toHaveBeenCalledWith(expect.stringContaining("FROM wechat WHERE SHA2(LOWER(TRIM(unionid)),256)"), [payload.unionHash]);
      expect(conn.execute).toHaveBeenCalledWith(expect.stringContaining("INTO auth_assignment"), ["user", "41", expect.any(Number)]);
      expect(conn.execute).toHaveBeenCalledWith(expect.stringContaining("INSERT INTO wechat_mini_dev_binding"), [41, payload.subjectHash, payload.unionHash]);
      expect(conn.commit).toHaveBeenCalledOnce();
      expect(conn.rollback).not.toHaveBeenCalled();
      expect(operations.begin).toHaveBeenCalledWith(expect.objectContaining({ operationType: "register.mini-dev" }));
      for (const value of [payload.password, payload.subjectHash, payload.unionHash]) {
        expect(JSON.stringify(operations.begin.mock.calls)).not.toContain(value);
      }
      expect(issuer.issueRegisteredUser).toHaveBeenCalledWith(expect.objectContaining({ id: 41, roles: ["user"] }), {});
      expect(conn.commit.mock.invocationCallOrder[0]).toBeLessThan(issuer.issueRegisteredUser.mock.invocationCallOrder[0]);
    } finally {
      await app.close();
    }
  });

  it.each([
    { LEGACY_DB_NAME: "bujiaban" }, { LEGACY_WRITE_DB_NAME: "bujiaban" },
    { LEGACY_WRITE_DB_NAME: "bujiaban", LEGACY_DB_NAME: "bujiaban" },
    { IDENTITY_SHARED_WRITE_PHASE: "off" }, { IDENTITY_SHARED_WRITE_PHASE: "accounts" }
  ])("rejects the wrong database or phase before any query (%o)", async overrides => {
    const { registration, pool } = fixture(overrides);
    await expect(registration.registerMiniDev(payload, secret)).rejects.toMatchObject({ status: 404 });
    expect(pool.execute).not.toHaveBeenCalled();
    expect(pool.getConnection).not.toHaveBeenCalled();
  });

  it("cannot expose the mini registration path through either public registration flow", async () => {
    const { registration, operations } = fixture();
    const lifecycle = new AccountLifecycleService(registration, {} as never, {} as never, {} as never, {} as never);
    for (const path of ["/v1/auth/register", "/v1/wechat/register"]) {
      await expect(lifecycle.proxy("register", { method: "POST", headers: {}, body: payload }, path))
        .rejects.toMatchObject({ status: 404, response: { code: "ACCOUNT_ENTRY_DISABLED" } });
    }
    await expect(registration.register("/internal/account/mini-dev-register", payload)).rejects.toMatchObject({ status: 404 });
    expect(operations.begin).not.toHaveBeenCalled();
  });

  it.each(["IDENTITY_IAM_INTERNAL_API_TOKEN", "IDENTITY_TOKEN_ISSUANCE_ENABLED"])(
    "does not start an operation when %s is unavailable", async key => {
      const { registration, operations } = fixture({ [key]: key.endsWith("_ENABLED") ? "false" : "" });
      await expect(registration.registerMiniDev(payload, secret)).rejects.toMatchObject({ status: 503 });
      expect(operations.begin).not.toHaveBeenCalled();
    });

  it("requires the provisioned table and fails closed before reserving operations", async () => {
    const { registration, pool, operations } = fixture();
    pool.execute.mockRejectedValueOnce(new Error("missing table"));
    await expect(registration.registerMiniDev(payload, secret)).rejects.toMatchObject({ status: 503 });
    expect(operations.begin).not.toHaveBeenCalled();
    expect(pool.getConnection).not.toHaveBeenCalled();
  });

  it("accepts only explicit fields and matching hash formats, and applies the existing password policy", async () => {
    const { registration, operations } = fixture();
    for (const change of [{ role: "root" }, { username: " visitor" }, { username: "" }, { username: "a\nb" },
      { password: "weak" }, { password: "Visitor!9485" }, { subjectHash: "A".repeat(64) },
      { subjectHash: "a".repeat(63) }, { unionHash: undefined }, { unionHash: "invalid" },
      { unionExactHash: null }, { unionExactHash: "C".repeat(64) }, { unionExactHash: "c".repeat(63) },
      { unionHash: null, unionExactHash: exact.unionExactHash }, { unionid: "raw" }]) {
      await expect(registration.registerMiniDev({ ...payload, ...change }, secret)).rejects.toMatchObject({ status: 400 });
    }
    expect(operations.begin).not.toHaveBeenCalled();
  });

  it("keeps the conflict response and discards a connection if registration rollback fails", async () => {
    const { registration, conn, issuer } = fixture();
    conn.execute.mockResolvedValueOnce([[{ bound: true }]]);
    conn.rollback.mockRejectedValueOnce(new Error("rollback unavailable"));
    await expect(registration.registerMiniDev(payload, secret)).rejects.toMatchObject({ status: 409 });
    expect(conn.destroy).toHaveBeenCalledOnce();
    expect(conn.release).not.toHaveBeenCalled();
    expect(issuer.issueRegisteredUser).not.toHaveBeenCalled();
  });

  it("keeps the original collision rule when the API did not attest to an unclaimed scan", async () => {
    const { registration, conn } = fixture();
    conn.execute.mockResolvedValueOnce([[]]).mockResolvedValueOnce([[scan]]);
    await expect(registration.registerMiniDev(payload, secret)).rejects.toMatchObject({ status: 409 });
    expect(conn.rollback).toHaveBeenCalledOnce();
    expect(conn.execute).toHaveBeenCalledTimes(2);
  });

  it.each([true, false])("rechecks an unclaimed scan under lock, with optional OAuth schema present=%s", async present => {
    const { registration, conn, operations } = fixture();
    const execute = conn.execute.getMockImplementation()!;
    conn.execute.mockImplementation(async (sql, params) => {
      if (sql.includes("AS exact_hash")) return [[scan]];
      if (!present && sql.includes("FROM auth_identities")) throw Object.assign(new Error(), { code: "ER_NO_SUCH_TABLE" });
      return execute(sql, params);
    });
    await expect(registration.registerMiniDev(exact, secret)).resolves.toEqual({ success: true, uid: 41, token });
    const checks = conn.execute.mock.calls.slice(1, 6);
    expect(checks.every(([sql]) => sql.endsWith("FOR UPDATE"))).toBe(true);
    expect(checks[2][0]).toBe("SELECT 1 FROM wechat_dev_owner_guard WHERE open_hash = ? LIMIT 1 FOR UPDATE");
    expect(conn.execute.mock.calls.some(([sql]) => sql.includes("FROM wx WHERE"))).toBe(false);
    expect(checks.map(([, parameters]) => parameters)).toEqual([
      [exact.unionHash], [scan.id, scan.open_hash], [scan.open_hash], [scan.open_hash], [scan.open_hash, exact.unionHash]
    ]);
    expect(conn.execute.mock.calls.some(([sql]) => /(?:UPDATE|INTO) wechat\b/.test(sql))).toBe(false);
    expect(conn.commit).toHaveBeenCalledOnce();
    for (const value of [exact.unionExactHash, scan.open_hash]) {
      expect(JSON.stringify(operations.begin.mock.calls)).not.toContain(value);
    }
  });

  it.each([
    { rows: [] }, { rows: [scan, scan] }, { rows: [{ ...scan, user_id: 7 }] },
    { rows: [{ ...scan, exact_hash: "e".repeat(64) }] }, { rows: [{ ...scan, valid_ids: 0 }] }
  ])("rejects a vanished, ambiguous, owned, changed or malformed scan %#", async ({ rows }) => {
    const { registration, conn, issuer } = fixture();
    conn.execute.mockResolvedValueOnce([[]]).mockResolvedValueOnce([rows]);
    await expect(registration.registerMiniDev(exact, secret)).rejects.toMatchObject({ status: 409 });
    expect(conn.rollback).toHaveBeenCalledOnce();
    expect(issuer.issueRegisteredUser).not.toHaveBeenCalled();
  });

  it("locks the old ownership check only while the development guard is absent", async () => {
    const { registration, conn } = fixture();
    const execute = conn.execute.getMockImplementation()!;
    conn.execute.mockImplementation(async (sql, params) => {
      if (sql.includes("AS exact_hash")) return [[scan]];
      if (sql.includes("FROM wechat_dev_owner_guard")) throw Object.assign(new Error(), { code: "ER_NO_SUCH_TABLE" });
      return execute(sql, params);
    });
    await expect(registration.registerMiniDev(exact, secret)).resolves.toEqual({ success: true, uid: 41, token });
    expect(conn.execute).toHaveBeenCalledWith(
      "SELECT 1 FROM wx WHERE user_id IS NOT NULL AND SHA2(LOWER(TRIM(wx_openid)),256) = ? LIMIT 1 FOR UPDATE", [scan.open_hash]);
    expect(conn.commit).toHaveBeenCalledOnce();
  });

  it.each([
    ["FROM wechat WHERE id", "", 409], ["FROM wx WHERE", "", 409], ["FROM user WHERE", "", 409],
    ["FROM wechat_dev_owner_guard", "", 409], ["FROM wechat_dev_owner_guard", "ER_TABLEACCESS_DENIED_ERROR", 503],
    ["FROM wechat_dev_owner_guard", "ER_BAD_FIELD_ERROR", 503], ["FROM wechat_dev_owner_guard", "ER_LOCK_WAIT_TIMEOUT", 503],
    ["FROM wx WHERE", "ER_TABLEACCESS_DENIED_ERROR", 503],
    ["FROM auth_identities", "", 409], ["FROM wx WHERE", "ER_NO_SUCH_TABLE", 503],
    ["FROM auth_identities", "ER_TABLEACCESS_DENIED_ERROR", 503], ["FROM auth_identities", "ER_BAD_FIELD_ERROR", 503]
  ] as const)("fails closed on %s lookup (error=%s)", async (target, code, status) => {
    const { registration, conn, issuer } = fixture();
    conn.execute.mockImplementation(async sql => {
      if (sql.includes("AS exact_hash")) return [[scan]];
      if (target === "FROM wx WHERE" && sql.includes("FROM wechat_dev_owner_guard")) {
        throw Object.assign(new Error(), { code: "ER_NO_SUCH_TABLE" });
      }
      if (!sql.includes(target)) return [[]];
      if (code) throw Object.assign(new Error("private"), { code });
      return [[{ id: 7 }]];
    });
    await expect(registration.registerMiniDev(exact, secret)).rejects.toMatchObject({ status });
    expect(conn.execute.mock.calls.some(([sql]) => sql.includes("FROM wx WHERE"))).toBe(target === "FROM wx WHERE");
    expect(conn.rollback).toHaveBeenCalledOnce();
    expect(conn.execute.mock.calls.some(([sql]) => sql.includes("INSERT INTO user"))).toBe(false);
    expect(issuer.issueRegisteredUser).not.toHaveBeenCalled();
  });

  it("allows a verified subject without a UnionID and does not associate an official-account row", async () => {
    const { registration, conn } = fixture();
    await registration.registerMiniDev({ ...payload, unionHash: null }, secret);
    expect(conn.execute).toHaveBeenCalledWith(expect.stringContaining("INSERT INTO wechat_mini_dev_binding"), [41, payload.subjectHash, null]);
    expect(conn.execute.mock.calls.some(([sql]) => sql.includes("FROM wechat WHERE"))).toBe(false);
  });

  it.each(["FROM wechat_mini_dev_binding", "FROM wechat WHERE", "FROM user"])("denies a conflict in %s", async target => {
    const { registration, conn, issuer } = fixture();
    conn.execute.mockImplementation(async sql => sql.includes(target) ? [[{ id: 6 }]] : [[]]);
    await expect(registration.registerMiniDev(payload, secret)).rejects.toMatchObject({ status: 409 });
    expect(conn.rollback).toHaveBeenCalledOnce();
    expect(conn.execute.mock.calls.some(([sql]) => sql.includes("INSERT INTO user"))).toBe(false);
    expect(issuer.issueRegisteredUser).not.toHaveBeenCalled();
  });

  it.each([["ER_DUP_ENTRY", 409], ["ER_NO_SUCH_TABLE", 503]] as const)(
    "rolls back the whole account if binding fails with %s", async (code, status) => {
      const { registration, conn, operations, issuer } = fixture();
      const execute = conn.execute.getMockImplementation()!;
      conn.execute.mockImplementation(async (sql, params) => {
        if (sql.includes("INSERT INTO wechat_mini_dev_binding")) throw Object.assign(new Error("private"), { code });
        return execute(sql, params);
      });
      await expect(registration.registerMiniDev(payload, secret)).rejects.toMatchObject({ status });
      expect(conn.execute.mock.calls.some(([sql]) => sql.includes("INSERT INTO user_info"))).toBe(true);
      expect(conn.rollback).toHaveBeenCalledOnce();
      expect(conn.commit).not.toHaveBeenCalled();
      expect(conn.release).toHaveBeenCalledOnce();
      expect(operations.fail).toHaveBeenCalledOnce();
      expect(operations.complete).not.toHaveBeenCalled();
      expect(issuer.issueRegisteredUser).not.toHaveBeenCalled();
    });

  it("never reissues credentials for a completed or concurrent registration", async () => {
    const { registration, pool, operations, issuer } = fixture();
    operations.findCompleted.mockResolvedValueOnce({ id: 41 });
    await expect(registration.registerMiniDev(payload, secret)).rejects.toMatchObject({ status: 409 });
    operations.begin.mockRejectedValueOnce(new AccountLifecycleOperationInProgressError("fixture"));
    await expect(registration.registerMiniDev(payload, secret)).rejects.toMatchObject({ status: 409 });
    expect(pool.getConnection).not.toHaveBeenCalled();
    expect(issuer.issueRegisteredUser).not.toHaveBeenCalled();
  });
});
