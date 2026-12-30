import mysql, { type PoolConnection } from "mysql2/promise";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AccountRegistrationRepository } from "../src/account-registration.repository.js";
import { LegacyIdentityReader } from "../src/legacy-identity.reader.js";
import { executeSharedCommand } from "../src/shared-user-commands.js";

vi.mock("../src/legacy-password.js", () => ({ hashLegacyPassword: async () => "stubbed" }));

afterEach(() => {
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
});

function fixture(phase: string, conflict?: string) {
  vi.stubEnv("IDENTITY_SHARED_WRITE_PHASE", phase);
  for (const prefix of ["LEGACY_DB", "LEGACY_WRITE_DB"]) {
    vi.stubEnv(prefix + "_HOST", "127.0.0.1");
    vi.stubEnv(prefix + "_USER", "unit");
  }
  const conn = {
    query: vi.fn(async (sql: string, _values: unknown[]) => [conflict && sql.includes("FROM " + conflict + " ") ? [{}] : []]),
    execute: vi.fn(async (sql: string) => {
      if (sql.includes("FROM wechat")) return [[{ id: 1, userId: null }]];
      if (sql.includes("FROM user")) return [[]];
      return [{ insertId: 17, affectedRows: 1 }];
    }),
    beginTransaction: vi.fn(), rollback: vi.fn(), commit: vi.fn(), release: vi.fn()
  };
  vi.spyOn(mysql, "createPool").mockReturnValue({
    getConnection: async () => conn, query: conn.query, end: vi.fn()
  } as never);
  return conn;
}

const input = { username: "new-account", password: "New-Test-100!" };

describe("historical account rows", () => {
  it.each(["accounts", "access", "off"])("selects the lowest profile id only in shared mode (%s)", async phase => {
    const conn = fixture(phase);
    const reader = new LegacyIdentityReader();
    await reader.getUserById(17);
    const sql = conn.query.mock.calls.find(([text]) => text.includes("user_info ui"))?.[0] ?? "";
    expect(sql).toContain("user_info ui");
    expect(/ORDER BY ui\.id ASC\s+LIMIT 1/.test(sql)).toBe(phase !== "off");
    await reader.onModuleDestroy();
  });

  it("uses the same locked profile id for the edit and its readback", async () => {
    const query = vi.fn(async (sql: string, _params: unknown[]) => {
      if (sql.startsWith("SELECT id,username")) return [[{ id: 17, username: "caller", nickname: null, status: 10 }]];
      if (sql.startsWith("SELECT id FROM user_info")) return [[{ id: 41 }]];
      if (sql.startsWith("SELECT info,avatar_id")) return [[{ info: { updated: true } }]];
      return [[]];
    });
    const result = await executeSharedCommand({ query } as unknown as PoolConnection, {
      action: "v1/user/update", actorId: 17, body: { info: { updated: true } }, device: false, params: {}
    });
    expect(result.status).toBe(200);
    const profileQueries = query.mock.calls.filter(([sql]) => sql.includes("user_info"));
    expect(profileQueries).toEqual([
      [expect.stringContaining("ORDER BY id ASC LIMIT 1 FOR UPDATE"), [17]],
      [expect.stringContaining("UPDATE user_info SET ? WHERE id=?"), [expect.any(Object), 41]],
      [expect.stringContaining("FROM user_info WHERE id=? FOR UPDATE"), [41]]
    ]);
  });

  it.each(["auth_assignment", "user_organization", "user_info"])("blocks a registration that would inherit %s", async table => {
    const conn = fixture("accounts", table);
    const registration = new AccountRegistrationRepository();
    await expect(registration.register(input)).rejects.toMatchObject({
      status: 409, body: { code: "REGISTRATION_ACCOUNT_CONFLICT" }
    });
    expect(conn.query).toHaveBeenCalledWith(expect.stringContaining("FROM " + table + " WHERE user_id=? LIMIT 1 FOR UPDATE"),
      [table === "auth_assignment" ? "17" : 17]);
    expect(conn.execute.mock.calls.some(([sql]) => sql.includes("INTO user_info") || sql.includes("INTO auth_assignment"))).toBe(false);
    expect(conn.rollback).toHaveBeenCalledOnce();
    expect(conn.commit).not.toHaveBeenCalled();
    await registration.onModuleDestroy();
  });

  it("never links a WeChat record to a rejected account", async () => {
    const conn = fixture("access", "auth_assignment");
    const registration = new AccountRegistrationRepository();
    await expect(registration.registerWechat({ ...input, wechatToken: "unit" })).rejects.toMatchObject({ status: 409 });
    expect(conn.execute.mock.calls.some(([sql]) => sql.includes("UPDATE wechat"))).toBe(false);
    expect(conn.rollback).toHaveBeenCalledOnce();
    await registration.onModuleDestroy();
  });

  it.each(["off", "access"])("keeps normal registration working and adds checks only in shared mode (%s)", async phase => {
    const conn = fixture(phase);
    const registration = new AccountRegistrationRepository();
    await expect(registration.register(input)).resolves.toMatchObject({ id: 17, roles: ["user"] });
    expect(conn.query).toHaveBeenCalledTimes(phase === "off" ? 0 : 3);
    expect(conn.commit).toHaveBeenCalledOnce();
    await registration.onModuleDestroy();
  });
});
