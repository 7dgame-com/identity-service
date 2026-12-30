import { describe, expect, it } from "vitest";
import { LegacyIdentityReader } from "../src/legacy-identity.reader.js";
import { managedUserPool } from "./managed-user-pool.js";

function fixture(ids: number[], options: { organizations?: boolean; phase?: string; fail?: boolean; missing?: number } = {}) {
  const calls: string[] = [];
  const pool = {
    async query(sql: string, values: unknown[]) {
      calls.push(sql.replace(/\s+/g, " ").trim());
      if (sql.startsWith("SHOW TABLES")) return [options.organizations === false ? [] : [{}]];
      if (sql.includes("COUNT(*)")) return [[{ total: ids.length }]];
      if (/^SELECT (?:u\.)?id\s+FROM user\b/.test(sql)) return [ids.map(id => ({ id }))];
      if (sql.includes("SELECT user_id AS userId")) return [ids.map(id => ({ userId: id }))];
      const keys = values[0] as number[];
      expect(Array.isArray(keys)).toBe(true);
      expect(keys.length).toBeLessThanOrEqual(100);
      if (sql.includes("FROM user u")) {
        return [keys.slice().reverse().filter(id => id !== options.missing).map(id => ({
          id, status: "10", username: "person" + id, nickname: null, email: null,
          createdAt: "123", updatedAt: null, userInfo: id === 1 ? '{"first":1}' : null
        }))];
      }
      if (sql.includes("auth_assignment")) {
        expect(keys.every(id => typeof id === "number")).toBe(true);
        expect(sql).toContain("aa.user_id = CAST(u.id AS CHAR CHARACTER SET ascii)");
        expect(sql).toMatch(/ai\.type\s*=\s*1/);
        return [[{ userId: 1, role: " manager ", type: 1 }, { userId: "1", role: "user", type: 1 },
          { userId: "1", role: "permission", type: 2 }]];
      }
      if (options.fail) throw new Error("fixture membership failure");
      expect(sql).toMatch(/ORDER BY uo\.user_id,\s*o\.title,\s*o\.id/);
      return [[{ userId: 2, id: 8, name: "test", title: "A", createdAt: 123, updatedAt: null }]];
    }
  };
  const snapshot = managedUserPool(pool.query);
  const reader = Object.assign(Object.create(LegacyIdentityReader.prototype), {
    pool: snapshot.pool, config: { sharedWritePhase: options.phase ?? "access" }
  }) as LegacyIdentityReader;
  return { reader, calls, ...snapshot };
}

describe("legacy profile reconciliation reads", () => {
  it.each(["off", "accounts", "access"])("reads only profile fields and restores ID order in %s mode", async phase => {
    const { reader, calls } = fixture([2, 7, 1], { phase, missing: 7 });
    expect(await reader.listProfiles({ ids: [2, 7, 1] })).toEqual([
      { id: 2, username: "person2", status: 10, nickname: null, userInfo: null },
      { id: 1, username: "person1", status: 10, nickname: null, userInfo: { first: 1 } }
    ]);
    expect(calls).toHaveLength(1);
    expect(calls[0]).toContain("u.id IN (?)");
    expect(calls[0]).not.toMatch(/auth_|organization|email|password/);
    expect(calls[0].includes("ORDER BY ui.id ASC LIMIT 1")).toBe(phase !== "off");
  });

  it("uses one cursor query, preserving missing and non-JSON profile values", async () => {
    const calls: unknown[][] = [];
    const pool = {
      async query(sql: string, values: unknown[]) {
        expect(sql.replace(/\s+/g, " ")).toContain("WHERE u.id > ? ORDER BY u.id ASC LIMIT ?");
        calls.push(values);
        return [[{ id: "4", status: 0, userInfo: "old text" }, { id: 5, status: "10", userInfo: "[1]" }]];
      }
    };
    const reader = Object.assign(Object.create(LegacyIdentityReader.prototype), {
      pool, config: { sharedWritePhase: "access" }
    }) as LegacyIdentityReader;
    expect(await reader.listProfiles({ ids: [] })).toEqual([]);
    expect(await reader.listProfiles({ afterId: 3, limit: 500 })).toEqual([
      { id: 4, status: 0, userInfo: "old text", username: null, nickname: null },
      { id: 5, status: 10, userInfo: [1], username: null, nickname: null }
    ]);
    expect(calls).toEqual([[3, 500]]);
  });
});

describe("legacy user list batch reads", () => {
  it.each(["detail", "cursor", "organization"])("reads %s and its relations on one connection", async kind => {
    const { reader, events, pool, calls } = fixture([1, 2]);
    const rows = kind === "detail" ? [await reader.getUserById(1)] : kind === "cursor"
      ? await reader.listUsers({ afterId: 0, limit: 20 }) : await reader.listUsersByOrganization(8);
    expect(rows[0]).toMatchObject({ id: 1, userInfo: { first: 1 }, roles: ["manager", "user"] });
    expect(pool.query).not.toHaveBeenCalled();
    expect(pool.getConnection).toHaveBeenCalledTimes(1);
    expect(events).toEqual([
      "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ", "START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY",
      ...calls.map(() => "read"), "commit", "release"
    ]);
  });

  it("returns a missing user without asking for roles or optional organization tables", async () => {
    const { reader, calls, events } = fixture([7], { missing: 7 });
    await expect(reader.getUserById(7)).resolves.toBeNull();
    expect(calls).toHaveLength(1);
    expect(events.slice(-2)).toEqual(["commit", "release"]);
  });

  it("rolls back a failed detail and releases the connection", async () => {
    const { reader, events } = fixture([1], { fail: true });
    await expect(reader.getUserById(1)).rejects.toThrow("fixture membership failure");
    expect(events.slice(-2)).toEqual(["rollback", "release"]);
  });

  it("rolls the managed page back if a relation read fails", async () => {
    const { reader, events, pool } = fixture([1, 2], { fail: true });
    await expect(reader.listManagedUsers({ page: 1, pageSize: 20 })).rejects.toThrow("fixture membership failure");
    expect(pool.query).not.toHaveBeenCalled();
    expect(events.slice(-2)).toEqual(["rollback", "release"]);
  });

  it.each([1, 20, 100])("keeps the requested order and association boundaries for a %i-user page", async size => {
    const ids = Array.from({ length: size }, (_, i) => size - i);
    const { reader, calls } = fixture(ids);
    const result = await reader.listManagedUsers({ page: 1, pageSize: size });
    expect(calls.length).toBeLessThanOrEqual(7);
    expect(result.users.map(user => user.id)).toEqual(ids);
    expect(result.users.at(-1)).toEqual({
      id: 1, username: "person1", email: null, nickname: null, status: 10, createdAt: 123, updatedAt: null,
      emailVerifiedAt: null, userInfo: { first: 1 }, roles: ["manager", "user"], organizations: [], source: "legacy"
    });
    if (size > 1) expect(result.users.at(-2)).toMatchObject({
      id: 2, roles: [], organizations: [{ id: 8, name: "test", title: "A", createdAt: 123, updatedAt: null }]
    });
    expect(calls.some(sql => sql.includes("ORDER BY ui.id ASC LIMIT 1"))).toBe(true);
  });

  it("keeps missing organization tables optional, skips deleted rows and preserves legacy profile selection", async () => {
    const { reader, calls } = fixture([2, 1, 7], { phase: "off", organizations: false, missing: 7 });
    const result = await reader.listUsersByOrganization(99);
    expect(result).toEqual([]);
    const fallback = fixture([2, 1, 7], { phase: "off", organizations: false, missing: 7 });
    const users = await fallback.reader.listUsers({ afterId: 0, limit: 20 });
    expect(users.map(user => user.id)).toEqual([2, 1]);
    expect(users.every(user => !user.organizations.length)).toBe(true);
    expect(fallback.calls.some(sql => sql.includes("ORDER BY ui.id"))).toBe(false);
    expect(calls).toHaveLength(1);
  });

  it("bounds larger cursor and organization lists and propagates query failures", async () => {
    const ids = Array.from({ length: 205 }, (_, i) => i + 1);
    const { reader, calls } = fixture(ids);
    const rows = await reader.listUsers({ afterId: 0, limit: 5000 });
    expect(rows.map(user => user.id)).toEqual(ids);
    expect(calls.length).toBeLessThanOrEqual(12);
    const org = fixture(ids);
    expect((await org.reader.listUsersByOrganization(42)).map(user => user.id)).toEqual(ids);
    expect(org.calls.length).toBeLessThanOrEqual(13);
    await expect(fixture([2, 1], { fail: true }).reader.listUsers({ afterId: 0, limit: 2 }))
      .rejects.toThrow("fixture membership failure");
  });
});
