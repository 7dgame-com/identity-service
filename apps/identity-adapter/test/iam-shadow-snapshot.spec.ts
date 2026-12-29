import { describe, expect, it, vi } from "vitest";
import { IamRepository } from "../src/iam.repository.js";

const tables = [
  "identity_users", "identity_role_assignments_shadow",
  "identity_organization_memberships_shadow", "identity_subject_maps"
];

function fixture(available = tables, failOnPage = 0) {
  const calls: string[] = [];
  const pluginKeys: unknown[] = [];
  const pages: number[][] = [];
  const connection = {
    rollback: vi.fn(), release: vi.fn(), commit: vi.fn(),
    async query(sql: string, args: unknown[] = []) {
      const query = sql.trim().replace(/\s+/g, " ");
      calls.push(query);
      if (!query.startsWith("SELECT")) return [[]];
      if (query.includes("information_schema")) {
        const requested = args[0] as string[];
        return [available.filter(name => requested.includes(name)).map(name => ({ name }))];
      }
      if (query.includes("FROM identity_subject_maps")) {
        pluginKeys.push(...args);
        expect(args.length).toBeLessThanOrEqual(200);
        return [[
          { subjectId: "legacy:1", subjectType: "plugin_user", status: "active" },
          { subjectId: "legacy:2", subjectType: "plugin_user", status: "inactive" },
          { subjectId: "legacy:3", subjectType: "PLUGIN_USER", status: "active" }
        ]];
      }
      const ids = args[0] as number[];
      expect(ids.length).toBeLessThanOrEqual(100);
      if (query.includes("FROM identity_users")) {
        pages.push(ids);
        if (pages.length === failOnPage) throw new Error("failed second read");
        return [ids.filter(id => id !== 2).map(id => ({
          id: "mapped:" + id, legacyUserId: String(id), status: "active", username: "example", email: null,
          metadata: { profile: { nickname: "nickname" } }
        }))];
      }
      expect(query).toContain("status = 'shadow'");
      if (query.includes("FROM identity_role_assignments_shadow")) {
        return [ids.map(id => ({ legacyUserId: id, roleName: "role-" + id }))];
      }
      if (query.includes("FROM identity_organization_memberships_shadow")) {
        return [ids.map(id => ({ legacyUserId: String(id), organizationId: id + 100 }))];
      }
      throw new Error("unexpected read");
    }
  };
  const pool = { getConnection: vi.fn(async () => connection) };
  const repo = Object.assign(Object.create(IamRepository.prototype), { pool }) as IamRepository;
  return { repo, calls, pages, pool, pluginKeys, connection };
}

describe("Identity reconciliation snapshots", () => {
  it("reads each association once per page of unique ids in a single transaction", async () => {
    const { repo, calls, pages, pluginKeys, connection } = fixture();
    const ids = Array.from({ length: 201 }, (_, index) => index + 1);
    const state = await repo.readShadowSnapshot([...ids, 1, 2], ["user", "role", "organization", "plugin"]);
    expect(calls[1]).toContain("CONSISTENT SNAPSHOT, READ ONLY");
    expect(calls.filter(s => s.startsWith("SELECT"))).toHaveLength(13);
    expect(pages.map(page => page.length)).toEqual([100, 100, 1]);
    expect(state.users.get(1)?.id).toBe("mapped:1");
    expect(state.users.has(2)).toBe(false);
    expect(state.roles.get(201)).toEqual(["role-201"]);
    expect(state.organizations.get(2)).toEqual(["102"]);
    expect(pluginKeys.slice(0, 4)).toEqual(["mapped:1", "legacy:1", "legacy:2", "legacy:2"]);
    expect([...state.plugins]).toEqual(["legacy:1"]);
    expect(connection.commit).toHaveBeenCalledOnce();
    expect(connection.release).toHaveBeenCalledOnce();
  });

  it("avoids querying missing and unrelated tables, including on a profile-only read", async () => {
    const { repo, calls } = fixture(["identity_users", "identity_subject_maps"]);
    const profiles = await repo.readShadowSnapshot([1], ["profile"]);
    expect(profiles.users.get(1)?.metadata).toEqual({ profile: { nickname: "nickname" } });
    expect(calls.filter(s => s.startsWith("SELECT"))).toHaveLength(2);
    const subjects = await repo.readShadowSnapshot([2], ["role", "organization"]);
    expect(subjects.roles.size + subjects.organizations.size).toBe(0);
    expect(calls.filter(s => s.startsWith("SELECT"))).toHaveLength(4);
  });

  it("skips the database on an empty sample", async () => {
    const { repo, pool } = fixture();
    expect((await repo.readShadowSnapshot([], ["user"])).users.size).toBe(0);
    expect(pool.getConnection).not.toHaveBeenCalled();
  });

  it("never returns a partial sample after a later page fails", async () => {
    const { repo, connection } = fixture(tables, 2);
    const ids = Array.from({ length: 101 }, (_, index) => index + 1);
    await expect(repo.readShadowSnapshot(ids, ["user"])).rejects.toThrow("failed second read");
    expect(connection.rollback).toHaveBeenCalledOnce();
    expect(connection.commit).not.toHaveBeenCalled();
    expect(connection.release).toHaveBeenCalledOnce();
  });
});
