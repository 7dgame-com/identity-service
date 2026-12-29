import { describe, expect, it, vi } from "vitest";
import { loadConfig } from "../src/config.js";
import { managedRoleResolver } from "../src/managed-role-policy.js";
import { IamRepository } from "../src/iam.repository.js";

function fixture(size: number, options: { missing?: boolean; fail?: boolean } = {}) {
  const ids = Array.from({ length: size }, (_, i) => size - i);
  const calls: string[] = [];
  const conn = {
    async query(sql: string, params: unknown[]) {
      const q = sql.replace(/\s+/g, " ").trim();
      calls.push(q);
      if (/^(SET|START)/.test(q)) return [[]];
      if (q.startsWith("SHOW TABLES")) return [[{}]];
      if (q.includes("information_schema.tables")) return [options.missing ? [] :
        [{ name: "identity_role_assignments_shadow" }, { name: "identity_organization_memberships_shadow" }]];
      if (q.includes("COUNT(*)")) return [[{ total: size }]];
      if (q.includes("FROM identity_users")) {
        const keys = q.includes("LIMIT 1") && !q.includes("OFFSET") ? ids.filter(id => id === params[0]) : ids;
        return [keys.map(id => ({ id: "other:" + id, legacyUserId: id, username: "name" + id, status: "active" }))];
      }
      if (q.includes("FROM identity_iam_subject_assignments")) {
        expect(params).toEqual([ids.map(id => "legacy:" + id), "a".repeat(64)]);
        return [ids.map(id => ({ identityUserId: "legacy:" + id, itemType: "role", itemName: "native-" + id }))];
      }
      expect(q).toContain("legacy_user_id IN (?)");
      expect(q).toContain("status = 'shadow'");
      expect(params[0]).toEqual(ids);
      if (q.includes("FROM identity_role_assignments_shadow")) {
        if (options.fail) throw new Error("fixture failure");
        expect(q).toContain("ORDER BY legacy_user_id, role_name");
        return [[{ legacyUserId: "1", roleName: "manager" }, { legacyUserId: 1, roleName: "user" }]];
      }
      expect(q).toContain("ORDER BY legacy_user_id, organization_id");
      return [[{ legacyUserId: "2", organizationId: "3", metadata: '{"legacyTitle":"School"}' }]];
    },
    async commit() { calls.push("commit"); },
    async rollback() { calls.push("rollback"); },
    release() { calls.push("release"); },
    destroy() { calls.push("destroy"); }
  };
  const repository = Object.assign(Object.create(IamRepository.prototype), {
    pool: { getConnection: async () => conn }
  }) as IamRepository;
  return { ids, calls, repository };
}

describe("native role ownership for managed users", () => {
  const iam = {
    ...loadConfig().iam,
    roleWriteMode: "identity-native" as const,
    roleWriteIdentityNativeExecutionEnabled: true,
    roleWriteIdentityNativeTargetLegacyUserId: 0,
    roleWriteIdentityNativeTargetMode: "allowlist" as const,
    roleWriteIdentityNativeTargetAllowlist: "1,2",
    roleWritePolicyChecksum: " " + "A".repeat(64) + " "
  };

  it("limits reads and overrides to owned, non-root subjects", async () => {
    const read = vi.fn(async () => new Map([[1, ["unexpected"]], [2, ["student"]], [3, ["unexpected"]]]));
    const users = [{ id: 1, roles: ["user", "root"] }, { id: 2, roles: [] }, { id: 3, roles: ["user"] }];
    expect(await managedRoleResolver(iam, "shadow")(users, read)).toEqual(new Map([[2, ["student"]]]));
    expect(read).toHaveBeenCalledExactlyOnceWith([2], "a".repeat(64));
  });

  it("requires the policy checksum only for selected users", async () => {
    const resolve = managedRoleResolver({ ...iam, roleWritePolicyChecksum: undefined }, "legacy");
    const read = vi.fn(async () => new Map());
    expect(await resolve([{ id: 1, roles: ["root"] }, { id: 3, roles: [] }], read)).toEqual(new Map());
    await expect(resolve([{ id: 2, roles: [] }], read)).rejects.toThrow("identity_native_role_read_policy_checksum_missing");
    expect(read).not.toHaveBeenCalled();
  });

  it("tolerates a missing native assignment only for empty legacy roles", async () => {
    const read = async () => new Map();
    const users = [{ id: 2, roles: [] }];
    const legacy = managedRoleResolver(iam, "legacy");
    expect(await legacy(users, read)).toEqual(new Map([[2, []]]));
    await expect(legacy([{ id: 2, roles: ["user"] }], read)).rejects.toThrow("identity_native_role_read_assignment_missing");
    await expect(managedRoleResolver(iam, "shadow")(users, read)).rejects.toThrow("identity_native_role_read_assignment_missing");
  });
});

describe("managed identity accounts and shadow memberships", () => {
  it("reads native roles for the whole page before committing the user snapshot", async () => {
    const { ids, repository, calls } = fixture(100);
    const page = await repository.readManagedUserPage({ page: 1, pageSize: 100 }, (subjects, read) =>
      read(subjects.map(subject => subject.id), "a".repeat(64))
    );
    expect(page.users.map(account => account.roles)).toEqual(ids.map(id => ["native-" + id]));
    expect(calls.filter(q => /^(SELECT|SHOW)/.test(q))).toHaveLength(8);
    expect(calls.at(-3)).toContain("FROM identity_iam_subject_assignments");
    expect(calls.slice(-2)).toEqual(["commit", "release"]);
  });

  it("rolls back the snapshot on a native role error", async () => {
    const { repository, calls } = fixture(1);
    await expect(repository.readManagedUserDetail(1, async () => {
      throw new Error("missing assignment");
    })).rejects.toThrow("missing assignment");
    expect(calls.slice(-2)).toEqual(["rollback", "release"]);
  });

  it.each([1, 20, 100])("keeps one snapshot and bounded reads for %i users", async size => {
    const { ids, calls, repository } = fixture(size);
    const page = await repository.readManagedUserPage({ page: 1, pageSize: size });
    expect(calls[1]).toContain("CONSISTENT SNAPSHOT, READ ONLY");
    expect(calls.slice(-2)).toEqual(["commit", "release"]);
    expect(calls.filter(q => /^(SELECT|SHOW)/.test(q)).length).toBeLessThanOrEqual(6);
    expect(page.users.map(item => item.identity.legacyUserId)).toEqual(ids);
    expect(page.users.at(-1)).toMatchObject({ roles: ["manager", "user"], organizations: [] });
    if (size > 1) expect(page.users.at(-2)).toMatchObject({
      roles: [], organizations: [{ organizationId: 3, metadata: { legacyTitle: "School" } }]
    });
  });

  it("handles empty pages, missing users and optional tables", async () => {
    const { repository, calls } = fixture(0);
    expect((await repository.readManagedUserPage({ page: 1, pageSize: 10 })).users).toEqual([]);
    expect(await repository.readManagedUserDetail(2)).toBeNull();
    expect(calls.some(q => q.includes("memberships_shadow"))).toBe(false);
    expect(await fixture(1, { missing: true }).repository.readManagedUserDetail(1)).toMatchObject({
      identity: { legacyUserId: 1 }, roles: [], organizations: []
    });
  });

  it("releases the failed snapshot before the service decides on fallback", async () => {
    const { repository, calls } = fixture(1, { fail: true });
    await expect(repository.readManagedUserDetail(1)).rejects.toThrow("fixture failure");
    expect(calls.slice(-2)).toEqual(["rollback", "release"]);
  });
});
