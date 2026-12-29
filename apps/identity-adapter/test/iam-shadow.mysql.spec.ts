import { randomBytes, randomUUID } from "node:crypto";
import mysql, { type Connection } from "mysql2/promise";
import { describe, expect, it } from "vitest";
import { IamRepository } from "../src/iam.repository.js";
import { mysqlServerKey } from "../src/mysql-server-key.js";
import { safeMysqlTestTarget } from "./mysql-test-target.js";

async function withSubject(test: (repo: IamRepository, id: number, db: Connection) => Promise<void>) {
  const target = safeMysqlTestTarget();
  const db = await mysql.createConnection({ ...target, ...mysqlServerKey("IDENTITY_DB") });
  const repo = new IamRepository();
  const id = 500_000_000 + randomBytes(3).readUIntBE(0, 3);
  try {
    await repo.ensureSchema();
    await test(repo, id, db);
  } finally {
    await repo.onModuleDestroy();
    try {
      await db.execute("DELETE FROM identity_subject_maps WHERE (subject_type='legacy_user' AND subject_id=?) OR (subject_type='plugin_user' AND subject_id=?)", [String(id), "legacy:" + id]);
      await db.execute("DELETE FROM identity_role_assignments_shadow WHERE legacy_user_id=?", [id]);
      await db.execute("DELETE FROM identity_organization_memberships_shadow WHERE legacy_user_id=?", [id]);
      await db.execute("DELETE FROM identity_users WHERE legacy_user_id=?", [id]);
    } finally {
      await db.end();
    }
  }
}

function user(id: number, username = "original") {
  return {
    legacyUserId: id, identityUserId: "legacy:" + id, username, email: null, status: "active", metadata: { username }
  };
}

const org = (organizationId: number) => ({ organizationId, organizationRole: "member", metadata: {} });

describe.skipIf(process.env.IDENTITY_TEST_MYSQL !== "1")("Identity shadow transactions", () => {
  it("uses just candidate roles for the requested policy and subject, in item order", () => withSubject(async (repo, id, db) => {
    const subject = "legacy:" + id;
    const checksum = "b".repeat(64);
    try {
      await db.query(
        `INSERT INTO identity_iam_subject_assignments
           (identity_user_id, item_name, item_type, policy_checksum, source, status) VALUES ?`,
        [[
          [subject, "user", "role", checksum, "one", "candidate"],
          [subject, "admin", "role", checksum, "one", "candidate"],
          [subject, "user", "role", checksum, "two", "candidate"],
          [subject, "read", "permission", checksum, "one", "candidate"],
          [subject, "upper", "ROLE", checksum, "one", "candidate"],
          [subject, "expired", "role", checksum, "one", "retired"],
          [subject, "old", "role", "c".repeat(64), "one", "candidate"]
        ]]
      );
      expect(await repo.listManagedRoles([id], checksum)).toEqual(new Map([[id, ["admin", "user", "user"]]]));
    } finally {
      await db.execute("DELETE FROM identity_iam_subject_assignments WHERE identity_user_id=?", [subject]);
    }
  }));

  it("keeps the same ordered memberships on management pages and details", () => withSubject(async (repo, id) => {
    const username = "managed-" + randomUUID();
    await repo.upsertIdentityUserShadow(user(id, username), { roles: ["expired"], organizations: [org(7)] });
    const school = { ...org(4), metadata: { legacyName: "school", legacyTitle: "School" } };
    await repo.upsertIdentityUserShadow(user(id, username), { roles: ["user", "manager"], organizations: [school, org(2)] });
    const page = await repo.readManagedUserPage({ page: 1, pageSize: 20, search: username });
    expect(page).toMatchObject({ total: 1, users: [{
      identity: { username, legacyUserId: id }, roles: ["manager", "user"],
      organizations: [{ organizationId: 2 }, { organizationId: 4, metadata: school.metadata }]
    }] });
    expect(await repo.readManagedUserDetail(id)).toEqual(page.users[0]);
    await repo.upsertIdentityUserShadow({ ...user(id, username), status: "inactive" });
    expect((await repo.readManagedUserPage({ page: 1, pageSize: 20, search: username })).total).toBe(0);
    expect((await repo.readManagedUserPage({ page: 1, pageSize: 20, search: username, status: 0 })).total).toBe(1);
  }), 30_000);

  it("keeps account state and unrelated fields when patching a profile", () => withSubject(async (repo, id) => {
    await repo.upsertIdentityUserShadow({
      ...user(id), status: "inactive", email: "account@example.test", metadata: { legacyCreatedAt: 77 }
    });
    await repo.upsertIdentityUserProfileShadow({
      identityUserId: user(id).identityUserId, legacyUserId: id, username: "stale-token-name",
      metadata: { profile: { nickname: "new" } }
    });
    expect(await repo.getIdentityUserByLegacyId(id)).toMatchObject({
      username: "original", email: "account@example.test", status: "inactive",
      metadata: { legacyCreatedAt: 77, profile: { nickname: "new" } }
    });
    await repo.upsertIdentityUserProfileShadow({
      identityUserId: user(id).identityUserId, legacyUserId: id, username: null,
      status: "active", metadata: { profile: { nickname: "refreshed" } }
    });
    expect((await repo.getIdentityUserByLegacyId(id))?.status).toBe("active");
  }), 30_000);

  it("replaces info as one field and retains its JSON nulls, the avatar and omitted fields", () => withSubject(async (repo, id) => {
    const patch = (profile: Record<string, unknown>) => repo.upsertIdentityUserProfileShadow({
      identityUserId: user(id).identityUserId, legacyUserId: id, username: "name", metadata: { profile }
    });
    const read = async () => (await repo.getIdentityUserByLegacyId(id))?.metadata;
    await patch({ info: { old: true, nested: { remove: true } }, avatar_id: 7 });
    const info = { nested: { keep: null }, values: [false, 0, null] };
    await patch({ info });
    await patch({ nickname: "now" });
    expect(await read()).toEqual({ profile: { info, avatar_id: 7, nickname: "now" } });
    await patch({ info: null });
    expect(await read()).toEqual({ profile: { info: null, avatar_id: 7, nickname: "now" } });
  }), 30_000);

  it("keeps the profile across later account reconciliation and plugin updates", () => withSubject(async (repo, id) => {
    const profile = { nickname: "updated", info: { note: "test" }, avatar_id: 9 };
    await repo.upsertIdentityUserProfileShadow({
      identityUserId: user(id).identityUserId, legacyUserId: id, username: "first", metadata: { profile }
    });
    for (const source of ["iam-reconciliation", "plugin-user-dual-write"]) {
      await repo.upsertIdentityUserShadow({ ...user(id), metadata: { source } });
      expect((await repo.getIdentityUserByLegacyId(id))?.metadata).toEqual({ source, profile });
    }
  }), 30_000);

  it("never repurposes an unrelated identity when its primary key collides", () => withSubject(async (repo, id, db) => {
    const key = "other:" + randomUUID();
    await db.execute("INSERT INTO identity_users(id, legacy_user_id, username) VALUES(?, NULL, 'unmapped')", [key]);
    try {
      await expect(repo.upsertIdentityUserShadow({ ...user(id), identityUserId: key })).rejects.toThrow("account binding conflict");
      const [rows] = await db.execute("SELECT username, legacy_user_id FROM identity_users WHERE id=?", [key]);
      expect(rows).toEqual([{ username: "unmapped", legacy_user_id: null }]);
    } finally {
      await db.execute("DELETE FROM identity_users WHERE id=?", [key]);
    }
  }), 30_000);

  it("keeps a user's old profile and memberships intact if a later membership fails", () => withSubject(async (repo, id) => {
    await repo.upsertIdentityUserShadow(user(id), { roles: ["reader"], organizations: [org(1)] });
    const invalid = { toJSON() { throw new Error("invalid metadata"); } };
    const change = {
      roles: ["writer"], organizations: [org(2), { ...org(3), metadata: invalid }]
    };
    await expect(repo.upsertIdentityUserShadow(user(id, "attempt"), change)).rejects.toThrow("invalid metadata");
    expect((await repo.getIdentityUserByLegacyId(id))?.username).toBe("original");
    expect((await repo.listRoleAssignmentsShadow(id)).map(row => row.roleName)).toEqual(["reader"]);
    expect((await repo.listOrganizationMembershipsShadow(id)).map(row => row.organizationId)).toEqual([1]);
    await repo.upsertIdentityUserShadow(user(id), { roles: [] });
    expect(await repo.listRoleAssignmentsShadow(id)).toEqual([]);
    expect(await repo.listOrganizationMembershipsShadow(id)).toHaveLength(1);
  }), 30_000);

  it("binds all requested relations to an existing identity and preserves the account on a conflict", () => withSubject(async (repo, id, db) => {
    const assigned = randomUUID();
    await db.execute("INSERT INTO identity_users(id, legacy_user_id, username) VALUES(?, ?, 'initial')", [assigned, id]);
    const change = { roles: ["reader"], organizations: [org(1)], plugin: { metadata: {} } };
    await expect(repo.upsertIdentityUserShadow(user(id), change)).resolves.toBe(4);
    expect(await repo.listSubjectMaps(assigned)).toHaveLength(2);
    expect(await repo.listSubjectMaps(user(id).identityUserId)).toEqual([]);
    expect((await repo.listRoleAssignmentsShadow(id))[0]?.identityUserId).toBe(assigned);
    expect((await repo.listOrganizationMembershipsShadow(id))[0]?.identityUserId).toBe(assigned);
    await db.execute("UPDATE identity_subject_maps SET identity_user_id=? WHERE subject_type='plugin_user' AND subject_id=?", [randomUUID(), "legacy:" + id]);
    await expect(repo.upsertIdentityUserShadow(user(id, "blocked"), change)).rejects.toThrow("subject mapping conflict");
    expect((await repo.getIdentityUserByLegacyId(id))?.username).toBe("original");
  }), 30_000);

  it("serializes two changes to one user without mixing their roles or memberships", () => withSubject(async (repo, id) => {
    const replace = (key: number) => repo.upsertIdentityUserShadow(user(id, String(key)), {
      roles: ["role-" + key], organizations: [org(key)]
    });
    await replace(1);
    await Promise.all([replace(2), replace(3)]);
    const last = Number((await repo.getIdentityUserByLegacyId(id))?.username);
    expect([2, 3]).toContain(last);
    expect((await repo.listRoleAssignmentsShadow(id)).map(row => row.roleName)).toEqual(["role-" + last]);
    expect((await repo.listOrganizationMembershipsShadow(id)).map(row => row.organizationId)).toEqual([last]);
  }), 30_000);

  it("reads the actual identity mapping and only the current memberships in each audit", () => withSubject(async (repo, id, db) => {
    const owner = randomUUID();
    await db.execute("INSERT INTO identity_users(id, legacy_user_id) VALUES(?, ?)", [owner, id]);
    await repo.upsertIdentityUserShadow(user(id), {
      roles: ["first"], organizations: [org(1)], plugin: { metadata: {} }
    });
    const scopes = ["user", "role", "organization", "plugin"] as const;
    const before = await repo.readShadowSnapshot([id, id], scopes);
    await repo.upsertIdentityUserShadow(user(id, "changed"), {
      roles: ["second"], organizations: [org(2)], plugin: { status: "inactive", metadata: {} }
    });
    const after = await repo.readShadowSnapshot([id], scopes);
    expect(before.users.get(id)).toMatchObject({ id: owner, username: "original" });
    expect(before.roles.get(id)).toEqual(["first"]);
    expect(before.organizations.get(id)).toEqual(["1"]);
    expect(before.plugins.has("legacy:" + id)).toBe(true);
    expect(after.users.get(id)).toMatchObject({ id: owner, username: "changed" });
    expect(after.roles.get(id)).toEqual(["second"]);
    expect(after.organizations.get(id)).toEqual(["2"]);
    expect(after.plugins.size).toBe(0);
  }), 30_000);
});
