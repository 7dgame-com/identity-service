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
});
