import type { RowDataPacket } from "mysql2/promise";
import type { IdentityUserRow } from "./iam.repository.js";

export type ShadowScope = "user" | "role" | "organization" | "plugin" | "permission" | "profile";
export type ShadowIdentity = Pick<IdentityUserRow, "id" | "legacyUserId"> &
  Partial<Pick<IdentityUserRow, "status" | "username" | "email" | "metadata">>;

type Read = (sql: string, params: unknown[]) => Promise<RowDataPacket[]>;

export function emptyShadowSnapshot() {
  return {
    users: new Map<number, ShadowIdentity>(),
    roles: new Map<number, string[]>(),
    organizations: new Map<number, string[]>(),
    plugins: new Set<string>()
  };
}

function append(target: Map<number, string[]>, userId: number, value: string) {
  const list = target.get(userId) ?? [];
  list.push(value);
  target.set(userId, list);
}

// Check every requested table once. Early in a rollout, individual shadow
// tables can still be missing. A read must not create or populate them.
export async function readShadowPages(
  read: Read, userIds: readonly number[], scopes: readonly ShadowScope[], parseMetadata: (value: unknown) => unknown
) {
  const result = emptyShadowSnapshot();
  const tables = ["identity_users"];
  if (scopes.includes("role")) tables.push("identity_role_assignments_shadow");
  if (scopes.includes("organization")) tables.push("identity_organization_memberships_shadow");
  if (scopes.includes("plugin")) tables.push("identity_subject_maps");
  const present = await read(
    "SELECT TABLE_NAME AS name FROM information_schema.tables WHERE table_schema = DATABASE() AND table_name IN (?)",
    [tables]
  );
  const available = new Set(present.map(row => String(row.name)));
  const account = scopes.includes("user");
  const profile = scopes.includes("profile");
  const columns = ["id", "legacy_user_id AS legacyUserId"];
  if (account) columns.push("username", "email", "status");
  if (profile) columns.push("metadata");
  const ids = [...new Set(userIds)];
  const pageSize = 100;
  for (let offset = 0; offset < ids.length; offset += pageSize) {
    const page = ids.slice(offset, offset + pageSize);
    if (available.has("identity_users")) {
      const rows = await read(`SELECT ${columns.join(", ")} FROM identity_users WHERE legacy_user_id IN (?)`, [page]);
      for (const row of rows) {
        const legacyUserId = Number(row.legacyUserId);
        const identity: ShadowIdentity = { id: String(row.id), legacyUserId };
        if (account) {
          identity.username = row.username ?? null;
          identity.email = row.email ?? null;
          identity.status = String(row.status);
        }
        if (profile) identity.metadata = parseMetadata(row.metadata);
        result.users.set(legacyUserId, identity);
      }
    }
    if (available.has("identity_role_assignments_shadow")) {
      const rows = await read(
        `SELECT legacy_user_id AS legacyUserId, role_name AS roleName FROM identity_role_assignments_shadow
          WHERE legacy_user_id IN (?) AND status = 'shadow' ORDER BY legacy_user_id, role_name`, [page]
      );
      for (const row of rows) append(result.roles, Number(row.legacyUserId), String(row.roleName));
    }
    if (available.has("identity_organization_memberships_shadow")) {
      const rows = await read(
        `SELECT legacy_user_id AS legacyUserId, organization_id AS organizationId FROM identity_organization_memberships_shadow
          WHERE legacy_user_id IN (?) AND status = 'shadow' ORDER BY legacy_user_id, organization_id`, [page]
      );
      for (const row of rows) append(result.organizations, Number(row.legacyUserId), String(Number(row.organizationId)));
    }
    if (available.has("identity_subject_maps")) {
      // Match each pair together. The database compares identity ids with
      // its own collation. Subject ids, type and status remain exact strings.
      const keys = page.map(id => `legacy:${id}`);
      const pairs = page.map(() => "(identity_user_id = ? AND subject_id = ?)").join(" OR ");
      const rows = await read(
        `SELECT subject_type AS subjectType, subject_id AS subjectId, status FROM identity_subject_maps
          WHERE subject_type = 'plugin_user' AND status = 'active' AND (${pairs})`,
        page.flatMap((id, i) => [result.users.get(id)?.id ?? keys[i], keys[i]])
      );
      for (const row of rows) {
        if (row.subjectType === "plugin_user" && row.status === "active") result.plugins.add(String(row.subjectId));
      }
    }
  }
  return result;
}
