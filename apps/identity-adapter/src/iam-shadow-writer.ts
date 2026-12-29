import type { PoolConnection, ResultSetHeader, RowDataPacket } from "mysql2/promise";
import type { IdentityUserProfileShadowInput, IdentityUserShadowInput } from "./iam.repository.js";

export interface IdentityShadowRelations {
  // Omission leaves the current collection alone. An empty collection clears it.
  roles?: readonly string[];
  organizations?: readonly {
    organizationId: number;
    organizationRole: string | null;
    metadata: Record<string, unknown>;
  }[];
  plugin?: { status?: "active" | "inactive"; metadata: Record<string, unknown> };
}

export type IdentityShadowChange =
  | { kind: "account"; user: IdentityUserShadowInput; relations: IdentityShadowRelations }
  | { kind: "profile"; user: IdentityUserProfileShadowInput };

async function lockIdentity(connection: PoolConnection, legacyId: number): Promise<{ id: string; status: string } | undefined> {
  const [rows] = await connection.execute<RowDataPacket[]>(
    "SELECT id, status FROM identity_users WHERE legacy_user_id = ? FOR UPDATE", [legacyId]
  );
  const row = rows[0];
  if (row) return { id: row.id, status: row.status };
}

// Keep the caller's row lock. Compare the old address before assigning the new
// one and replace evidence as a unit, without merging data from prior requests.
async function patchAccount(
  connection: PoolConnection, id: string, user: IdentityUserShadowInput,
  patch: NonNullable<IdentityUserShadowInput["patch"]>
) {
  await connection.execute(
    `INSERT INTO identity_users
       (id, legacy_user_id, username, email, status, source, metadata)
     VALUES (?, ?, ?, ?, ?, 'legacy-shadow', ?)
     ON DUPLICATE KEY UPDATE
       metadata = JSON_SET(
         JSON_MERGE_PATCH(
           CASE WHEN ? AND NOT (CAST(email AS BINARY) <=> CAST(VALUES(email) AS BINARY))
             THEN JSON_REMOVE(COALESCE(metadata, JSON_OBJECT()), '$.legacyEmailVerifiedAt')
             ELSE COALESCE(metadata, JSON_OBJECT()) END,
           JSON_REMOVE(VALUES(metadata), '$.evidence')),
         '$.evidence', JSON_EXTRACT(VALUES(metadata), '$.evidence')),
       username = IF(?, VALUES(username), username),
       email = IF(?, VALUES(email), email),
       status = IF(?, VALUES(status), status),
       source = VALUES(source)`,
    [id, user.legacyUserId, user.username, user.email, user.status, JSON.stringify(user.metadata),
      patch.email, patch.username, patch.email, patch.status]
  );
}

// Never change an existing account's legacy_user_id to resolve a duplicate
// primary key. Both lookups and all related changes use the same transaction.
async function writeUser(connection: PoolConnection, { kind, user }: IdentityShadowChange) {
  const current = await lockIdentity(connection, user.legacyUserId);
  const id = current?.id ?? user.identityUserId;
  if (kind === "account" && user.patch) {
    await patchAccount(connection, id, user, user.patch);
  } else if (kind === "account") {
    // Account reconciliation and plugin writes do not own the profile.
    await connection.execute(
      `INSERT INTO identity_users
        (id, legacy_user_id, username, email, status, source, metadata)
       VALUES (?, ?, ?, ?, ?, 'legacy-shadow', ?)
       ON DUPLICATE KEY UPDATE
         username = CASE
           WHEN VALUES(status) = 'inactive' AND VALUES(username) IS NULL THEN username
           ELSE VALUES(username)
         END,
         email = CASE
           WHEN VALUES(status) = 'inactive' AND VALUES(email) IS NULL THEN email
           ELSE VALUES(email)
         END,
         status = VALUES(status),
         source = VALUES(source),
         metadata = CASE
           WHEN VALUES(status) = 'inactive' AND VALUES(username) IS NULL AND VALUES(email) IS NULL THEN metadata
           WHEN JSON_TYPE(JSON_EXTRACT(metadata, '$.profile')) = 'OBJECT'
             THEN JSON_SET(VALUES(metadata), '$.profile', JSON_EXTRACT(metadata, '$.profile'))
           ELSE VALUES(metadata)
         END`,
      [id, user.legacyUserId, user.username, user.email, user.status, JSON.stringify(user.metadata ?? {})]
    );
  } else {
    // Token claims can be older than the account. Use them only to seed
    // missing names. Backfill can supply an explicit account status.
    // info is replaced as one JSON value, including nested JSON nulls.
    await connection.execute(
      `INSERT INTO identity_users
        (id, legacy_user_id, username, email, status, source, metadata)
       VALUES (?, ?, ?, NULL, ?, 'legacy-shadow', ?)
       ON DUPLICATE KEY UPDATE
         username = COALESCE(username, VALUES(username)),
         status = COALESCE(?, status),
         source = VALUES(source),
         metadata = CASE
           WHEN JSON_CONTAINS_PATH(VALUES(metadata), 'one', '$.profile.info') THEN JSON_SET(
             JSON_MERGE_PATCH(COALESCE(metadata, JSON_OBJECT()), JSON_REMOVE(VALUES(metadata), '$.profile.info')),
             '$.profile.info', JSON_EXTRACT(VALUES(metadata), '$.profile.info'))
           ELSE JSON_MERGE_PATCH(COALESCE(metadata, JSON_OBJECT()), VALUES(metadata))
         END`,
      [id, user.legacyUserId, user.username, user.status ?? "active", JSON.stringify(user.metadata ?? {}), user.status ?? null]
    );
  }
  // If this was a new user, an unrelated account might already own the
  // proposed id. A concurrent first write can also have won the insert.
  const bound = current ?? await lockIdentity(connection, user.legacyUserId);
  if (bound?.id !== id) throw new Error("Identity account binding conflict");
  return bound;
}

async function writeSubject(
  connection: PoolConnection, id: string, type: "legacy_user" | "plugin_user", subject: string,
  status: "active" | "inactive", metadata: Record<string, unknown>
) {
  await connection.execute(
    `INSERT INTO identity_subject_maps
       (identity_user_id, subject_type, subject_id, source, status, metadata)
     VALUES (?, ?, ?, 'legacy-shadow', ?, ?)
     ON DUPLICATE KEY UPDATE status = VALUES(status), source = VALUES(source), metadata = VALUES(metadata)`,
    [id, type, subject, status, JSON.stringify(metadata)]
  );
  // Deployed schemas have either a unique subject key or a composite key
  // including identity_user_id. Neither may silently associate a second owner.
  const [owners] = await connection.execute<RowDataPacket[]>(
    "SELECT identity_user_id AS owner FROM identity_subject_maps WHERE subject_type = ? AND subject_id = ? FOR UPDATE",
    [type, subject]
  );
  if (owners.length !== 1 || owners[0]?.owner !== id) throw new Error("Identity subject mapping conflict");
}

async function replaceRoles(connection: PoolConnection, id: string, legacyId: number, roles: readonly string[]) {
  const observed = new Date();
  await connection.execute(
    `UPDATE identity_role_assignments_shadow SET status = 'inactive', observed_at = ?
      WHERE legacy_user_id = ? AND source = 'legacy-shadow' AND status = 'shadow'`,
    [observed, legacyId]
  );
  let count = 0;
  for (const role of roles) {
    const [result] = await connection.execute<ResultSetHeader>(
      `INSERT INTO identity_role_assignments_shadow
         (identity_user_id, legacy_user_id, role_name, source, status, observed_at)
       VALUES (?, ?, ?, 'legacy-shadow', 'shadow', ?)
       ON DUPLICATE KEY UPDATE
         identity_user_id = VALUES(identity_user_id), status = 'shadow', observed_at = VALUES(observed_at)`,
      [id, legacyId, role, observed]
    );
    if (result.affectedRows > 0) count++;
  }
  return count;
}

async function replaceOrganizations(
  connection: PoolConnection, id: string, legacyId: number,
  organizations: NonNullable<IdentityShadowRelations["organizations"]>
) {
  const observed = new Date();
  await connection.execute(
    `UPDATE identity_organization_memberships_shadow SET status = 'inactive', observed_at = ?
      WHERE legacy_user_id = ? AND source = 'legacy-shadow' AND status = 'shadow'`,
    [observed, legacyId]
  );
  let count = 0;
  for (const org of organizations) {
    const [result] = await connection.execute<ResultSetHeader>(
      `INSERT INTO identity_organization_memberships_shadow
         (identity_user_id, legacy_user_id, organization_id, organization_role, source, status, observed_at, metadata)
       VALUES (?, ?, ?, ?, 'legacy-shadow', 'shadow', ?, ?)
       ON DUPLICATE KEY UPDATE identity_user_id = VALUES(identity_user_id),
         organization_role = VALUES(organization_role), status = 'shadow',
         observed_at = VALUES(observed_at), metadata = VALUES(metadata)`,
      [id, legacyId, org.organizationId, org.organizationRole, observed, JSON.stringify(org.metadata ?? {})]
    );
    if (result.affectedRows > 0) count++;
  }
  return count;
}

// The caller owns a transaction for exactly one legacy user.
export async function writeIdentityShadow(connection: PoolConnection, input: IdentityShadowChange) {
  const { id, status } = await writeUser(connection, input);
  const legacyId = input.user.legacyUserId;
  await writeSubject(connection, id, "legacy_user", String(legacyId), "active", {
    legacyUserId: legacyId, source: input.kind === "account" ? "legacy-shadow-reconciliation" : "profile-write-dual-write"
  });
  if (input.kind === "profile") return 1;
  const change = input.relations;
  let count = 1;
  if (change.roles) count += await replaceRoles(connection, id, legacyId, change.roles);
  if (change.organizations) count += await replaceOrganizations(connection, id, legacyId, change.organizations);
  if (change.plugin) {
    const pluginStatus = input.user.patch && !input.user.patch.status
      ? (status === "active" ? "active" : "inactive")
      : change.plugin.status ?? "active";
    await writeSubject(connection, id, "plugin_user", `legacy:${legacyId}`, pluginStatus, change.plugin.metadata);
    count++;
  }
  return count;
}
