import { legacyRoleUserMatch } from "./managed-user-list.js";
import type { RowDataPacket } from "mysql2/promise";

type ReadRows = (sql: string, params: unknown[]) => Promise<RowDataPacket[]>;
type ProfileRows = {
  user: RowDataPacket;
  roles: { role: unknown; type: unknown }[];
  organizations: RowDataPacket[];
};

// Some legacy accounts have multiple user_info rows. Keep the same selection
// for full users and profile-only reads, including databases without ui.id.
export function legacyProfileInfo(firstProfile: boolean): string {
  return `(SELECT ui.info FROM user_info ui WHERE ui.user_id = u.id
             ${firstProfile ? "ORDER BY ui.id ASC" : ""} LIMIT 1) AS userInfo`;
}

// Fetch associations for one page only.
export async function legacyUserBatch(
  ids: number[],
  read: ReadRows,
  options: { firstProfile: boolean; includeOrganizations: () => Promise<boolean> }
): Promise<ProfileRows[]> {
  if (!ids.length) return [];
  const rows = await read(
    `SELECT u.id, u.username, u.email, u.status, u.nickname,
            u.email_verified_at AS emailVerifiedAt, u.created_at AS createdAt, u.updated_at AS updatedAt,
            ${legacyProfileInfo(options.firstProfile)}
       FROM user u
      WHERE u.id IN (?)`,
    [ids]
  );
  if (!rows.length) return [];

  const profiles = new Map<string, ProfileRows>();
  for (const user of rows) profiles.set(String(user.id), { user, roles: [], organizations: [] });
  const roles = await read(
    `SELECT u.id AS userId, aa.item_name AS role, ai.type AS type
       FROM auth_assignment aa JOIN auth_item ai ON ai.name = aa.item_name AND ai.type = 1
       JOIN user u ON ${legacyRoleUserMatch}
      WHERE u.id IN (?)
      ORDER BY u.id, aa.item_name`,
    [rows.map(row => row.id)]
  );
  for (const { userId, role, type } of roles) {
    profiles.get(String(userId))?.roles.push({ role, type });
  }

  if (await options.includeOrganizations()) {
    const memberships = await read(
      `SELECT uo.user_id AS userId, o.id, o.name, o.title,
              o.created_at AS createdAt, o.updated_at AS updatedAt
         FROM organization o JOIN user_organization uo ON uo.organization_id = o.id
        WHERE uo.user_id IN (?)
        ORDER BY uo.user_id, o.title, o.id`,
      [rows.map(row => Number(row.id))]
    );
    for (const membership of memberships) profiles.get(String(membership.userId))?.organizations.push(membership);
  }

  // IN does not promise request order. A user may have been removed since
  // the ID query, in which case the original detail reader omitted that row.
  return ids.flatMap(id => profiles.get(String(id)) ?? []);
}
