import type { RowDataPacket } from "mysql2/promise";

type ReadRows = (sql: string, params: unknown[]) => Promise<RowDataPacket[]>;
type ProfileRows = {
  user: RowDataPacket;
  roles: { role: unknown; type: unknown }[];
  organizations: RowDataPacket[];
};

// Fetch associations for one page only. Selecting a single profile avoids
// extra users when legacy user_info contains several rows for the same ID.
export async function legacyUserBatch(
  ids: number[],
  read: ReadRows,
  options: { firstProfile: boolean; includeOrganizations: boolean }
): Promise<ProfileRows[]> {
  if (!ids.length) return [];
  const rows = await read(
    `SELECT u.id, u.username, u.email, u.status, u.nickname,
            u.email_verified_at AS emailVerifiedAt, u.created_at AS createdAt, u.updated_at AS updatedAt,
            (SELECT ui.info FROM user_info ui WHERE ui.user_id = u.id
              ${options.firstProfile ? "ORDER BY ui.id ASC" : ""} LIMIT 1) AS userInfo
       FROM user u
      WHERE u.id IN (?)`,
    [ids]
  );
  if (!rows.length) return [];

  const profiles = new Map<string, ProfileRows>();
  for (const user of rows) profiles.set(String(user.id), { user, roles: [], organizations: [] });
  const roles = await read(
    `SELECT aa.user_id AS userId, aa.item_name AS role, ai.type AS type
       FROM auth_assignment aa JOIN auth_item ai ON ai.name = aa.item_name
      WHERE aa.user_id IN (?) AND ai.type = 1
      ORDER BY aa.user_id, aa.item_name`,
    [[...profiles.keys()]]
  );
  // Match the legacy column's space padding without converting '01' to '1'.
  for (const { userId, role, type } of roles) {
    profiles.get(String(userId).replace(/ +$/, ""))?.roles.push({ role, type });
  }

  if (options.includeOrganizations) {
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
