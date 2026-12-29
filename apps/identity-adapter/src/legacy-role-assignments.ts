import type { PoolConnection, RowDataPacket } from "mysql2/promise";
import { legacyRoleUserMatch } from "./managed-user-list.js";

export async function directRoles(conn: PoolConnection, id: number): Promise<string[]> {
  const [rows] = await conn.query<RowDataPacket[]>(
    `SELECT i.name FROM auth_assignment a JOIN auth_item i ON i.name=a.item_name AND i.type=1
     WHERE a.user_id=? LOCK IN SHARE MODE`, [String(id)]
  );
  return rows.map(row => row.name);
}

// Called after locking the selected members. Keep their role locks until the
// command ends. Let MySQL match the text IDs and return the actual account ID.
export async function directRolesByUser(conn: PoolConnection, ids: readonly number[]) {
  const result = new Map<number, string[]>();
  if (ids.length === 1) {
    result.set(ids[0], await directRoles(conn, ids[0]));
    return result;
  }
  const batchSize = 200;
  for (let start = 0; start < ids.length; start += batchSize) {
    const batch = ids.slice(start, start + batchSize);
    const [rows] = await conn.query<RowDataPacket[]>(
      `SELECT u.id AS user_id,ai.name FROM user u
       JOIN auth_assignment aa ON ${legacyRoleUserMatch}
       JOIN auth_item ai ON ai.name=aa.item_name AND ai.type=1
       WHERE u.id IN (?) ORDER BY u.id,aa.item_name LOCK IN SHARE MODE`, [batch]
    );
    for (const { user_id, name } of rows) {
      const roles = result.get(user_id) ?? [];
      roles.push(name);
      result.set(user_id, roles);
    }
  }
  return result;
}
