import type { PoolConnection, RowDataPacket } from "mysql2/promise";
import { hasSharedGrant, permissionCheck, type PermissionEdge } from "./shared-user-rbac.js";
export { highestLevel, roleLevels } from "./shared-user-role-policy.js";

export interface SharedUserRow extends RowDataPacket {
  id: number;
  username: string;
  email: string | null;
  nickname: string | null;
  status: number;
  email_verified_at: number | null;
  created_at: number;
  updated_at: number;
}

// Keep credentials out of command results, operation ledgers and SQL projections.
export async function lockUser(conn: PoolConnection, id: number): Promise<SharedUserRow | undefined> {
  const [rows] = await conn.query<SharedUserRow[]>(
    "SELECT id,username,nickname,email,status,email_verified_at,created_at,updated_at FROM user WHERE id=? FOR UPDATE", [id]
  );
  return rows[0];
}

export async function directRoles(conn: PoolConnection, id: number): Promise<string[]> {
  const [rows] = await conn.query<RowDataPacket[]>(
    `SELECT i.name FROM auth_assignment a JOIN auth_item i ON i.name=a.item_name AND i.type=1
     WHERE a.user_id=? LOCK IN SHARE MODE`, [String(id)]
  );
  return rows.map(row => row.name);
}

// Call after inserting the new user and before creating any dependent rows.
// Reject a reused id rather than deleting or adopting historical data.
export async function hasExistingAccountData(conn: PoolConnection, id: number): Promise<boolean> {
  if (!Number.isSafeInteger(id) || id <= 0) return true;
  const exists = async (sql: string, value: string | number) => {
    const [rows] = await conn.query<RowDataPacket[]>(sql, [value]);
    return rows.length > 0;
  };
  return await exists("SELECT 1 FROM auth_assignment WHERE user_id=? LIMIT 1 FOR UPDATE", String(id)) ||
    await exists("SELECT 1 FROM user_organization WHERE user_id=? LIMIT 1 FOR UPDATE", id) ||
    await exists("SELECT 1 FROM user_info WHERE user_id=? LIMIT 1 FOR UPDATE", id);
}

export async function authorizeSharedPermission(
  conn: PoolConnection, actorId: number, route: string, namedPermission?: string
): Promise<boolean> {
  const check = permissionCheck(actorId, route, namedPermission);
  if (!check) return false;
  const { paths } = check;
  const [rows] = await conn.query<(RowDataPacket & PermissionEdge)[]>(
    `WITH RECURSIVE ancestors(name) AS (
       SELECT name FROM auth_item WHERE name IN (?)
       UNION DISTINCT SELECT c.parent FROM auth_item_child c JOIN ancestors r ON c.child=r.name
     )
     SELECT i.name,i.rule_name,b.data rule_data,a.item_name,c.parent
       FROM ancestors r JOIN auth_item i ON i.name=r.name
       JOIN user u ON u.id=? AND u.status=10
       LEFT JOIN auth_rule b ON b.name=i.rule_name
       LEFT JOIN auth_assignment a ON a.item_name=i.name AND a.user_id=?
       LEFT JOIN auth_item_child c ON c.child=i.name
       LOCK IN SHARE MODE`,
    [namedPermission ? [...paths, namedPermission] : paths, actorId, String(actorId)]
  );
  return hasSharedGrant(check, rows);
}
