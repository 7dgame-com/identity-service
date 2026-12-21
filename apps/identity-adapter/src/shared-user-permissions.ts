import type { PoolConnection, RowDataPacket } from "mysql2/promise";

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

export const roleLevels = new Map([["user", 1], ["manager", 2], ["admin", 3], ["root", 4]]);
export const highestLevel = (roles: string[]) => roles.reduce((n, role) => Math.max(n, roleLevels.get(role) ?? 0), 0);

function routeCandidates(route: string): string[] {
  const path = "@restful/" + route;
  const names = [path];
  for (let pos = path.lastIndexOf("/"); pos > 0; pos = path.lastIndexOf("/", pos - 1)) {
    names.push(path.slice(0, pos) + "/*");
  }
  return [...names, "/*"];
}

function personRule(value: unknown): boolean {
  const data = Buffer.isBuffer(value) ? value.toString("utf8") : value;
  if (typeof data !== "string" || !data.endsWith("}")) return false;
  const header = /^O:(\d+):"([^"]+)":\d+:\{/.exec(data);
  return !!header && header[2] === "api\\modules\\v1\\components\\PersonRule" && Number(header[1]) === Buffer.byteLength(header[2]);
}

// A route wildcard grants no named business permissions. Traverse each path
// including intermediate rules. Object rules outside this command domain deny.
export async function authorizeSharedPermission(
  conn: PoolConnection, actorId: number, route: string, namedPermission?: string
): Promise<boolean> {
  if (!Number.isSafeInteger(actorId) || actorId <= 0 || !/^v1\/[a-z0-9-]+\/[a-z0-9-]+$/.test(route)) return false;
  if (namedPermission !== undefined && !/^(user-management|organization)\.[a-z0-9-]+$/.test(namedPermission)) return false;
  const paths = routeCandidates(route);
  const [rows] = await conn.query<RowDataPacket[]>(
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
  type Node = { assigned: boolean; rule: "person" | "unknown" | null; parents: string[] };
  const nodes = new Map<string, Node>();
  for (const row of rows) {
    const node: Node = nodes.get(row.name) ?? {
      assigned: !!row.item_name,
      rule: row.rule_name == null ? null : personRule(row.rule_data) ? "person" : "unknown",
      parents: []
    };
    if (row.parent) node.parents.push(row.parent);
    nodes.set(row.name, node);
  }
  let deniedByPersonRule = false;
  function granted(name: string, seen: Set<string>): boolean {
    const node = nodes.get(name);
    if (!node || seen.has(name) || node.rule === "unknown") return false;
    seen.add(name);
    // PersonRule only accepts POST by a privileged actor. Other methods
    // abort the original mdm check before a broader wildcard can grant it.
    if (node.rule === "person" && (route !== "v1/person/create" ||
        !["root", "admin", "manager"].some(role => nodes.get(role)?.assigned))) {
      deniedByPersonRule = true;
      return false;
    }
    return node.assigned || node.parents.some(parent => granted(parent, seen));
  }
  const routesOk = paths.some(name => granted(name, new Set()));
  return routesOk && (!namedPermission || granted(namedPermission, new Set())) && !deniedByPersonRule;
}
