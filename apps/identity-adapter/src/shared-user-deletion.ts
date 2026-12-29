import type { PoolConnection, ResultSetHeader, RowDataPacket } from "mysql2/promise";
import { contributorCheck, contributorConflict } from "./shared-user-contributor-policy.js";
import { fileCheck, fileConflict } from "./shared-user-files.js";
import { principalCheck, principalConflict, principalRules } from "./shared-user-schools.js";

async function deletionConflict(conn: PoolConnection, id: number) {
  const attribution = contributorCheck(id);
  const [links] = await conn.query<RowDataPacket[]>(attribution.sql, attribution.values);
  if (links.length) return contributorConflict;
  const files = fileCheck(id);
  const [references] = await conn.query<RowDataPacket[]>(files.sql, files.values);
  if (references.length) return fileConflict;
  const [rules] = await conn.query<(RowDataPacket & { principalColumn: string })[]>(principalRules);
  const schools = principalCheck(id, rules);
  if (schools) {
    const [rows] = await conn.query<RowDataPacket[]>(schools.sql, schools.values);
    if (rows.length) return principalConflict;
  }
}

// The command holds the target row FOR UPDATE. Resolve all conflicts before
// touching profiles or grants. The caller revokes sessions after commit.
export async function deleteLockedAccount(conn: PoolConnection, id: number) {
  const conflict = await deletionConflict(conn, id);
  if (conflict) return conflict;
  await conn.query("UPDATE user_info p JOIN file f ON f.id=p.avatar_id SET p.avatar_id=NULL WHERE f.user_id=? AND p.user_id<>?",
    [id, id]);
  await conn.query("DELETE FROM auth_assignment WHERE user_id=?", [String(id)]);
  const [result] = await conn.query<ResultSetHeader>("DELETE FROM user WHERE id=?", [id]);
  return result.affectedRows === 1 ? "deleted" : "missing";
}
