import type { PoolConnection, ResultSetHeader, RowDataPacket } from "mysql2/promise";
import { contributorCheck, contributorConflict } from "./shared-user-contributor-policy.js";
import { fileCheck, fileConflict } from "./shared-user-files.js";

type DeletionResult = "deleted" | "missing" | typeof contributorConflict | typeof fileConflict;

// The command holds the target row FOR UPDATE. Check both cascades before
// touching profiles or grants. The caller revokes sessions after commit.
export async function deleteLockedAccount(conn: PoolConnection, id: number): Promise<DeletionResult> {
  const attribution = contributorCheck(id);
  const [links] = await conn.query<RowDataPacket[]>(attribution.sql, attribution.values);
  if (links.length) return contributorConflict;
  const files = fileCheck(id);
  const [references] = await conn.query<RowDataPacket[]>(files.sql, files.values);
  if (references.length) return fileConflict;
  await conn.query("UPDATE user_info p JOIN file f ON f.id=p.avatar_id SET p.avatar_id=NULL WHERE f.user_id=? AND p.user_id<>?",
    [id, id]);
  await conn.query("DELETE FROM auth_assignment WHERE user_id=?", [String(id)]);
  const [result] = await conn.query<ResultSetHeader>("DELETE FROM user WHERE id=?", [id]);
  return result.affectedRows === 1 ? "deleted" : "missing";
}
