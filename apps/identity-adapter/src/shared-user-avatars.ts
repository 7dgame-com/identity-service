import { contributorCheck } from "./shared-user-contributor-policy.js";
import type { PoolConnection, ResultSetHeader, RowDataPacket } from "mysql2/promise";
import { lockUser } from "./shared-user-permissions.js";

// Lock account rows in id order, including when two users choose each other's
// files. Serialize with deletion without requiring write access to file.
export async function lockProfile(conn: PoolConnection, actorId: number, fileId: number) {
  if (!fileId) return { actor: await lockUser(conn, actorId), avatarLocked: false };
  const [[file]] = await conn.query<RowDataPacket[]>("SELECT user_id FROM file WHERE id=?", [fileId]);
  const owner = Number(file?.user_id);
  const lockOwner = async () => (await conn.query<RowDataPacket[]>(
    "SELECT id FROM user WHERE id=? LOCK IN SHARE MODE", [owner]
  ))[0].length === 1;
  const ownerPresent = owner < actorId ? await lockOwner() : true;
  const actor = await lockUser(conn, actorId);
  if (!actor || !owner || !ownerPresent || (owner > actorId && !await lockOwner())) return { actor, avatarLocked: false };
  const [locked] = await conn.query<RowDataPacket[]>("SELECT id FROM file WHERE id=? AND user_id=? LOCK IN SHARE MODE",
    [fileId, owner]);
  return { actor, avatarLocked: locked.length === 1 };
}

// The command has locked and authorized the target account. Its files and
// their referencing profiles both have ON DELETE CASCADE.
export async function deleteLockedAccount(conn: PoolConnection, id: number): Promise<"blocked" | "deleted" | "missing"> {
  const { sql, values } = contributorCheck(id);
  const [links] = await conn.query<RowDataPacket[]>(sql, values);
  if (links.length) return "blocked";
  await conn.query("UPDATE user_info p JOIN file f ON f.id=p.avatar_id SET p.avatar_id=NULL WHERE f.user_id=? AND p.user_id<>?",
    [id, id]);
  await conn.query("DELETE FROM auth_assignment WHERE user_id=?", [String(id)]);
  const [result] = await conn.query<ResultSetHeader>("DELETE FROM user WHERE id=?", [id]);
  return result.affectedRows === 1 ? "deleted" : "missing";
}
