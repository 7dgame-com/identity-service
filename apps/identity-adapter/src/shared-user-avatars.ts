import type { PoolConnection, RowDataPacket } from "mysql2/promise";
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
