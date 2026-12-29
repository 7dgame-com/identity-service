import type { PoolConnection } from "mysql2/promise";

// IDs are validated and sorted by the caller. Keep every chunk inside the
// command's transaction or per-account savepoint.
const batchSize = 200;

export async function addMemberships(conn: PoolConnection, userId: number, ids: readonly number[]) {
  for (let start = 0; start < ids.length; start += batchSize) {
    const batch = ids.slice(start, start + batchSize);
    const values = batch.map(() => "(?,?)").join(",");
    await conn.query("INSERT INTO user_organization (user_id,organization_id) VALUES " + values,
      batch.flatMap(org => [userId, org]));
  }
}

export async function replaceMemberships(conn: PoolConnection, userId: number, ids: readonly number[]) {
  await conn.query("DELETE FROM user_organization WHERE user_id=?", [userId]);
  await addMemberships(conn, userId, ids);
}
