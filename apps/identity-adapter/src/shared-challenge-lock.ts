import { ServiceUnavailableException } from "@nestjs/common";
import { createHash } from "node:crypto";
import type { Pool, PoolConnection, RowDataPacket } from "mysql2/promise";

// The two adapters share the same MySQL writer. Serialize the cooldown read
// and challenge INSERT on one connection, even for a first-time recipient.
export async function withChallengeLock<T>(
  pool: Pool, kind: "verify" | "reset", email: string, run: (conn: PoolConnection) => Promise<T>
): Promise<T> {
  const conn = await pool.getConnection();
  const key = "iam:" + kind + ":" + createHash("sha256").update(email).digest("hex").slice(0, 48);
  let acquired = false;
  try {
    const [rows] = await conn.execute<RowDataPacket[]>("SELECT GET_LOCK(?, 3) AS acquired", [key]);
    acquired = Number(rows[0]?.acquired) === 1;
    if (!acquired) throw new ServiceUnavailableException("验证码服务繁忙");
    return await run(conn);
  } finally {
    try {
      if (acquired) await conn.execute("SELECT RELEASE_LOCK(?)", [key]);
      conn.release();
    } catch {
      conn.destroy();
    }
  }
}
