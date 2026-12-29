import type { Pool, PoolConnection, RowDataPacket } from "mysql2/promise";

type LockResult<T> = { acquired: false } | { acquired: true; value: T };

// MySQL named locks belong to a session. An ambiguous acquisition or
// release must never leave a lock on a connection returned to the pool.
export async function withMysqlNamedLock<T>(
  pool: Pool,
  key: string,
  waitSeconds: number,
  run: (connection: PoolConnection) => Promise<T>
): Promise<LockResult<T>> {
  const connection = await pool.getConnection();
  let reusable = false;
  try {
    const [rows] = await connection.execute<RowDataPacket[]>(
      "SELECT GET_LOCK(?, ?) AS acquired", [key, waitSeconds]
    );
    const acquired = rows[0]?.acquired;
    if (acquired !== 1 && acquired !== "1") {
      reusable = acquired === 0 || acquired === "0";
      return { acquired: false };
    }
    try {
      return { acquired: true, value: await run(connection) };
    } finally {
      try {
        const [released] = await connection.execute<RowDataPacket[]>(
          "SELECT RELEASE_LOCK(?) AS released", [key]
        );
        reusable = Number(released[0]?.released) === 1;
      } catch {
        // Keep the callback's outcome and discard the session below.
      }
    }
  } finally {
    if (reusable) connection.release();
    else connection.destroy();
  }
}
