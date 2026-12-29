import type { PoolConnection } from "mysql2/promise";

interface TransactionOptions<T> {
  mode?: "write" | "read-committed" | "snapshot";
  commitWhen?: (result: T) => boolean;
}

// Takes ownership of a borrowed connection. Never replay the callback or
// return a connection with an uncertain transaction to the pool.
export async function withMysqlTransaction<T>(
  connection: PoolConnection,
  work: (connection: PoolConnection) => Promise<T>,
  { mode = "write", commitWhen }: TransactionOptions<T> = {}
): Promise<T> {
  let reusable = false;
  let rollbackOnError = false;
  try {
    if (mode === "snapshot") {
      await connection.query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ");
      await connection.query("START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY");
    } else {
      if (mode === "read-committed") await connection.query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED");
      await connection.beginTransaction();
    }
    rollbackOnError = true;
    const result = await work(connection);
    if (commitWhen && !commitWhen(result)) {
      rollbackOnError = false;
      await connection.rollback();
    } else {
      await connection.commit();
    }
    reusable = true;
    return result;
  } catch (error) {
    if (rollbackOnError) {
      try {
        await connection.rollback();
        reusable = true;
      } catch {
        // Preserve the operation error. The connection will be discarded.
      }
    }
    throw error;
  } finally {
    if (reusable) connection.release();
    else connection.destroy();
  }
}
