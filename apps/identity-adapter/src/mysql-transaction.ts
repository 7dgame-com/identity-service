import type { PoolConnection } from "mysql2/promise";

interface TransactionOptions<T> {
  mode?: "write" | "read-committed" | "repeatable-read" | "snapshot";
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
      await startSnapshot(connection);
    } else {
      if (mode === "read-committed") await connection.query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED");
      if (mode === "repeatable-read") await connection.query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ");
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

async function startSnapshot(connection: PoolConnection): Promise<void> {
  await connection.query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ");
  await connection.query("START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY");
}

// Candidate reads require a confirmed rollback even on success. A failed
// start can leave an active snapshot if the driver lost the reply.
export async function withRollbackOnlySnapshot<T>(
  connection: PoolConnection,
  read: (connection: PoolConnection) => Promise<T>,
  rollbackFailure: string
): Promise<T> {
  let reusable = false;
  try {
    await startSnapshot(connection);
    try {
      return await read(connection);
    } finally {
      try {
        await connection.query("ROLLBACK");
        reusable = true;
      } catch {
        throw new Error(rollbackFailure);
      }
    }
  } finally {
    if (reusable) connection.release();
    else connection.destroy();
  }
}
