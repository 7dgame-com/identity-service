import { ServiceUnavailableException } from "@nestjs/common";
import { createHash } from "node:crypto";
import type { Pool, PoolConnection } from "mysql2/promise";
import { withMysqlNamedLock } from "./mysql-named-lock.js";

// The two adapters share the same MySQL writer. Serialize the cooldown read
// and challenge INSERT on one connection, even for a first-time recipient.
export async function withChallengeLock<T>(
  pool: Pool, kind: "verify" | "reset", email: string, run: (conn: PoolConnection) => Promise<T>
): Promise<T> {
  const key = "iam:" + kind + ":" + createHash("sha256").update(email).digest("hex").slice(0, 48);
  const lock = await withMysqlNamedLock(pool, key, 3, run);
  if (!lock.acquired) throw new ServiceUnavailableException("验证码服务繁忙");
  return lock.value;
}
