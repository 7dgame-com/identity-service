import { randomBytes } from "node:crypto";
import type { PoolConnection } from "mysql2/promise";
import { RedisClient } from "./invitation-redis.reader.js";
import { sharedAction } from "./shared-user-actions.js";
import { authorizeSharedPermission, lockUser } from "./shared-user-permissions.js";

export async function sharedInvitation(
  conn: PoolConnection, redisUrl: string | undefined, action: string,
  actorId: number, body: Record<string, unknown>, device: boolean
) {
  const actor = await lockUser(conn, actorId);
  if (!actor || +actor.status !== 10) return { status: 401, body: { code: 401, message: "需要登录" } };
  const command = sharedAction(action);
  if (device || command?.kind !== "invitation" || !command.permission ||
      !await authorizeSharedPermission(conn, actorId, action, command.permission)) {
    return { status: 403, body: { code: 2003, message: "没有权限执行此操作" } };
  }
  if (!redisUrl) throw new Error("Shared invitation storage unavailable");
  const client = new RedisClient(redisUrl);
  try {
    await client.connect();
    if (command.operation === "delete") {
      const code = typeof body.code === "string" ? body.code : "";
      return code && await client.del("invite:" + code)
        ? { status: 200, body: { code: 0, message: "邀请已撤销" } }
        : { status: 404, body: { code: 4004, message: "邀请码不存在或已过期" } };
    }
    const quota = Math.trunc(Number(typeof body.quota === "string" || typeof body.quota === "number" ? body.quota : 0));
    if (!Number.isSafeInteger(quota) || quota < 1) {
      return { status: 400, body: { code: 4001, message: "可注册人数必须为正整数" } };
    }
    const ttl = Number.isSafeInteger(Number(body.expiresIn)) && Number(body.expiresIn) > 0 ? Number(body.expiresIn) : 604800;
    const createdAt = Math.floor(Date.now() / 1000);
    const data = { quota, remaining: quota, expiresAt: createdAt + ttl, creatorId: actorId,
      creatorName: actor.nickname ?? actor.username ?? "", note: typeof body.note === "string" ? body.note : "", createdAt };
    for (let i = 0; i < 4; i++) {
      const code = randomBytes(4).toString("hex");
      const saved = await client.command("EVAL", `
        if redis.call('EXISTS', KEYS[1]) > 0 then return 0 end
        redis.call('HSET', KEYS[1], unpack(ARGV,2))
        return redis.call('EXPIRE', KEYS[1], ARGV[1])`,
        "1", "invite:" + code, String(ttl), ...Object.entries(data).flat().map(String));
      if (saved === 1) return { status: 200, body: { code: 0, data: { code, ...data } } };
    }
    return { status: 500, body: { code: 5000, message: "创建邀请失败" } };
  } finally {
    client.close();
  }
}
