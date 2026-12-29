import { allocateInvitation, claimRedisInvitation } from "./invitation-claim.js";
import type { PoolConnection } from "mysql2/promise";
import { invitationQuota, invitationTtl } from "./invitation-input.js";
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
    const quota = invitationQuota(body.quota);
    if (!quota) {
      return { status: 400, body: { code: 4001, message: "可注册人数必须为正整数" } };
    }
    const createdAt = Math.floor(Date.now() / 1000);
    const ttl = invitationTtl(body.expiresIn, createdAt);
    const data = { quota, remaining: quota, expiresAt: createdAt + ttl, creatorId: actorId,
      creatorName: actor.nickname ?? actor.username ?? "", note: typeof body.note === "string" ? body.note : "", createdAt };
    const code = await allocateInvitation(async candidate =>
      await claimRedisInvitation(client, { code: candidate, ...data }, ttl) ? candidate : null);
    if (code) return { status: 200, body: { code: 0, data: { code, ...data } } };
    return { status: 500, body: { code: 5000, message: "创建邀请失败" } };
  } finally {
    client.close();
  }
}
