import { randomBytes } from "node:crypto";
import type { RedisClient } from "./invitation-redis.reader.js";

export interface InvitationClaim {
  code: string;
  quota: number;
  remaining: number;
  expiresAt: number;
  creatorId: number;
  creatorName: string;
  note: string;
  createdAt: number;
}

// Only an explicit collision permits a retry. A lost response may already
// have created the invitation, so a transport failure must reach the caller.
export async function allocateInvitation<T>(reserve: (code: string) => Promise<T | null>): Promise<T | null> {
  for (let attempt = 0; attempt < 4; attempt++) {
    const result = await reserve(randomBytes(4).toString("hex"));
    if (result !== null) return result;
  }
  return null;
}

const claimScript = `
  if redis.call('EXISTS', KEYS[1]) > 0 then return 0 end
  redis.call('HSET', KEYS[1], unpack(ARGV,2))
  if redis.pcall('EXPIRE', KEYS[1], ARGV[1]) ~= 1 then
    redis.call('DEL', KEYS[1])
    return redis.error_reply('Cannot expire invitation')
  end
  return 1`;

export async function claimRedisInvitation(
  client: Pick<RedisClient, "command">, invitation: InvitationClaim, ttl: number
): Promise<boolean> {
  if (!Number.isSafeInteger(ttl) || ttl < 1) throw new Error("Invalid invitation lifetime");
  const { code, ...data } = invitation;
  const result = await client.command("EVAL", claimScript, "1", "invite:" + code, String(ttl),
    ...Object.entries(data).flat().map(String));
  if (result !== 1 && result !== 0) throw new Error("Invalid invitation storage response");
  return result === 1;
}
