import { ServiceUnavailableException, UnauthorizedException } from "@nestjs/common";
import type { IdentityConfig } from "./config.js";
import { RedisClient } from "./invitation-redis.reader.js";

function expired() {
  return new UnauthorizedException({ code: "SESSION_REVOKED", message: "登录已失效，请重新登录" });
}

export function jwtSessionVersion(value: unknown): number {
  if (value === undefined) return 0;
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) throw expired();
  return value;
}

// The existing session_id column binds the refresh token to its original version.
// Pre-cutover base64url identifiers contain no dots and always belong to version 0.
export function storedSessionVersion(id: string): number {
  if (!id.includes(".")) return 0;
  const match = /^sv1\.(0|[1-9]\d*)\.[a-zA-Z0-9_-]+$/.exec(id);
  if (!match) throw expired();
  return jwtSessionVersion(Number(match[1]));
}

export async function sharedSessionVersion(config: IdentityConfig, uid: number, expected?: number): Promise<number> {
  if (config.sharedWritePhase === "off") return 0;
  if (!Number.isSafeInteger(uid) || uid < 1) throw expired();
  const url = config.invitationDiagnostics.redisUrl;
  let client: RedisClient | undefined;
  let version: number;
  try {
    if (!url) throw new Error();
    const parsed = new URL(url);
    if (parsed.protocol !== "redis:" || !/^\/?\d*$/.test(parsed.pathname)) throw new Error();
    client = new RedisClient(url);
    await client.connect();
    const value = await client.command("GET", "auth:session-version:v1:" + uid);
    if (value !== null && (typeof value !== "string" || !/^(0|[1-9]\d*)$/.test(value))) throw new Error();
    version = value === null ? 0 : Number(value);
    if (!Number.isSafeInteger(version)) throw new Error();
  } catch {
    throw new ServiceUnavailableException({ code: "SESSION_VERSION_UNAVAILABLE", message: "登录状态暂时无法验证，请稍后重试" });
  } finally {
    client?.close();
  }
  if (expected !== undefined && expected !== version) throw expired();
  return version;
}
