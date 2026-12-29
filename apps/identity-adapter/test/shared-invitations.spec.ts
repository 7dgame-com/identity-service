import type { PoolConnection } from "mysql2/promise";
import { describe, expect, it, vi } from "vitest";
import { RedisClient } from "../src/invitation-redis.reader.js";
import { sharedInvitation } from "../src/shared-user-invitations.js";

const action = "v1/plugin-user/create-invitation";

function authorizedRequest(body: Record<string, unknown>) {
  const grants = ["@restful/" + action, "user-management.manage-invitations"].map(name => ({ name, item_name: name }));
  const query = vi.fn().mockResolvedValueOnce([[{ id: 9, nickname: "teacher", status: 10 }]]).mockResolvedValueOnce([grants]);
  const conn = { query } as unknown as PoolConnection;
  vi.spyOn(RedisClient.prototype, "connect").mockResolvedValue(undefined);
  const command = vi.spyOn(RedisClient.prototype, "command").mockResolvedValue(1);
  return { command, create: () => sharedInvitation(conn, "redis://localhost", action, 9, body, false) };
}

describe("shared invitation parameters", () => {
  it.each([
    [60.9, 60], [" 3e2 ", 300], ["60.9", 60], ["0x10", 604800], ["2days", 604800],
    [true, 604800], [[60], 604800], [{ toString: null }, 604800], [Number.MAX_SAFE_INTEGER, 604800]
  ] as const)("sends a bounded TTL to Redis for %j", async (expiresIn, expected) => {
    const { command, create } = authorizedRequest({ quota: "2", expiresIn });
    const result = await create();
    expect(result).toMatchObject({ status: 200, body: { code: 0, data: { quota: 2, remaining: 2, creatorName: "teacher" } } });
    expect(command).toHaveBeenCalledTimes(1);
    const [op, script, keyCount, key, ttl, ...args] = command.mock.calls[0];
    expect([op, keyCount, ttl]).toEqual(["EVAL", "1", String(expected)]);
    expect(key).toMatch(/^invite:[0-9a-f]{8}$/);
    expect(script).toMatch(/EXISTS.*return 0[\s\S]*HSET[\s\S]*EXPIRE/);
    const field = (name: string) => Number(args[args.indexOf(name) + 1]);
    expect(field("expiresAt") - field("createdAt")).toBe(expected);
  });

  it.each(["0x10", "0b11", "3days", "2147483648", "9".repeat(24)])("rejects invalid quota %s before writing", async quota => {
    const { command, create } = authorizedRequest({ quota });
    expect(await create()).toEqual({ status: 400, body: { code: 4001, message: "可注册人数必须为正整数" } });
    expect(command).not.toHaveBeenCalled();
  });
});

describe("invitation reservation", () => {
  it("returns the successful code after a confirmed collision", async () => {
    const { command, create } = authorizedRequest({ quota: 3, expiresIn: 90 });
    command.mockResolvedValueOnce(0).mockResolvedValueOnce(1);
    const result = await create();
    expect(command).toHaveBeenCalledTimes(2);
    expect(result).toMatchObject({ status: 200, body: { data: { code: command.mock.calls[1][3].slice(7) } } });
  });

  it("reports failure after four confirmed collisions", async () => {
    const failure = authorizedRequest({ quota: 3 });
    failure.command.mockResolvedValue(0);
    expect(await failure.create()).toEqual({ status: 500, body: { code: 5000, message: "创建邀请失败" } });
    expect(failure.command).toHaveBeenCalledTimes(4);
  });

  it("does not retry an ambiguous Redis response", async () => {
    const { command, create } = authorizedRequest({ quota: 1 });
    command.mockResolvedValue(null);
    await expect(create()).rejects.toThrow("Invalid invitation storage response");
    expect(command).toHaveBeenCalledOnce();
  });
});
