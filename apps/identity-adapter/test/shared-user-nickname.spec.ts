import type { PoolConnection } from "mysql2/promise";
import { describe, expect, it, vi } from "vitest";
import { nicknameValidator } from "../src/shared-user-nickname.js";

describe("shared nickname storage", () => {
  it("checks the legacy column once per batch and sees a later upgrade", async () => {
    const query = vi.fn()
      .mockResolvedValueOnce([[{ charset: "utf8mb3", capacity: 255 }]])
      .mockResolvedValueOnce([[{ charset: "utf8mb4", capacity: 255 }]]);
    const conn = { query } as unknown as PoolConnection;
    const check = nicknameValidator(conn);
    for (const value of [null, undefined, "", "字".repeat(255)]) expect(await check(value)).toBe(true);
    for (const value of [false, "\ud800", "🚲".repeat(256)]) expect(await check(value)).toBe(false);
    expect(query).not.toHaveBeenCalled();
    expect(await check("🚲")).toBe(false);
    expect(await check("𠮷")).toBe(false);
    expect(query).toHaveBeenCalledTimes(1);
    expect(await nicknameValidator(conn)("𠮷".repeat(255))).toBe(true);
    expect(query).toHaveBeenCalledTimes(2);
  });

  it("does not turn an unavailable column into a validation result", async () => {
    const query = vi.fn().mockResolvedValueOnce([[]]).mockRejectedValueOnce(new Error("lookup failed"));
    const check = nicknameValidator({ query } as unknown as PoolConnection);
    await expect(check("𠮷")).rejects.toThrow("Unknown nickname storage");
    await expect(check("𠮷")).rejects.toThrow("lookup failed");
  });
});
