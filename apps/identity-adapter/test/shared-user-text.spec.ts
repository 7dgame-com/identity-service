import type { PoolConnection } from "mysql2/promise";
import { describe, expect, it, vi } from "vitest";
import { nicknameValidator } from "../src/shared-user-nickname.js";
import { accountTextValidator, organizationTitleErrors } from "../src/shared-user-text.js";

it("uses the actual username width and caches each account column independently", async () => {
  const query = vi.fn().mockResolvedValueOnce([[{ charset: "utf8mb4", capacity: 100 }]])
    .mockResolvedValueOnce([[{ charset: "utf8mb3", capacity: 255 }]]);
  const accepts = accountTextValidator({ query } as unknown as PoolConnection);
  expect(await accepts.username("名".repeat(64))).toBe(true);
  expect(await accepts.email(null)).toBe(true);
  expect(query).not.toHaveBeenCalled();
  expect(await accepts.username("名".repeat(101))).toBe(false);
  expect(await accepts.username("𠮷".repeat(100))).toBe(true);
  expect(await accepts.email("𠮷@a")).toBe(false);
  expect(await accepts.email("📍@b")).toBe(false);
  expect(query.mock.calls.map(([, params]) => params)).toEqual([["user", "username"], ["user", "email"]]);
});

describe("organization title storage", () => {
  it("keeps the title column independent from the nickname column", async () => {
    const query = vi.fn().mockResolvedValueOnce([[{ charset: "utf8mb4", capacity: 255 }]])
      .mockResolvedValueOnce([[{ charset: "utf8mb3", capacity: 255 }]]);
    const conn = { query } as unknown as PoolConnection;
    const nickname = nicknameValidator(conn);
    expect(await nickname("𠮷")).toBe(true);
    expect(await organizationTitleErrors(conn, "课件𠮷")).toEqual({ title: ["Title包含当前数据库不支持的字符。"] });
    expect(await nickname("𠮷")).toBe(true);
    expect(query.mock.calls.map(([, params]) => params)).toEqual([["user", "nickname"], ["organization", "title"]]);
  });

  it("preserves title length and required errors without reading metadata", async () => {
    const query = vi.fn();
    const conn = { query } as unknown as PoolConnection;
    expect(await organizationTitleErrors(conn, "")).toEqual({ title: ["Title不能为空。"] });
    expect(await organizationTitleErrors(conn, "字".repeat(255))).toEqual({});
    expect(await organizationTitleErrors(conn, "字".repeat(256))).toEqual({ title: ["Title只能包含至多255个字符。"] });
    expect(await organizationTitleErrors(conn, "\ud800")).toEqual({ title: ["Title必须是一条字符串。"] });
    expect(query).not.toHaveBeenCalled();
  });
});
