import type { PoolConnection } from "mysql2/promise";
import { describe, expect, it, vi } from "vitest";
import { nicknameValidator } from "../src/shared-user-nickname.js";
import { organizationTitleErrors } from "../src/shared-user-text.js";

describe("organization title storage", () => {
  it("keeps the title column independent from the nickname column", async () => {
    const query = vi.fn().mockResolvedValueOnce([[{ charset: "utf8mb4" }]])
      .mockResolvedValueOnce([[{ charset: "utf8mb3" }]]);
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
