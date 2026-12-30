import { describe, expect, it } from "vitest";
import { IamRepository } from "../src/iam.repository.js";
import { LegacyIdentityReader } from "../src/legacy-identity.reader.js";
import { managedUserPool } from "./managed-user-pool.js";

function fixture(source: "legacy" | "identity", total = 47) {
  const queries: { sql: string; values: unknown[] }[] = [];
  const { pool, events } = managedUserPool(async (sql, values) => {
    if (sql.startsWith("SHOW TABLES")) return [[{}]];
    queries.push({ sql: sql.replace(/\s+/g, " ").trim(), values });
    return [sql.includes("COUNT(*)") ? [{ total: String(total) }] : []];
  });
  const prototype = source === "legacy" ? LegacyIdentityReader.prototype : IamRepository.prototype;
  const reader: LegacyIdentityReader | IamRepository = Object.assign(Object.create(prototype), { pool });
  return { reader, queries, pool, events };
}

describe.each(["legacy", "identity"] as const)("%s managed user list", (source) => {
  it("counts and selects the page on one read-only connection", async () => {
    const { reader, pool, events } = fixture(source);
    await reader.listManagedUsers({ page: 1, pageSize: 20 });
    expect(pool.getConnection).toHaveBeenCalledTimes(1);
    expect(pool.query).not.toHaveBeenCalled();
    expect(events).toEqual([
      "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ", "START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY",
      ...Array(source === "identity" ? 3 : 2).fill("read"), "commit", "release"
    ]);
  });

  it("breaks ties by public ID in the same direction and preserves the source's sort mapping", async () => {
    const id = source === "legacy" ? "u.id" : "legacy_user_id";
    for (const order of ["asc", "desc"] as const) {
      const direction = order.toUpperCase();
      for (const sort of ["id", "username", "nickname", "email", "created_at", "roles", "unlisted"]) {
        const { reader, queries } = fixture(source);
        const result = await reader.listManagedUsers({ page: 2, pageSize: 17, order, sort, search: "abc", status: 0 });
        const { sql, values } = queries[1];
        const suffix = id + " " + direction + " LIMIT 17 OFFSET 17";
        if (sort === "roles" && source === "legacy") {
          expect(sql).toContain("MAX(CASE aa.item_name");
          expect(sql).toMatch(/JOIN auth_item .*type\s*=\s*1/);
          expect(sql).toMatch(/aa\.user_id\s*=\s*CAST\(u\.id AS CHAR CHARACTER SET ascii\)/);
          expect(sql).not.toContain("GROUP BY u.id");
          expect(sql.endsWith(" " + direction + ", " + suffix)).toBe(true);
        } else if (["id", "unlisted", "roles"].includes(sort)) {
          expect(sql.endsWith("ORDER BY " + suffix)).toBe(true);
        } else {
          const column = source === "legacy" ? "u." + sort : sort === "nickname" ? "username" : sort;
          expect(sql.endsWith("ORDER BY " + column + " " + direction + ", " + suffix)).toBe(true);
        }
        expect(values).toEqual(["%abc%", "%abc%", source === "legacy" ? 0 : "inactive"]);
        expect(values).toEqual(queries[0].values);
        expect(result).toEqual({ users: [], page: 2, pageSize: 17, total: 47, totalPages: 3 });
      }
    }
  });

  it("does not pass a past-the-end or unrepresentable offset to MySQL", async () => {
    for (const [page, total] of [[1, 0], [2, 100], [1e20, 101]]) {
      const { reader, queries } = fixture(source, total);
      expect(await reader.listManagedUsers({ page, pageSize: 110 })).toEqual({
        users: [], page, pageSize: 100, total, totalPages: Math.ceil(total / 100)
      });
      expect(queries).toHaveLength(1);
    }
  });
});

describe.each(["legacy", "identity"] as const)("%s user search", source => {
  it("treats LIKE wildcards and the escape character as literal search text in both queries", async () => {
    for (const [search, pattern] of [
      ["  student_1 ", "%student\\_1%"], ["50%", "%50\\%%"], ["room\\north", "%room\\\\north%"],
      ["a%b_c\\d", "%a\\%b\\_c\\\\d%"], ["O'Reilly", "%O'Reilly%"], ["0", "%0%"]
    ]) {
      const { reader, queries } = fixture(source);
      await reader.listManagedUsers({ page: 1, pageSize: 10, search, status: 10 });
      expect(queries).toHaveLength(2);
      for (const { sql, values } of queries) {
        expect(sql).toMatch(/username LIKE \? OR (u\.)?email LIKE \?/);
        expect(values).toEqual([pattern, pattern, source === "legacy" ? 10 : "active"]);
      }
    }
  });

  it("keeps the current behavior for an omitted or blank query", async () => {
    for (const search of [undefined, "", "   "]) {
      const { reader, queries } = fixture(source);
      await reader.listManagedUsers({ page: 1, pageSize: 10, search });
      for (const { sql, values } of queries) {
        expect(sql).not.toContain("LIKE");
        expect(values).toEqual([]);
      }
    }
  });
});
