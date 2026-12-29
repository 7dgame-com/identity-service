import type { PoolConnection, RowDataPacket } from "mysql2/promise";

const limit = 255;
const tables = { nickname: "user", title: "organization" } as const;

// A permissive server can silently replace characters or truncate input.
// Cache only this column's capabilities for the lifetime of one command.
export function textColumnValidator(conn: PoolConnection, field: keyof typeof tables) {
  let supplementary: boolean | undefined;
  return async (value: unknown): Promise<string | undefined> => {
    if (typeof value !== "string" || /[\uD800-\uDFFF]/u.test(value)) return "必须是一条字符串。";
    if (value.length > 2 * limit || (value.length > limit && [...value].length > limit)) return "只能包含至多255个字符。";
    if (!/[\u{10000}-\u{10ffff}]/u.test(value)) return;
    if (supplementary === undefined) {
      const [columns] = await conn.query<RowDataPacket[]>(
        "SELECT CHARACTER_SET_NAME AS charset FROM information_schema.COLUMNS " +
        "WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=? AND COLUMN_NAME=?", [tables[field], field]
      );
      const charset = columns[0]?.charset;
      if (!["utf8", "utf8mb3", "utf8mb4"].includes(charset)) throw new Error("Unknown " + field + " storage");
      supplementary = charset === "utf8mb4";
    }
    if (!supplementary) return "包含当前数据库不支持的字符。";
  };
}

export async function organizationTitleErrors(conn: PoolConnection, title: string): Promise<Record<string, string[]>> {
  const issue = title ? await textColumnValidator(conn, "title")(title) : "不能为空。";
  return issue ? { title: ["Title" + issue] } : {};
}
