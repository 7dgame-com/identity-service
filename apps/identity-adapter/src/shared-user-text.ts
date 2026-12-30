import type { PoolConnection, RowDataPacket } from "mysql2/promise";

const limit = 255;
const tables = { username: "user", nickname: "user", email: "user", title: "organization" } as const;

// A permissive server can silently replace characters or truncate input.
// Cache only this column's capabilities for the lifetime of one command.
export function textColumnValidator(conn: PoolConnection, field: keyof typeof tables) {
  // Single creation accepts longer names than batch creation. Legacy
  // username columns can be narrower than the usual 255 characters.
  const minCapacity = field === "username" ? 64 : limit;
  let column: { charset: string; capacity: number } | undefined;
  return async (value: unknown): Promise<string | undefined> => {
    if (typeof value !== "string" || /[\uD800-\uDFFF]/u.test(value)) return "必须是一条字符串。";
    if (value.length > 2 * limit || (value.length > limit && [...value].length > limit)) return "只能包含至多255个字符。";
    const supplementary = /[\u{10000}-\u{10ffff}]/u.test(value);
    if (!supplementary && value.length <= minCapacity) return;
    if (!column) {
      const [columns] = await conn.query<RowDataPacket[]>(
        "SELECT CHARACTER_SET_NAME AS charset, CHARACTER_MAXIMUM_LENGTH AS capacity FROM information_schema.COLUMNS " +
        "WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=? AND COLUMN_NAME=?", [tables[field], field]
      );
      const charset = columns[0]?.charset;
      const capacity = Number(columns[0]?.capacity);
      if (!["utf8", "utf8mb3", "utf8mb4"].includes(charset) || !(capacity > 0)) throw new Error("Unknown " + field + " storage");
      column = { charset, capacity };
    }
    if ([...value].length > column.capacity) return "只能包含至多" + column.capacity + "个字符。";
    if (supplementary && column.charset !== "utf8mb4") return "包含当前数据库不支持的字符。";
  };
}

export function accountTextValidator(conn: PoolConnection) {
  const accepts = (field: "username" | "nickname" | "email") => {
    const issue = textColumnValidator(conn, field);
    return async (value: unknown) => value == null || !await issue(value);
  };
  return { username: accepts("username"), nickname: accepts("nickname"), email: accepts("email") };
}

// Null means clear. Undefined signals an invalid supplied type.
export function optionalAccountText(value: unknown): string | null | undefined {
  if (value == null) return null;
  if (typeof value === "string") return value.trim() || null;
}

type ContactFields = Partial<Record<"nickname" | "email", string | null>>;

export async function managedContacts(
  accepts: ReturnType<typeof accountTextValidator>, body: Record<string, unknown>, current?: ContactFields
): Promise<{ fields: ContactFields } | { error: string }> {
  const fields: ContactFields = {};
  for (const key of ["nickname", "email"] as const) {
    if (current && !Object.hasOwn(body, key)) continue;
    const value = optionalAccountText(body[key]);
    const error = key === "email" ? "邮箱无效" : "昵称无效";
    if (value === undefined) return { error };
    if (current && value === current[key]) continue;
    // A normalized match keeps both the original address and its verification.
    if (current && key === "email" && value && value === optionalAccountText(current.email)) continue;
    if (!await accepts[key](value)) return { error };
    fields[key] = value;
  }
  return { fields };
}

export async function organizationTitleErrors(conn: PoolConnection, title: string): Promise<Record<string, string[]>> {
  const issue = title ? await textColumnValidator(conn, "title")(title) : "不能为空。";
  return issue ? { title: ["Title" + issue] } : {};
}
