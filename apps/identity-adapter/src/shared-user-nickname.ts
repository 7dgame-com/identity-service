import type { PoolConnection, RowDataPacket } from "mysql2/promise";

const limit = 255;

// A permissive server can silently replace characters or truncate input.
// Cache column capabilities for one command only, including a batch.
export function nicknameValidator(conn: PoolConnection) {
  let supplementary: boolean | undefined;
  return async (value: unknown): Promise<boolean> => {
    if (value == null) return true;
    if (typeof value !== "string" || value.length > 2 * limit || /[\uD800-\uDFFF]/u.test(value) || [...value].length > limit) return false;
    if (!/[\u{10000}-\u{10ffff}]/u.test(value)) return true;
    if (supplementary === undefined) {
      const [columns] = await conn.query<RowDataPacket[]>(
        "SELECT CHARACTER_SET_NAME AS charset FROM information_schema.COLUMNS " +
        "WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='user' AND COLUMN_NAME='nickname'"
      );
      const charset = columns[0]?.charset;
      if (!["utf8", "utf8mb3", "utf8mb4"].includes(charset)) throw new Error("Unknown nickname storage");
      supplementary = charset === "utf8mb4";
    }
    return supplementary;
  };
}

export const validNickname = (conn: PoolConnection, value: unknown) => nicknameValidator(conn)(value);
