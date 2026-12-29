import type { PoolConnection } from "mysql2/promise";
import { textColumnValidator } from "./shared-user-text.js";

export function nicknameValidator(conn: PoolConnection) {
  const issue = textColumnValidator(conn, "nickname");
  return async (value: unknown): Promise<boolean> => value == null || !await issue(value);
}

export const validNickname = (conn: PoolConnection, value: unknown) => nicknameValidator(conn)(value);
