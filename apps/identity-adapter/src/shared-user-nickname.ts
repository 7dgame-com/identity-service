import type { PoolConnection } from "mysql2/promise";
import { accountTextValidator } from "./shared-user-text.js";

export function nicknameValidator(conn: PoolConnection) {
  return accountTextValidator(conn).nickname;
}

export const validNickname = (conn: PoolConnection, value: unknown) => nicknameValidator(conn)(value);
