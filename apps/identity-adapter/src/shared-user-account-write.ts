import type { PoolConnection, ResultSetHeader, RowDataPacket } from "mysql2/promise";

type AccountFields = Record<string, string | number | null>;

export class AccountConflict extends Error {
  constructor(readonly field: "username" | "email") {
    super("Account " + field + " already exists");
  }
}

export async function usernameExists(conn: PoolConnection, username: string) {
  const [owners] = await conn.query<RowDataPacket[]>("SELECT id FROM user WHERE username=?", [username]);
  return owners.length > 0;
}

// A concurrent writer may win after preflight. Only an error on the
// account row itself can be attributed to an account identifier. Use the
// database's collation without parsing or exposing the duplicate value.
export async function writeAccountRow(conn: PoolConnection, fields: AccountFields, id?: number) {
  try {
    const [result] = id === undefined
      ? await conn.query<ResultSetHeader>("INSERT INTO user SET ?", [fields])
      : await conn.query<ResultSetHeader>("UPDATE user SET ? WHERE id=?", [fields, id]);
    return result;
  } catch (error) {
    if ((error as { errno?: number })?.errno !== 1062) throw error;
    if (typeof fields.username === "string" && await usernameExists(conn, fields.username)) {
      throw new AccountConflict("username");
    }
    if (typeof fields.email === "string") {
      const [owners] = await conn.query<RowDataPacket[]>("SELECT id FROM user WHERE email=?", [fields.email]);
      if (owners.some(owner => Number(owner.id) !== id)) throw new AccountConflict("email");
    }
    throw error;
  }
}
