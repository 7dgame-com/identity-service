import { vi } from "vitest";

export function managedUserPool(query: (sql: string, params: unknown[]) => Promise<unknown>) {
  const events: string[] = [];
  const connection = {
    async query(sql: string, values: unknown[]) {
      if (/^(SET TRANSACTION|START TRANSACTION)/.test(sql)) {
        events.push(sql);
        return [[]];
      }
      events.push("read");
      return query(sql, values);
    },
    commit() { events.push("commit"); },
    rollback() { events.push("rollback"); },
    release() { events.push("release"); }
  };
  const pool = { getConnection: vi.fn(async () => connection), query: vi.fn(query) };
  return { pool, events };
}
