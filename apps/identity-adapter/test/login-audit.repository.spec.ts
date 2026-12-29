import "reflect-metadata";
import mysql from "mysql2/promise";
import { afterEach, expect, it, vi } from "vitest";
import { LoginAuditRepository } from "../src/login-audit.repository.js";

afterEach(() => { vi.restoreAllMocks(); vi.unstubAllEnvs(); });

it("reads a consistent count and page when the database proxy rejects prepared JSON_TABLE statements", async () => {
  vi.stubEnv("IDENTITY_DB_HOST", "test-proxy");
  vi.stubEnv("IDENTITY_DB_USER", "test-user");
  const occurredAt = new Date("2026-09-25T01:00:00Z");
  const connection = {
    // Reproduces the deployed CynosDB error without requiring its private endpoint in CI.
    execute: vi.fn(async () => { throw Object.assign(new Error("Unknown prepared statement id: 1."), { code: "ER_UNKNOWN_STMT_HANDLER" }); }),
    query: vi.fn(async (sql: string) => {
      if (sql.startsWith("SELECT COUNT")) return [[{ total: 21 }]];
      if (sql.startsWith("SELECT e.event_key")) return [[{ eventKey: "login-21", userId: 2, occurredAt, source: "identity-adapter" }]];
      return [[]];
    }),
    commit: vi.fn(), rollback: vi.fn(), release: vi.fn()
  };
  vi.spyOn(mysql, "createPool").mockReturnValue({
    query: vi.fn(async () => [[]]), execute: vi.fn(async () => [[{ exists: 1 }]]),
    getConnection: vi.fn(async () => connection), end: vi.fn()
  } as unknown as ReturnType<typeof mysql.createPool>);
  const repository = new LoginAuditRepository();
  const startAt = new Date("2026-09-25T00:00:00Z");
  const endAt = new Date("2026-09-26T00:00:00Z");
  try {
    await expect(repository.listOrganizationEvents({ userIds: [2, 2], startAt, endAt, page: 2, pageSize: 20 }))
      .resolves.toEqual({ total: 21, events: [{ eventKey: "login-21", userId: 2, occurredAt: occurredAt.toISOString(), source: "identity-adapter" }] });
    expect(connection.query).toHaveBeenCalledWith(expect.stringContaining("SELECT COUNT"), ["[2]", startAt, endAt]);
    expect(connection.query).toHaveBeenCalledWith(expect.stringContaining("LIMIT ? OFFSET ?"), ["[2]", startAt, endAt, 20, 20]);
    expect(connection.commit).toHaveBeenCalledOnce();
    expect(connection.rollback).not.toHaveBeenCalled();
    expect(connection.release).toHaveBeenCalledOnce();
  } finally { await repository.onModuleDestroy(); }
});

it.each(["accounts", "access"])("uses the provisioned audit tables without schema changes in %s", async phase => {
  vi.stubEnv("IDENTITY_SHARED_WRITE_PHASE", phase);
  vi.stubEnv("IDENTITY_DB_HOST", "test-only");
  vi.stubEnv("IDENTITY_DB_USER", "test-user");
  const execute = vi.fn().mockResolvedValue([[]]);
  const query = vi.fn();
  vi.spyOn(mysql, "createPool").mockReturnValue({ execute, query, end: vi.fn() } as unknown as ReturnType<typeof mysql.createPool>);
  const repository = new LoginAuditRepository();
  try {
    await expect(repository.getUserAudit(42)).resolves.toEqual({ stats: null, recentEvents: [] });
    expect(query).not.toHaveBeenCalled();
    expect(execute).toHaveBeenCalledOnce();
    const [sql, params] = execute.mock.calls[0];
    expect(sql).toMatch(/^SELECT /);
    expect(sql).toContain("user_login_stats");
    expect(sql).toContain("auth_login_events");
    expect(params).toEqual(["legacy:42", 42]);
  } finally {
    await repository.onModuleDestroy();
  }
});

function legacyAuditFixture(failure: Error, installedByPeer: boolean) {
  vi.stubEnv("IDENTITY_DB_HOST", "test-only");
  vi.stubEnv("IDENTITY_DB_USER", "test-user");
  vi.stubEnv("IDENTITY_SHARED_WRITE_PHASE", "off");
  let present = false;
  const inspect = () => [present ? [{ COLUMN_NAME: "ip_address" }] : []];
  const execute = vi.fn(async (sql: string) => sql.includes("information_schema") ? inspect() : [[]]);
  const query = vi.fn(async (sql: string) => {
    if (sql.includes("information_schema")) return inspect();
    if (sql.startsWith("ALTER TABLE")) {
      present = installedByPeer;
      throw failure;
    }
    return [[]];
  });
  vi.spyOn(mysql, "createPool").mockReturnValue({ query, execute, end: vi.fn() } as unknown as ReturnType<typeof mysql.createPool>);
  const repository = new LoginAuditRepository();
  return { repository, query, execute, install: () => { present = true; } };
}

it("continues initialization when another instance adds the audit column first", async () => {
  const duplicate = Object.assign(new Error("duplicate column"), { code: "ER_DUP_FIELDNAME" });
  const { repository, query } = legacyAuditFixture(duplicate, true);
  try {
    await expect(repository.getUserAudit(42)).resolves.toEqual({ stats: null, recentEvents: [] });
    expect(query.mock.calls.filter(([sql]) => sql.startsWith("ALTER TABLE"))).toHaveLength(1);
    expect(query.mock.calls.some(([sql]) => sql.includes("CREATE TABLE IF NOT EXISTS user_login_stats"))).toBe(true);
  } finally { await repository.onModuleDestroy(); }
});

it.each(["ER_DUP_FIELDNAME", "ER_TABLEACCESS_DENIED_ERROR"])(
  "propagates %s if the upgrade failed and permits a later request after repair",
  async code => {
    const failure = Object.assign(new Error("column unavailable"), { code });
    const { repository, query, execute, install } = legacyAuditFixture(failure, false);
    try {
      await expect(repository.getUserAudit(42)).rejects.toBe(failure);
      expect(execute.mock.calls.some(([sql]) => sql.includes("user_login_stats"))).toBe(false);
      install();
      await expect(repository.getUserAudit(42)).resolves.toEqual({ stats: null, recentEvents: [] });
      expect(query.mock.calls.filter(([sql]) => sql.startsWith("ALTER TABLE"))).toHaveLength(1);
    } finally { await repository.onModuleDestroy(); }
  }
);
