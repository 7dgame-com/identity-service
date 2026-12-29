import { describe, expect, it, vi } from "vitest";
import { IamRepository } from "../src/iam.repository.js";
import { LoginAuditRepository } from "../src/login-audit.repository.js";
import { PluginUserTemporaryAuthorizationRepository } from "../src/plugin-user-temporary-authorization.repository.js";
import { InvitationIdentityRepository } from "../src/invitation-identity.repository.js";

vi.mock("../src/config.js", () => ({ loadConfig: () => ({ identityDb: {}, legacyWriteDb: {}, sharedWritePhase: "accounts" }) }));

function fixture() {
  const connection = {
    beginTransaction: vi.fn(), commit: vi.fn(), rollback: vi.fn(),
    execute: vi.fn().mockResolvedValue([{}]), query: vi.fn().mockResolvedValue([[]]),
    release: vi.fn(), destroy: vi.fn()
  };
  const pool = { query: vi.fn(), getConnection: vi.fn().mockResolvedValue(connection) };
  const iam = new IamRepository();
  const audit = new LoginAuditRepository();
  Object.defineProperty(iam, "pool", { value: pool });
  Object.defineProperty(audit, "pool", { value: pool });
  const replace = () => iam.replaceSubjectAssignments({
    identityUserId: "test-account", legacyUserId: 7, policyChecksum: "a".repeat(64),
    source: "test", assignments: [{ itemName: "user", itemType: "role" }]
  });
  const list = () => audit.listOrganizationEvents({
    userIds: [7], startAt: new Date(0), endAt: new Date(1000), page: 1, pageSize: 10
  });
  return { replace, list, connection, pool };
}

describe("Identity transaction lifecycle", () => {
  it("discards an uncertain role transaction without replacing the original error", async () => {
    const { connection, replace } = fixture();
    const writeError = new Error("assignment unavailable");
    connection.execute.mockResolvedValueOnce([{}]).mockRejectedValueOnce(writeError);
    connection.rollback.mockRejectedValueOnce(new Error("rollback unavailable"));
    await expect(replace()).rejects.toBe(writeError);
    expect(connection.commit).not.toHaveBeenCalled();
    expect(connection.rollback).toHaveBeenCalledOnce();
    expect(connection.destroy).toHaveBeenCalledOnce();
    expect(connection.release).not.toHaveBeenCalled();
  });

  it("returns a clean connection after a successful rollback without replaying the request", async () => {
    const { connection, replace } = fixture();
    const writeError = new Error("assignment unavailable");
    connection.execute.mockRejectedValueOnce(writeError);
    await expect(replace()).rejects.toBe(writeError);
    expect(connection.execute).toHaveBeenCalledOnce();
    expect(connection.rollback).toHaveBeenCalledOnce();
    expect(connection.destroy).not.toHaveBeenCalled();
    expect(connection.release).toHaveBeenCalledOnce();
  });

  it("commits replacements exactly once", async () => {
    const { connection, replace } = fixture();
    await expect(replace()).resolves.toBe(1);
    expect(connection.commit).toHaveBeenCalledOnce();
    expect(connection.rollback).not.toHaveBeenCalled();
    expect(connection.release).toHaveBeenCalledOnce();
  });

  it("discards a failed temporary grant even when rollback also fails", async () => {
    const { pool, connection } = fixture();
    const repo = new PluginUserTemporaryAuthorizationRepository();
    Object.defineProperty(repo, "pool", { value: pool });
    const writeError = new Error("temporary operation interrupted");
    connection.execute.mockRejectedValueOnce(writeError);
    connection.rollback.mockRejectedValueOnce(new Error("rollback unavailable"));
    await expect(repo.grant({
      legacyUserId: 7, routes: [], role: null, runKey: "test", grantedAt: "test", expiresAt: "test"
    })).rejects.toBe(writeError);
    expect(connection.destroy).toHaveBeenCalledOnce();
    expect(connection.release).not.toHaveBeenCalled();
  });

  it("discards a failed invitation rollback without attempting a second reservation", async () => {
    const { pool, connection } = fixture();
    const repo = new InvitationIdentityRepository();
    Object.defineProperty(repo, "pool", { value: pool });
    const rollbackError = new Error("rollback unavailable");
    const reserve = vi.fn().mockResolvedValue(false);
    connection.execute.mockResolvedValueOnce([{}]).mockResolvedValueOnce([[{ inviteCode: "demo" }]]);
    connection.rollback.mockRejectedValueOnce(rollbackError);
    await expect(repo.create({
      inviteCode: "demo", quota: 1, remaining: 1, expiresAt: 2000000000, creatorLegacyUserId: 7,
      creatorName: "test", note: "", legacyCreatedAt: 1777000000, source: "test"
    }, reserve)).rejects.toBe(rollbackError);
    expect(reserve).toHaveBeenCalledOnce();
    expect(connection.rollback).toHaveBeenCalledOnce();
    expect(connection.destroy).toHaveBeenCalledOnce();
    expect(connection.release).not.toHaveBeenCalled();
  });

  it("does not replay a write if commit fails", async () => {
    const { connection, replace } = fixture();
    const commitError = new Error("commit unavailable");
    connection.commit.mockRejectedValueOnce(commitError);
    await expect(replace()).rejects.toBe(commitError);
    expect(connection.beginTransaction).toHaveBeenCalledOnce();
    expect(connection.commit).toHaveBeenCalledOnce();
    expect(connection.rollback).toHaveBeenCalledOnce();
    expect(connection.release).toHaveBeenCalledOnce();
  });

  it("discards a connection if starting the snapshot fails after setting transaction isolation", async () => {
    const { connection, list } = fixture();
    const startError = new Error("snapshot unavailable");
    connection.query.mockResolvedValueOnce([[]]).mockRejectedValueOnce(startError);
    await expect(list()).rejects.toBe(startError);
    expect(connection.query).toHaveBeenCalledTimes(2);
    expect(connection.destroy).toHaveBeenCalledOnce();
    expect(connection.release).not.toHaveBeenCalled();
  });
});
