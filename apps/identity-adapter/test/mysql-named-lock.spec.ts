import type { Pool } from "mysql2/promise";
import { expect, it, vi } from "vitest";
import { IamOrganizationWriteRepository } from "../src/iam-organization-write.repository.js";
import { withChallengeLock } from "../src/shared-challenge-lock.js";

vi.mock("../src/config.js", () => ({ loadConfig: () => ({ identityDb: {} }) }));

function fixture() {
  const connection = { execute: vi.fn(), release: vi.fn(), destroy: vi.fn() };
  const pool = { getConnection: async () => connection } as unknown as Pool;
  const repository = new IamOrganizationWriteRepository();
  Object.defineProperty(repository, "pool", { value: pool });
  const run = vi.fn(async () => "done");
  const calls = {
    subject: () => repository.withCandidateMaterializationSubjectLock(12, run),
    batch: () => repository.withCandidateMaterializationBatchLock(run),
    verify: () => withChallengeLock(pool, "verify", "user@example.invalid", run),
    reset: () => withChallengeLock(pool, "reset", "user@example.invalid", run)
  };
  return { connection, run, calls };
}

it.each(["subject", "batch", "verify", "reset"] as const)("discards the %s connection if acquisition is uncertain", async type => {
  const { connection, calls, run } = fixture();
  const failure = new Error("lost acquisition acknowledgement");
  connection.execute.mockRejectedValueOnce(failure);
  await expect(calls[type]()).rejects.toBe(failure);
  expect(run).not.toHaveBeenCalled();
  expect(connection.destroy).toHaveBeenCalledOnce();
  expect(connection.release).not.toHaveBeenCalled();
});

it.each([null, 0])("keeps a completed challenge result but discards the connection when unlock returns %s", async released => {
  const { connection, calls, run } = fixture();
  connection.execute.mockResolvedValueOnce([[{ acquired: 1 }]]).mockResolvedValueOnce([[{ released }]]);
  await expect(calls.verify()).resolves.toBe("done");
  expect(run).toHaveBeenCalledOnce();
  expect(connection.destroy).toHaveBeenCalledOnce();
  expect(connection.release).not.toHaveBeenCalled();
});

it("preserves the caller's error if release also fails", async () => {
  const { connection, calls, run } = fixture();
  const cause = new Error("operation failed");
  connection.execute.mockResolvedValueOnce([[{ acquired: 1 }]]).mockRejectedValueOnce(new Error("unlock failed"));
  run.mockRejectedValueOnce(cause);
  await expect(calls.subject()).rejects.toBe(cause);
  expect(connection.destroy).toHaveBeenCalledOnce();
  expect(connection.release).not.toHaveBeenCalled();
});

it("keeps the busy responses and reuses a connection only on a confirmed timeout", async () => {
  const { connection, calls, run } = fixture();
  connection.execute.mockResolvedValue([[{ acquired: 0 }]]);
  await expect(calls.batch()).resolves.toEqual({ acquired: false });
  await expect(calls.reset()).rejects.toMatchObject({ status: 503 });
  expect(run).not.toHaveBeenCalled();
  expect(connection.execute).toHaveBeenCalledTimes(2);
  expect(connection.release).toHaveBeenCalledTimes(2);
  expect(connection.destroy).not.toHaveBeenCalled();
});

it("keeps the busy response but discards the session on a NULL lock result", async () => {
  const { connection, calls, run } = fixture();
  connection.execute.mockResolvedValueOnce([[{ acquired: null }]]);
  await expect(calls.verify()).rejects.toMatchObject({ status: 503 });
  expect(run).not.toHaveBeenCalled();
  expect(connection.destroy).toHaveBeenCalledOnce();
  expect(connection.release).not.toHaveBeenCalled();
});

it.each([
  ["subject", 0], ["batch", 0], ["verify", 3], ["reset", 3]
] as const)("keeps the %s timeout and releases the original lock after a successful call", async (type, timeout) => {
  const { connection, calls, run } = fixture();
  connection.execute.mockResolvedValueOnce([[{ acquired: "1" }]]).mockResolvedValueOnce([[{ released: "1" }]]);
  const result = await calls[type]();
  expect(result).toEqual(timeout === 0 ? { acquired: true, value: "done" } : "done");
  expect(run).toHaveBeenCalledOnce();
  const [[, [key, wait]], [, [unlockedKey]]] = connection.execute.mock.calls;
  expect(wait).toBe(timeout);
  expect(unlockedKey).toBe(key);
  expect(connection.release).toHaveBeenCalledOnce();
  expect(connection.destroy).not.toHaveBeenCalled();
});
