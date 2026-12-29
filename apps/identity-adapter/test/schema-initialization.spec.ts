import { describe, expect, it, vi } from "vitest";
import { InvitationIdentityRepository } from "../src/invitation-identity.repository.js";
import { IamRepository } from "../src/iam.repository.js";

vi.mock("../src/config.js", () => ({ loadConfig: () => ({ identityDb: {} }) }));

describe("repository schema initialization", () => {
  it("shares a partial failure, then prepares both tables once for the next group of reads", async () => {
    const transient = new Error("connection lost");
    const query = vi.fn().mockResolvedValue([]).mockResolvedValueOnce([]).mockRejectedValueOnce(transient);
    const execute = vi.fn().mockResolvedValue([[]]);
    const repo = new InvitationIdentityRepository();
    Object.defineProperty(repo, "pool", { value: { query, execute } });

    const read = () => Promise.allSettled([repo.listActive(), repo.findByCodes(["test"])]);
    expect(await read()).toEqual(Array(2).fill({ status: "rejected", reason: transient }));
    expect(query).toHaveBeenCalledTimes(2);
    expect(execute).not.toHaveBeenCalled();

    expect(await read()).toEqual(Array(2).fill({ status: "fulfilled", value: [] }));
    expect(query).toHaveBeenCalledTimes(4);
    expect(query.mock.calls.slice(2)).toEqual(query.mock.calls.slice(0, 2));
    expect(execute).toHaveBeenCalledTimes(2);
    await repo.listActive();
    expect(query).toHaveBeenCalledTimes(4);
    expect(execute).toHaveBeenCalledTimes(3);
  });

  it("does not repeat initialization or replay a query when a business operation fails", async () => {
    const lost = new Error("read failed");
    const query = vi.fn().mockResolvedValue([]);
    const execute = vi.fn().mockRejectedValueOnce(lost).mockResolvedValue([[]]);
    const repo = new InvitationIdentityRepository();
    Object.defineProperty(repo, "pool", { value: { query, execute } });

    await expect(repo.listActive()).rejects.toBe(lost);
    expect(execute).toHaveBeenCalledOnce();
    await expect(repo.listActive()).resolves.toEqual([]);
    expect(execute).toHaveBeenCalledTimes(2);
    expect(query).toHaveBeenCalledTimes(2);
  });

  it("keeps repeated failures local to one IAM repository and does not retry inside the request", async () => {
    const first = new Error("first failure");
    const second = new Error("second failure");
    const query = vi.fn().mockResolvedValue([]).mockRejectedValueOnce(first).mockRejectedValueOnce(second);
    const healthy = new IamRepository();
    const recovering = new IamRepository();
    const otherQuery = vi.fn().mockResolvedValue([]);
    Object.defineProperty(healthy, "pool", { value: { query: otherQuery } });
    Object.defineProperty(recovering, "pool", { value: { query } });

    await expect(recovering.ensureSchema()).rejects.toBe(first);
    expect(query).toHaveBeenCalledTimes(1);
    await healthy.ensureSchema();
    expect(otherQuery).toHaveBeenCalled();
    await expect(recovering.ensureSchema()).rejects.toBe(second);
    expect(query).toHaveBeenCalledTimes(2);
    await Promise.all([recovering.ensureSchema(), recovering.ensureSchema()]);
    await healthy.ensureSchema();
    expect(query.mock.calls.slice(2)).toEqual(otherQuery.mock.calls);
  });
});
