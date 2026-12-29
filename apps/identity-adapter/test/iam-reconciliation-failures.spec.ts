import { describe, expect, it, vi } from "vitest";
import type { IamRepository } from "../src/iam.repository.js";
import { IamService } from "../src/iam.service.js";
import type { JwtIssuerService } from "../src/jwt-issuer.service.js";
import type { LegacyIdentityReader } from "../src/legacy-identity.reader.js";

vi.mock("../src/config.js", () => ({
  loadConfig: () => ({ sharedWritePhase: "off", iam: { reconciliationEnabled: true, reconciliationBatchSize: 2 } })
}));

const run = { dryRun: false, scopes: ["user"], runKey: "iam-failure-fixture" };
const failure = new Error("synthetic private value");

function subject() {
  const permissions = vi.fn();
  const users = [{ id: 1 }, { id: 2 }];
  const reader = {
    isConfigured: () => true,
    withReconciliationSnapshot: vi.fn(async (_selection, work) => work(users, permissions))
  };
  const repository = {
    isConfigured: () => true,
    createReconciliationRun: vi.fn().mockResolvedValue("fixture-attempt"),
    upsertIdentityUserShadow: vi.fn().mockResolvedValue(1),
    readShadowSnapshot: vi.fn().mockResolvedValue({ users: new Map() }),
    finishReconciliationRun: vi.fn()
  };
  const service = new IamService(
    repository as unknown as IamRepository, reader as unknown as LegacyIdentityReader, {} as JwtIssuerService
  );
  return { repository, service, permissions, reader };
}

describe("reconciliation failure handling", () => {
  it("rejects missing explicit users before registering or writing a partial batch", async () => {
    const { repository, service, permissions, reader } = subject();
    await expect(service.reconcile({ ...run, legacyUserIds: [1, 2, 1000] })).rejects.toMatchObject({
      status: 404, response: { code: "IAM_USER_NOT_FOUND" }
    });
    expect(reader.withReconciliationSnapshot).toHaveBeenCalledWith({ ids: [1, 2, 1000] }, expect.any(Function));
    expect(permissions).not.toHaveBeenCalled();
    expect(repository.createReconciliationRun).not.toHaveBeenCalled();
    expect(repository.upsertIdentityUserShadow).not.toHaveBeenCalled();
    expect(repository.finishReconciliationRun).not.toHaveBeenCalled();
  });

  it("records a failed permission read before any shadow writes", async () => {
    const { repository, service, permissions } = subject();
    permissions.mockRejectedValueOnce(failure);
    await expect(service.reconcile({ ...run, scopes: ["user", "permission"] })).rejects.toBe(failure);
    expect(repository.upsertIdentityUserShadow).not.toHaveBeenCalled();
    expect(repository.finishReconciliationRun).toHaveBeenCalledWith(expect.objectContaining({
      status: "failed", sampleCount: 2, metadata: expect.objectContaining({ error: "comparison_failed", shadowWriteCount: 0 })
    }), "fixture-attempt", []);
  });

  it("closes the registered attempt if releasing its source snapshot fails", async () => {
    const { repository, service, reader, permissions } = subject();
    reader.withReconciliationSnapshot.mockImplementationOnce(async (_selection, work) => {
      await work([{ id: 1 }], permissions);
      throw failure;
    });
    await expect(service.reconcile(run)).rejects.toBe(failure);
    expect(repository.upsertIdentityUserShadow).not.toHaveBeenCalled();
    expect(permissions).not.toHaveBeenCalled();
    expect(repository.finishReconciliationRun).toHaveBeenCalledWith(expect.objectContaining({
      status: "failed", sampleCount: 1, metadata: expect.objectContaining({ shadowWriteCount: 0 })
    }), "fixture-attempt", []);
  });

  it.each(["shadow", "comparison", "result"])("closes a failed %s stage and records confirmed work only", async stage => {
    const { repository, service } = subject();
    if (stage === "shadow") repository.upsertIdentityUserShadow.mockResolvedValueOnce(1).mockRejectedValueOnce(failure);
    if (stage === "comparison") repository.readShadowSnapshot.mockRejectedValueOnce(failure);
    if (stage === "result") repository.finishReconciliationRun.mockRejectedValueOnce(failure);
    await expect(service.reconcile(run)).rejects.toBe(failure);
    const failed = repository.finishReconciliationRun.mock.calls.at(-1)?.[0];
    expect(failed).toMatchObject({
      runKey: run.runKey, status: "failed", sampleCount: 2,
      metadata: { shadowWriteCount: stage === "shadow" ? 1 : 2, error: stage + "_failed" }
    });
    expect(JSON.stringify(failed)).not.toContain(failure.message);
  });

  it("keeps the initiating exception if recording the failure also fails", async () => {
    const { repository, service } = subject();
    repository.readShadowSnapshot.mockRejectedValueOnce(failure);
    repository.finishReconciliationRun.mockRejectedValueOnce(new Error("secondary failure"));
    await expect(service.reconcile(run)).rejects.toBe(failure);
    expect(repository.finishReconciliationRun).toHaveBeenCalledOnce();
  });

  it("never completes a run on behalf of a failed registration or a dry run", async () => {
    const { repository, service } = subject();
    repository.createReconciliationRun.mockRejectedValueOnce(failure);
    await expect(service.reconcile(run)).rejects.toBe(failure);
    repository.readShadowSnapshot.mockRejectedValueOnce(failure);
    await expect(service.reconcile({ ...run, dryRun: true })).rejects.toBe(failure);
    expect(repository.createReconciliationRun).toHaveBeenCalledOnce();
    expect(repository.upsertIdentityUserShadow).not.toHaveBeenCalled();
    expect(repository.finishReconciliationRun).not.toHaveBeenCalled();
  });
});
