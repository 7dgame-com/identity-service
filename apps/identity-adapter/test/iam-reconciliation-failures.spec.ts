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
  const reader = {
    isConfigured: () => true,
    listUsers: async () => [{ id: 1 }, { id: 2 }]
  };
  const repository = {
    isConfigured: () => true,
    createReconciliationRun: vi.fn().mockResolvedValue("fixture-attempt"),
    upsertIdentityUserShadow: vi.fn().mockResolvedValue(1),
    getIdentityUserByLegacyId: vi.fn().mockResolvedValue(null),
    finishReconciliationRun: vi.fn()
  };
  const service = new IamService(
    repository as unknown as IamRepository, reader as unknown as LegacyIdentityReader, {} as JwtIssuerService
  );
  return { repository, service };
}

describe("reconciliation failure handling", () => {
  it.each(["shadow", "comparison", "result"])("closes a failed %s stage and records confirmed work only", async stage => {
    const { repository, service } = subject();
    if (stage === "shadow") repository.upsertIdentityUserShadow.mockResolvedValueOnce(1).mockRejectedValueOnce(failure);
    if (stage === "comparison") repository.getIdentityUserByLegacyId.mockRejectedValueOnce(failure);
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
    repository.getIdentityUserByLegacyId.mockRejectedValueOnce(failure);
    repository.finishReconciliationRun.mockRejectedValueOnce(new Error("secondary failure"));
    await expect(service.reconcile(run)).rejects.toBe(failure);
    expect(repository.finishReconciliationRun).toHaveBeenCalledOnce();
  });

  it("never completes a run on behalf of a failed registration or a dry run", async () => {
    const { repository, service } = subject();
    repository.createReconciliationRun.mockRejectedValueOnce(failure);
    await expect(service.reconcile(run)).rejects.toBe(failure);
    repository.getIdentityUserByLegacyId.mockRejectedValueOnce(failure);
    await expect(service.reconcile({ ...run, dryRun: true })).rejects.toBe(failure);
    expect(repository.createReconciliationRun).toHaveBeenCalledOnce();
    expect(repository.upsertIdentityUserShadow).not.toHaveBeenCalled();
    expect(repository.finishReconciliationRun).not.toHaveBeenCalled();
  });
});
