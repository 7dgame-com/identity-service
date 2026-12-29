import { randomUUID } from "node:crypto";
import mysql from "mysql2/promise";
import { describe, expect, it } from "vitest";
import { IamRepository, type IamReconciliationItemInput } from "../src/iam.repository.js";
import { mysqlServerKey } from "../src/mysql-server-key.js";
import { safeMysqlTestTarget } from "./mysql-test-target.js";

async function withRun(test: (repository: IamRepository, key: string) => Promise<void>) {
  const target = safeMysqlTestTarget();
  const repository = new IamRepository();
  const key = "reconcile-" + randomUUID();
  try {
    await repository.ensureSchema();
    await test(repository, key);
  } finally {
    await repository.onModuleDestroy();
    const connection = await mysql.createConnection({ ...target, ...mysqlServerKey("IDENTITY_DB") });
    try {
      await connection.execute("DELETE FROM iam_reconciliation_items WHERE run_key = ?", [key]);
      await connection.execute("DELETE FROM iam_reconciliation_runs WHERE run_key = ?", [key]);
    } finally {
      await connection.end();
    }
  }
}

function findings(runKey: string): IamReconciliationItemInput[] {
  return Array.from({ length: 201 }, (_, index) => ({
    runKey, scope: "permission", severity: index === 200 ? "p1" : "info",
    legacySubjectType: "user", legacySubjectId: String(index + 1),
    identitySubjectType: "user", identitySubjectId: null,
    fieldPath: "permissions", legacyValueHash: null, identityValueHash: null,
    message: "test finding", metadata: {}
  }));
}

const start = { mode: "shadow", scope: "permission", metadata: { source: "test" } };
const success = {
  status: "succeeded" as const, sampleCount: 201, mismatchCount: 1,
  p0Count: 0, p1Count: 1, metadata: { source: "completed" }
};

describe.skipIf(process.env.IDENTITY_TEST_MYSQL !== "1")("IAM reconciliation ledger", () => {
  it("isolates reused run keys and counts all findings beyond the display limit", () => withRun(async (repo, runKey) => {
    const first = await repo.createReconciliationRun({ runKey, ...start });
    const second = await repo.createReconciliationRun({ runKey, ...start });
    expect(first).not.toBe(second);
    await repo.finishReconciliationRun({ runKey, ...success }, first, findings(runKey));
    const pending = await repo.readReconciliationReport(runKey);
    expect(pending?.run.status).toBe("running");
    expect(pending?.run.metadata).toEqual(start.metadata);
    expect(pending?.items).toEqual([]);

    await repo.finishReconciliationRun({ runKey, ...success }, second, findings(runKey));
    // A caller missing the commit acknowledgement cannot mark a completed run failed.
    await repo.finishReconciliationRun({ runKey, ...success, status: "failed" }, second);
    const completed = await repo.readReconciliationReport(runKey);
    expect(completed?.run).toMatchObject(success);
    expect(completed?.items).toHaveLength(200);
    expect(completed?.items.at(-1)?.legacySubjectId).toBe("200");
    expect(completed?.summary).toEqual({ info: 200, p0: 0, p1: 1, p2: 0 });

    await repo.createReconciliationRun({ runKey, ...start });
    expect(await repo.readReconciliationReport(runKey)).toMatchObject({
      run: { status: "running", sampleCount: 0, finishedAt: null }, items: []
    });
  }), 30_000);

  it("rolls back all earlier batches and status if serializing the last finding fails", () => withRun(async (repo, runKey) => {
    const attempt = await repo.createReconciliationRun({ runKey, ...start });
    const items = findings(runKey);
    const invalid = { toJSON() { throw new Error("invalid finding"); } };
    items[200]!.metadata = invalid;
    await expect(repo.finishReconciliationRun({ runKey, ...success }, attempt, items)).rejects.toThrow("invalid finding");
    expect(await repo.readReconciliationReport(runKey)).toMatchObject({
      run: { status: "running", finishedAt: null }, items: []
    });
    await repo.finishReconciliationRun({ runKey, ...success, status: "failed" }, attempt);
    expect(await repo.readReconciliationReport(runKey)).toMatchObject({ run: { status: "failed" }, items: [] });
  }), 30_000);
});
