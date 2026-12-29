import { randomUUID } from "node:crypto";
import { Logger } from "@nestjs/common";
import type { Pool, PoolConnection, ResultSetHeader } from "mysql2/promise";
import type {
  IamReconciliationItemInput,
  IamReconciliationRunFinishInput,
  IamReconciliationRunInput
} from "./iam.repository.js";
import { withMysqlTransaction } from "./mysql-transaction.js";

// A run key can be reused while a previous attempt is still comparing users.
// Store the attempt only while running. It is private to the ledger.
export function publicRunMetadata(metadata: unknown): unknown {
  if (!metadata || typeof metadata !== "object" || !("_iamAttempt" in metadata)) return metadata;
  const { _iamAttempt, ...visible } = metadata;
  return visible;
}

export async function startRun(pool: Pool, input: IamReconciliationRunInput): Promise<string> {
  const attempt = randomUUID();
  let readyToCommit = false;
  try {
    await withMysqlTransaction(await pool.getConnection(), async connection => {
      await resetRun(connection, input, attempt);
      readyToCommit = true;
    }, { mode: "read-committed" });
    return attempt;
  } catch (error) {
    // COMMIT may have succeeded even if its acknowledgement was lost.
    // A rolled-back registration cannot match this attempt.
    if (readyToCommit) {
      try {
        await finishRun(pool, {
          runKey: input.runKey, status: "failed", sampleCount: 0, mismatchCount: 0, p0Count: 0, p1Count: 0,
          metadata: { ...input.metadata, shadowWriteCount: 0, error: "registration_failed" }
        }, attempt, []);
      } catch {
        Logger.error("Unable to close an unconfirmed IAM reconciliation", "IamReconciliationLedger");
      }
    }
    throw error;
  }
}

async function resetRun(connection: PoolConnection, input: IamReconciliationRunInput, attempt: string) {
  await connection.execute(
    `INSERT INTO iam_reconciliation_runs
      (run_key, scope, mode, status, started_at, metadata)
     VALUES (?, ?, ?, 'running', ?, ?)
     ON DUPLICATE KEY UPDATE
       scope = VALUES(scope), mode = VALUES(mode), status = 'running',
       started_at = VALUES(started_at), finished_at = NULL,
       sample_count = 0, mismatch_count = 0, p0_count = 0, p1_count = 0,
       metadata = VALUES(metadata)`,
    [input.runKey, input.scope, input.mode, new Date(), JSON.stringify({ ...input.metadata, _iamAttempt: attempt })]
  );
  await connection.execute("DELETE FROM iam_reconciliation_items WHERE run_key = ?", [input.runKey]);
}

async function insertFindings(connection: PoolConnection, runKey: string, items: readonly IamReconciliationItemInput[]) {
  const batchSize = 100;
  for (let start = 0; start < items.length; start += batchSize) {
    const batch = items.slice(start, start + batchSize);
    const placeholders = batch.map(() => "(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)").join(",");
    const values = batch.flatMap(item => [
      runKey, item.scope, item.severity, item.legacySubjectType, item.legacySubjectId,
      item.identitySubjectType, item.identitySubjectId, item.fieldPath, item.legacyValueHash,
      item.identityValueHash, item.message, JSON.stringify(item.metadata ?? {})
    ]);
    const [result] = await connection.execute<ResultSetHeader>(
      `INSERT INTO iam_reconciliation_items
        (run_key, scope, severity, legacy_subject_type, legacy_subject_id,
         identity_subject_type, identity_subject_id, field_path, legacy_value_hash,
         identity_value_hash, message, metadata)
       VALUES ${placeholders}`, values
    );
    if (result.affectedRows !== batch.length) throw new Error("Incomplete reconciliation findings");
  }
}

export async function finishRun(
  pool: Pool,
  input: IamReconciliationRunFinishInput,
  attempt: string,
  items: readonly IamReconciliationItemInput[]
): Promise<void> {
  await withMysqlTransaction(await pool.getConnection(), async connection => {
    const [result] = await connection.execute<ResultSetHeader>(
      `UPDATE iam_reconciliation_runs
          SET status = ?, finished_at = ?, sample_count = ?, mismatch_count = ?,
              p0_count = ?, p1_count = ?, metadata = ?
        WHERE run_key = ? AND status = 'running'
          AND JSON_UNQUOTE(JSON_EXTRACT(metadata, '$._iamAttempt')) = ?`,
      [
        input.status, new Date(), input.sampleCount, input.mismatchCount, input.p0Count, input.p1Count,
        JSON.stringify(input.metadata ?? {}), input.runKey, attempt
      ]
    );
    // A newer run owns this key, or the previous commit already succeeded.
    // Never overwrite it or append findings from another attempt.
    if (!result.affectedRows) return;
    if (input.status === "succeeded") await insertFindings(connection, input.runKey, items);
  });
}
