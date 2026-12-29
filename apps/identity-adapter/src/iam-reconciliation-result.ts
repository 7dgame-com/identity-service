import type { IamReconciliationRunRow, IamReconciliationSeveritySummary } from "./iam.repository.js";

export function reconciliationCounts(counts: IamReconciliationSeveritySummary) {
  return {
    mismatchCount: counts.p0 + counts.p1 + counts.p2,
    p0Count: counts.p0,
    p1Count: counts.p1,
    p2Count: counts.p2,
    infoCount: counts.info
  };
}

// Recent rows only carry the persisted counters. A full report also checks
// the complete set of findings, including those outside its display limit.
export function reconciliationPassed(
  run: IamReconciliationRunRow,
  counts?: IamReconciliationSeveritySummary | null
): boolean {
  if (run.status !== "succeeded" || run.p0Count !== 0 || run.p1Count !== 0) return false;
  if (counts === undefined) return true;
  return counts !== null && counts.p0 === 0 && counts.p1 === 0;
}
