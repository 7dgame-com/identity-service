import type { CampusRole } from "./shared-user-role-policy.js";

export function idOf(value: unknown): number {
  return (typeof value === "number" || typeof value === "string") && /^[1-9]\d*$/.test(String(value)) &&
    Number.isSafeInteger(+value) ? +value : 0;
}

function uniqueIds(input: unknown[]): number[] | undefined {
  if (!input.every(idOf)) return undefined;
  return [...new Set(input.map(Number))];
}

// Organization membership is a set. Campus operations preserve request order.
export function sortedIds(input: unknown): number[] | undefined {
  return Array.isArray(input) ? uniqueIds(input)?.sort((a, b) => a - b) : undefined;
}

function campusIds(value: unknown): unknown {
  if (value == null || (typeof value === "string" && !value.trim())) return [];
  if (typeof value !== "string") return value;
  try {
    const parsed = JSON.parse(value);
    if (Array.isArray(parsed)) return parsed;
  } catch { /* Existing callers can also send comma-separated identifiers. */ }
  return value.trim().split(",");
}

type CampusSelection = { requested: number[]; batch: boolean };
export type CampusCandidate<T> = { user: T; role: CampusRole };

export function parseCampusSelection(userIds: unknown, scope: unknown): CampusSelection | { error: string } {
  const ids = campusIds(userIds);
  if (!Array.isArray(ids)) return { error: "user_ids 必须为数组" };
  const requested = uniqueIds(ids);
  if (!requested) return { error: "user_ids 仅允许正整数" };
  const explicitBatch = typeof scope === "string" && ["batch", "bulk", "all"].includes(scope.trim().toLowerCase());
  return { requested, batch: requested.length !== 1 || explicitBatch };
}

export function selectCampusTargets<T extends { username: string }>(
  { requested, batch }: CampusSelection, manageable: ReadonlyMap<number, CampusCandidate<T>>
) {
  const targets: T[] = [];
  const skipped: { user_id: number; username: string; role: CampusRole; reason: string }[] = [];
  for (const id of requested.length ? requested : manageable.keys()) {
    const candidate = manageable.get(id);
    if (!candidate) return { deniedId: id };
    const { user, role } = candidate;
    if (batch && role !== "user") {
      skipped.push({ user_id: id, username: user.username, role, reason: "统一操作不处理 root/admin/manager 账号" });
    } else targets.push(user);
  }
  return { targets, skipped };
}
