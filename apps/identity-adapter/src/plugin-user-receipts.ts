import type { PluginUserWriteRoute } from "./plugin-user-write-operation.repository.js";

type Fields = Record<string, unknown>;
export type UserReceipt = { id: number; submitted: Fields; returned: Fields };
type Match = { rows: UserReceipt[]; skippedReason?: "legacy-user-id-missing" | "legacy-batch-incomplete" };

function fields(value: unknown): Fields {
  return value && typeof value === "object" && !Array.isArray(value) ? value as Fields : {};
}

function integer(value: unknown): number | null {
  const n = typeof value === "string" && /^\d+$/.test(value.trim()) ? Number(value) : value;
  return typeof n === "number" && Number.isSafeInteger(n) && n >= 0 ? n : null;
}

// A missing ID permits a request fallback for an existing account. Invalid
// or conflicting IDs must never fall through to a different account.
function userId(row: Fields): number | undefined | null {
  let id: number | undefined;
  for (const key of ["id", "user_id", "userId", "legacy_user_id", "legacyUserId"]) {
    if (!Object.hasOwn(row, key)) continue;
    const found = integer(row[key]);
    if (!found || (id !== undefined && found !== id)) return null;
    id = found;
  }
  return id;
}

export function matchUserReceipts(route: PluginUserWriteRoute, body: unknown, reply: unknown): Match {
  const submitted = fields(body);
  const envelope = fields(reply);
  const returned = fields(envelope.data);
  if (route === "batch-create-users") return matchBatch(submitted, returned, envelope);

  const assigned = userId(returned);
  const target = route === "update-user" || route === "delete-user" ? userId(submitted) : undefined;
  const id = assigned === undefined ? target : assigned;
  if (!id || (target !== undefined && target !== id) || returned.success === false) {
    return { rows: [], skippedReason: "legacy-user-id-missing" };
  }
  return { rows: [{ id, submitted, returned }] };
}

function username(row: Fields): string {
  return typeof row.username === "string" ? row.username.trim() : "";
}

function records(body: Fields): unknown {
  return body.users ?? body.items ?? body.list ?? body.results;
}

// Some historical replies only have data, without code or success.
export function hasUserReceipt(reply: unknown, batch: boolean): boolean {
  const envelope = fields(reply);
  const data = fields(envelope.data);
  return batch ? Array.isArray(records(data) ?? records(envelope)) : !!userId(data);
}

// Legacy acknowledgements can omit the target. When present, all aliases
// in the account row must agree with the one account being modified.
export function receiptMatchesTarget(reply: unknown, expected: number): boolean {
  const id = userId(fields(fields(reply).data));
  return id === undefined || id === expected;
}

function matchBatch(body: Fields, data: Fields, envelope: Fields): Match {
  const users = Array.isArray(body.users) ? body.users.map(fields) : [];
  const replies = records(data) ?? records(envelope);
  if (!Array.isArray(replies) || !replies.length) return { rows: [], skippedReason: "legacy-user-id-missing" };

  const names = new Map<string, number | null>();
  users.forEach((user, i) => {
    const name = username(user);
    if (name) names.set(name, names.has(name) ? null : i);
  });
  const ids = new Map<number, number>();
  const indexes = new Map<number, number>();
  const candidates: (UserReceipt & { index: number })[] = [];
  let expected = 0;
  for (const [position, value] of replies.entries()) {
    const returned = fields(value);
    if (returned.success === false) continue;
    expected++;
    const id = userId(returned);
    if (id) ids.set(id, (ids.get(id) ?? 0) + 1);

    // The PHP and Node APIs return the original index. Older formats may
    // return just successful rows, in a different order.
    const name = username(returned);
    const positional = replies.length === users.length ? position : null;
    const index = Object.hasOwn(returned, "index") ? integer(returned.index)
      : name && names.has(name) ? names.get(name) : positional;
    if (index == null || !users[index]) continue;
    indexes.set(index, (indexes.get(index) ?? 0) + 1);
    if (!id || (returned.success !== undefined && returned.success !== true)) continue;
    const submitted = users[index];
    if (name && username(submitted) && name !== username(submitted)) continue;
    candidates.push({ id, index, submitted, returned });
  }
  const rows = candidates.filter(row => ids.get(row.id) === 1 && indexes.get(row.index) === 1);
  const incomplete = rows.length !== expected || (typeof data.success === "number" && data.success !== rows.length);
  if (incomplete) return { rows, skippedReason: "legacy-batch-incomplete" };
  return rows.length ? { rows } : { rows, skippedReason: "legacy-user-id-missing" };
}
