import { identityAccountStatus, type IdentityAccountStatus } from "./account-status.js";
import type { IdentityUserShadowInput } from "./iam.repository.js";
import { PluginUserWriteRoute, redactPluginUserWriteEvidence } from "./plugin-user-write-operation.repository.js";

export interface PluginUserWriteIdentityShadowInput {
  route: PluginUserWriteRoute;
  requestBody: unknown;
  legacyStatus: number;
  legacyBody: unknown;
}

type PluginAccountWrite = IdentityUserShadowInput & { status: IdentityAccountStatus };
type UserRecord = { fields: Record<string, unknown>; status: IdentityAccountStatus };

export interface PluginUserWriteIdentityShadowPlan {
  writes: PluginAccountWrite[];
  skippedReason?: string;
}

export function planPluginUserIdentityShadow(input: PluginUserWriteIdentityShadowInput): PluginUserWriteIdentityShadowPlan {
  if (input.route === "change-role") {
    return { writes: [], skippedReason: "role-permission-owner-retained" };
  }

  const request = recordValue(input.requestBody);
  const response = recordValue(input.legacyBody);
  const records =
    input.route === "batch-create-users"
      ? batchCreateRecords(request, response)
      : [userRecord(input.route, request, recordValue(response.data))];
  const writes = records
    .map((record) => identityShadowInputFromRecord(input.route, input.legacyStatus, record))
    .filter((record): record is PluginAccountWrite => record !== null);

  return {
    writes,
    skippedReason: writes.length === 0 ? "legacy-user-id-missing" : undefined
  };
}

function identityShadowInputFromRecord(
  route: PluginUserWriteRoute,
  legacyStatus: number,
  { fields: record, status }: UserRecord
): PluginAccountWrite | null {
  const legacyUserId = numericField(record, ["id", "user_id", "userId", "legacy_user_id", "legacyUserId"]);
  if (!legacyUserId) {
    return null;
  }

  return {
    identityUserId: identityUserIdForLegacy(legacyUserId),
    legacyUserId,
    username: stringField(record, ["username", "name", "account"]),
    email: stringField(record, ["email"]),
    status,
    metadata: {
      source: "plugin-user-dual-write",
      route,
      legacyStatus,
      evidence: redactPluginUserWriteEvidence(record)
    }
  };
}

function userRecord(
  route: PluginUserWriteRoute,
  requestBody: Record<string, unknown>,
  legacyData: Record<string, unknown>
): UserRecord {
  const fields = { ...requestBody, ...legacyData };
  if (route === "delete-user" && !Object.keys(legacyData).length) fields.status = "inactive";
  return { fields, status: statusForRoute(route, requestBody.status, legacyData.status) };
}

function batchCreateRecords(requestBody: Record<string, unknown>, legacyBody: Record<string, unknown>): UserRecord[] {
  const requestUsers = arrayValue(requestBody.users).map(recordValue);
  const legacyData = recordValue(legacyBody.data);
  const legacyUsers = arrayValue(
    legacyData.users ??
      legacyData.items ??
      legacyData.list ??
      legacyData.results ??
      legacyBody.users ??
      legacyBody.items ??
      legacyBody.list ??
      legacyBody.results
  ).map(recordValue);
  const maxLength = Math.max(requestUsers.length, legacyUsers.length);
  const records: UserRecord[] = [];
  for (let index = 0; index < maxLength; index += 1) {
    const legacyRecord = legacyUsers[index] ?? {};
    if (legacyRecord.success === false) {
      continue;
    }
    const requestIndex = integerField(legacyRecord, ["index"]);
    records.push(userRecord("batch-create-users", requestUsers[requestIndex ?? index] ?? requestUsers[index] ?? {}, legacyRecord));
  }

  return records;
}

function statusForRoute(route: PluginUserWriteRoute, submitted: unknown, returned: unknown): IdentityAccountStatus {
  if (route === "delete-user") return "inactive";
  if (returned !== undefined) {
    if (typeof returned === "number") return identityAccountStatus(returned);
    const text = typeof returned === "string" ? returned.trim() : "";
    if (text === "active") return "active";
    return identityAccountStatus(/^\d+$/.test(text) ? Number(text) : 0);
  }

  // Batch receipts contain just index, username, success and id. Match the
  // main API's integer conversion and creation default for the submitted row.
  if (submitted === undefined || (submitted === null && route !== "update-user")) return "active";
  const numeric = typeof submitted === "string" || typeof submitted === "number" ? Number.parseInt(String(submitted), 10) : 0;
  return identityAccountStatus(numeric);
}

function identityUserIdForLegacy(legacyUserId: number): string {
  return `legacy:${legacyUserId}`;
}

function recordValue(value: unknown): Record<string, unknown> {
  return value && typeof value === "object" && !Array.isArray(value) ? (value as Record<string, unknown>) : {};
}

function arrayValue(value: unknown): unknown[] {
  return Array.isArray(value) ? value : [];
}

function numericField(record: Record<string, unknown>, keys: string[]): number | null {
  for (const key of keys) {
    const numeric = Number(record[key]);
    if (Number.isInteger(numeric) && numeric > 0) {
      return numeric;
    }
  }

  return null;
}

function integerField(record: Record<string, unknown>, keys: string[]): number | null {
  for (const key of keys) {
    const numeric = Number(record[key]);
    if (Number.isInteger(numeric) && numeric >= 0) {
      return numeric;
    }
  }

  return null;
}

function stringField(record: Record<string, unknown>, keys: string[]): string | null {
  for (const key of keys) {
    const value = record[key];
    if (typeof value === "string" && value.trim() !== "") {
      return value.trim();
    }
  }

  return null;
}
