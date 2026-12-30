import { matchUserReceipts, type UserReceipt } from "./plugin-user-receipts.js";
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

export interface PluginUserWriteIdentityShadowPlan {
  writes: PluginAccountWrite[];
  skippedReason?: string;
}

export function planPluginUserIdentityShadow(input: PluginUserWriteIdentityShadowInput): PluginUserWriteIdentityShadowPlan {
  if (input.route === "change-role") {
    return { writes: [], skippedReason: "role-permission-owner-retained" };
  }

  const matched = matchUserReceipts(input.route, input.requestBody, input.legacyBody);
  return {
    writes: matched.rows.map(row => identityShadowInputFromRecord(input.route, input.legacyStatus, row)),
    skippedReason: matched.skippedReason
  };
}

function identityShadowInputFromRecord(
  route: PluginUserWriteRoute,
  legacyStatus: number,
  { id: legacyUserId, submitted, returned }: UserReceipt
): PluginAccountWrite {
  const record = { ...submitted, ...returned };
  if (route === "delete-user" && !Object.keys(returned).length) record.status = "inactive";
  const status = statusForRoute(route, submitted.status, returned.status);
  const patch = route === "update-user" ? {
    username: ["username", "name", "account"].some(key => Object.hasOwn(record, key)),
    email: Object.hasOwn(record, "email"),
    status: Object.hasOwn(record, "status")
  } : undefined;
  return {
    identityUserId: "legacy:" + legacyUserId,
    legacyUserId,
    username: accountText(returned, record, "username"),
    email: accountText(returned, record, "email"),
    status,
    ...(patch ? { patch } : {}),
    metadata: {
      source: "plugin-user-dual-write",
      route,
      legacyStatus,
      ...managedProfileFields(route, record, returned),
      evidence: redactPluginUserWriteEvidence(record)
    }
  };
}

function managedProfileFields(route: PluginUserWriteRoute, record: UserReceipt["submitted"], returned: UserReceipt["returned"]) {
  const fields: Record<string, unknown> = {};
  if (route === "delete-user") return fields;
  if (Object.hasOwn(record, "nickname")) fields.legacyNickname = accountText(returned, record, "nickname");
  for (const [key, field] of [["created_at", "legacyCreatedAt"], ["updated_at", "legacyUpdatedAt"]]) {
    const raw = returned[key];
    const value = typeof raw === "string" && /^\d+$/.test(raw) ? Number(raw) : raw;
    if (typeof value === "number" && Number.isSafeInteger(value) && value >= 0) fields[field] = value;
  }
  return fields;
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

function accountText(
  returned: UserReceipt["returned"], record: UserReceipt["submitted"], field: "username" | "email" | "nickname"
): string | null {
  // The writer compares email byte-for-byte before clearing verification.
  // Normalize only the fallback for a compact or historical receipt.
  if (Object.hasOwn(returned, field)) {
    const value = returned[field];
    return typeof value === "string" ? value : null;
  }
  const keys = field === "username" ? ["username", "name", "account"] : [field];
  for (const key of keys) {
    const value = record[key];
    if (typeof value === "string" && value.trim() !== "") {
      return value.trim();
    }
  }

  return null;
}
