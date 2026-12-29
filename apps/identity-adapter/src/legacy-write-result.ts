import type { PluginUserWriteRoute } from "./plugin-user-write-operation.repository.js";
import { hasUserReceipt, receiptMatchesTarget } from "./plugin-user-receipts.js";
import { writeCompensationMetadata, writeResponseReplayMetadata } from "./write-operation-evidence.js";

type Route = PluginUserWriteRoute | "update-profile";
type Reply = { status: number; body: unknown };

function record(value: unknown): Record<string, unknown> {
  return value && typeof value === "object" && !Array.isArray(value) ? value as Record<string, unknown> : {};
}

function numericCode(raw: unknown): number | undefined {
  const value = typeof raw === "string" && /^-?\d+$/.test(raw.trim()) ? Number(raw) : raw;
  return typeof value === "number" && Number.isSafeInteger(value) ? value : undefined;
}

// A 2xx response can carry a business rejection. Batch and people/auth
// responses also have numeric success counts, including a valid zero.
export function legacyWriteRejected({ status, body }: Reply): boolean {
  if (status < 200 || status >= 300) return true;
  const envelope = record(body);
  if (envelope.success === false || record(envelope.data).success === false) return true;
  const errorStatus = numericCode(envelope.status);
  if (errorStatus !== undefined && errorStatus >= 400 && errorStatus < 600) return true;
  const code = numericCode(envelope.code);
  return code !== undefined && code !== 0 && (code < 200 || code >= 300);
}

function confirmed(route: Route, { status, body }: Reply): boolean {
  if (status === 202) return false;
  if (status === 204 && route === "delete-user") return true;
  const envelope = record(body);
  const success = envelope.success;
  const count = route === "people-auth" && typeof success === "number" && Number.isSafeInteger(success) && success >= 0;
  if (success !== undefined && success !== true && !count) return false;
  if (Object.hasOwn(envelope, "code")) return numericCode(envelope.code) !== undefined;
  return success === true || count || hasUserReceipt(body, route === "batch-create-users");
}

// A malformed or pending reply is not proof that the upstream write failed.
// Flag it for reconciliation without retrying a mutation or retaining raw text.
export function legacyWriteIssue(route: Route, reply: Reply, targetId: number | null) {
  const rejected = legacyWriteRejected(reply);
  const mismatch = targetId !== null && route !== "create-user" && route !== "batch-create-users" &&
    !receiptMatchesTarget(reply.body, targetId);
  if (!rejected && !mismatch && confirmed(route, reply)) return null;
  const errorCode = rejected ? "LegacyRejected" : "LegacyResponseUnconfirmed";
  const metadata = rejected
    ? (route === "update-profile" || mismatch ? {} : writeResponseReplayMetadata(reply))
    : writeCompensationMetadata({
        phase: "legacy", reason: mismatch ? "legacy-response-target-mismatch" : "unconfirmed-legacy-response", errorCode,
        legacyStatus: reply.status, identityStatus: "skipped"
      });
  return {
    status: "failed", legacyStatus: String(reply.status), identityStatus: "skipped",
    compensationStatus: rejected ? "none" : "required", errorCode, metadata
  } as const;
}
