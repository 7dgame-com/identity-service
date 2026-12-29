import { decodeProfileInfo, isStorableJson } from "./profile-info.js";
import { profileWriteRequestFingerprint, redactProfileWriteMetadata } from "./profile-write-operation.repository.js";

const fields = ["nickname", "info", "avatar_id", "avatarId", "gender", "birthday", "company", "industry", "position", "location"];

// Only inspect info. Other fields, including ignored extensions, must not
// change whether the original API accepts the update. Walk iteratively so
// deeply nested inputs still reach the original API's depth check.
export function hasOverflowingProfileNumber(body: unknown): boolean {
  if (!body || typeof body !== "object" || !("info" in body)) return false;
  const pending = [body.info];
  while (pending.length) {
    const value = pending.pop();
    if (typeof value === "number" && !Number.isFinite(value)) return true;
    if (value && typeof value === "object") {
      for (const child of Object.values(value)) pending.push(child);
    }
  }
  return false;
}

// The pending ledger is written before business validation. Discard only
// fields the JSON columns cannot store, after applying the usual redaction.
function storableEvidence(value: unknown) {
  return Object.fromEntries(Object.entries(redactProfileWriteMetadata(value))
    .filter(([key, field]) => isStorableJson({ [key]: field })));
}

export function prepareProfileWritePayload(body: unknown) {
  const record = body && typeof body === "object" && !Array.isArray(body) ? body as Record<string, unknown> : {};
  const requested = Object.fromEntries(fields.filter(field => Object.hasOwn(record, field)).map(field => [field, record[field]]));

  // Keep v1 operation keys stable for retries crossing a deployment. Only the
  // derived fingerprint survives. Forward the unmodified request to Legacy.
  const requestFingerprint = profileWriteRequestFingerprint(requested);
  // Never save opaque JSON text in the pending ledger, even when Legacy will
  // reject it. Decode before applying the same field rules as object inputs.
  let evidence = body ?? {};
  if (typeof requested.info === "string") {
    const info = decodeProfileInfo(requested.info);
    if (info === undefined) delete requested.info;
    else requested.info = info;
    evidence = { ...record, info: info ?? "[redacted]" };
  }
  return {
    requestFingerprint,
    profileMetadata: storableEvidence(requested),
    redactedBody: storableEvidence(evidence)
  };
}
