import { decodeProfileInfo } from "./profile-info.js";
import { profileWriteRequestFingerprint, redactProfileWriteMetadata } from "./profile-write-operation.repository.js";

const fields = ["nickname", "info", "avatar_id", "avatarId", "gender", "birthday", "company", "industry", "position", "location"];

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
    profileMetadata: redactProfileWriteMetadata(requested),
    redactedBody: redactProfileWriteMetadata(evidence)
  };
}
