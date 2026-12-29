type Metadata = Record<string, unknown>;
type Scope = "operation" | "receipt" | "body" | "field";
type Response = { status: number; body: unknown };

function isRecord(value: unknown): value is Metadata {
  return !!value && typeof value === "object" && !Array.isArray(value);
}

function businessCode(value: unknown): boolean {
  return (typeof value === "number" && Number.isFinite(value))
    || (typeof value === "string" && value.length <= 80);
}

function redact(value: unknown, depth: number, scope: Scope): unknown {
  if (depth > 8) return "[truncated]";
  if (Array.isArray(value)) return value.map(item => redact(item, depth + 1, "field"));
  if (!isRecord(value)) return value;

  return Object.fromEntries(Object.entries(value).map(([key, child]) => {
    if (scope === "operation" && key === "responseReplay") return [key, redact(child, depth + 1, "receipt")];
    // The wrapper is not part of the response. Apply the same depth limit and
    // field rules when the repository sanitizes a prepared receipt a second time.
    if (scope === "receipt" && key === "body") return [key, redact(child, 0, "body")];
    if (scope === "body" && key === "code" && businessCode(child)) return [key, child];
    if (/password|passwd|pwd|token|secret|credential|authorization|cookie|code|key/i.test(key)) return [key, "[redacted]"];
    return [key, redact(child, depth + 1, "field")];
  }));
}

export function redactWriteEvidence(value: unknown): unknown {
  return redact(value, 0, "field");
}

export function redactWriteMetadata(value: unknown): Metadata {
  const safe = redactWriteEvidence(value);
  return isRecord(safe) ? safe : { value: safe };
}

export function redactWriteOperationMetadata(value: unknown): Metadata {
  const safe = redact(value, 0, "operation");
  return isRecord(safe) ? safe : { value: safe };
}

export function writeCompensationMetadata(input: {
  phase: "legacy" | "identity" | "replay";
  reason: string;
  errorCode?: string | null;
  legacyStatus?: string | number | null;
  identityStatus?: string | null;
  detail?: unknown;
}): Record<string, unknown> {
  return {
    compensation: {
      required: true,
      phase: input.phase,
      reason: input.reason,
      errorCode: input.errorCode ?? null,
      legacyStatus: input.legacyStatus ?? null,
      identityStatus: input.identityStatus ?? null,
      detail: redactWriteEvidence(input.detail ?? {})
    }
  };
}

export function writeResponseReplayMetadata(input: Response): Metadata {
  return { responseReplay: { httpStatus: input.status, body: redact(input.body, 0, "body"), redacted: true } };
}

export function completedWriteResponse(operation: { status: string; metadata: Metadata }): Response | null {
  if (operation.status !== "completed") return null;
  const receipt = operation.metadata.responseReplay;
  if (!isRecord(receipt) || !Object.hasOwn(receipt, "body")) return null;
  const status = Number(receipt.httpStatus);
  if (!Number.isInteger(status) || status < 100 || status > 599) return null;
  return { status, body: receipt.body };
}
