type Reply = { status: number; body: unknown };

function record(value: unknown): Record<string, unknown> {
  return value && typeof value === "object" && !Array.isArray(value) ? value as Record<string, unknown> : {};
}

// A 2xx response can carry a business rejection. Batch and people/auth
// responses also have numeric success counts, including a valid zero.
export function legacyWriteRejected({ status, body }: Reply): boolean {
  if (status < 200 || status >= 300) return true;
  const envelope = record(body);
  if (envelope.success === false || record(envelope.data).success === false) return true;
  const raw = envelope.code;
  const code = typeof raw === "string" && /^-?\d+$/.test(raw.trim()) ? Number(raw) : raw;
  return typeof code === "number" && code !== 0 && (code < 200 || code >= 300);
}
