function parse(text: string): unknown {
  try { return JSON.parse(text); } catch { return undefined; }
}

// MySQL JSON accepts valid surrogate pairs, up to 100 nested containers
// and 65,535 UTF-8 bytes per key. Serialization loses non-finite numbers.
export function isStorableJson(value: unknown, depth = 0): boolean {
  if (typeof value === "string") return !/[\uD800-\uDFFF]/u.test(value);
  if (typeof value === "number") return Number.isFinite(value);
  if (value === null || typeof value === "boolean") return true;
  if (typeof value !== "object" || depth >= 100) return false;
  return Object.entries(value).every(([key, item]) => !/[\uD800-\uDFFF]/u.test(key) &&
    Buffer.byteLength(key) <= 65535 && isStorableJson(item, depth + 1));
}

// Only a literal null clears the field. Single quotes are a fallback for
// older clients. Replacing them in valid JSON can split a value in two.
export function decodeProfileInfo(value: unknown): object | null | undefined {
  if (value === null) return null;
  if (typeof value === "string") {
    const text = value;
    value = parse(text);
    if (value === undefined && text.includes("'")) value = parse(text.replaceAll("'", '"'));
  }
  return value !== null && typeof value === "object" && isStorableJson(value) ? value : undefined;
}
