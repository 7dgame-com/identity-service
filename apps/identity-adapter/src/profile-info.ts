// Legacy accepts objects, arrays and their JSON text forms, including single
// quotes. Only an explicit null clears info. Undefined denotes invalid input.
export function decodeProfileInfo(value: unknown): object | null | undefined {
  if (value === null) return null;
  if (typeof value === "string") {
    try {
      value = JSON.parse(value.replaceAll("'", '"'));
    } catch {
      return undefined;
    }
  }
  return value !== null && typeof value === "object" ? value : undefined;
}
