// Account management accepts the two numeric states and their exact form
// strings. Omission has a different meaning on create and partial update.
export function validStatus(value: unknown): value is 0 | 10 | "0" | "10" | undefined {
  return value === undefined || value === 0 || value === 10 || value === "0" || value === "10";
}
