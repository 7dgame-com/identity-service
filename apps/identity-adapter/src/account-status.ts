export type IdentityAccountStatus = "active" | "inactive";

// Only legacy status 10 qualifies as an active account, including for
// accounts created before the current two-state management contract.
export function identityAccountStatus(status: number): IdentityAccountStatus {
  return status === 10 ? "active" : "inactive";
}

export function legacyAccountStatus(status: string): 10 | 0 {
  return status === "active" ? 10 : 0;
}
