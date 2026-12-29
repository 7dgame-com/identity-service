import type { IdentityConfig } from "./config.js";
import { identityNativeRoleWriteTargetDecision } from "./iam-role-write-target-control.js";

interface RoleSubject {
  id: number;
  roles: string[];
}

export type ReadRoles = (ids: number[], checksum: string) => Promise<Map<number, string[]>>;
export type ManagedRoleResolver = (users: RoleSubject[], read: ReadRoles) => Promise<Map<number, string[]>>;

// Return only overrides. A missing map entry keeps the original role projection.
export function managedRoleResolver(iam: IdentityConfig["iam"], source: "legacy" | "shadow"): ManagedRoleResolver {
  return async (users, read) => {
    if (iam.roleWriteMode !== "identity-native" || !iam.roleWriteIdentityNativeExecutionEnabled) return new Map();
    const owned = users.filter(user => !user.roles.includes("root")
      && identityNativeRoleWriteTargetDecision(iam, user.id).owned);
    if (!owned.length) return new Map();

    const checksum = (iam.roleWritePolicyChecksum ?? "").trim().toLowerCase();
    if (!/^[a-f0-9]{64}$/.test(checksum)) {
      throw new Error("identity_native_role_read_policy_checksum_missing");
    }
    const roles = await read([...new Set(owned.map(user => user.id))], checksum);
    const overrides = new Map<number, string[]>();
    for (const user of owned) {
      const assigned = roles.get(user.id);
      // Legacy imports store no assignment for a subject with no roles.
      if (!assigned?.length && (source !== "legacy" || user.roles.length)) {
        throw new Error("identity_native_role_read_assignment_missing");
      }
      overrides.set(user.id, assigned ?? []);
    }
    return overrides;
  };
}
