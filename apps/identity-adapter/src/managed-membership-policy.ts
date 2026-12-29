import type { IdentityConfig } from "./config.js";
import { identityNativeOrganizationWriteTargetDecision, isProtectedOrganizationSubject } from "./iam-organization-write-target-control.js";
import type { LegacyOrganization, LegacyUserReadModel } from "./legacy-identity.reader.js";
import { managedRoleResolver, type ReadRoles } from "./managed-role-policy.js";

interface MembershipReaders {
  roles: ReadRoles;
  organizations: (ids: number[]) => Promise<Map<number, LegacyOrganization[]>>;
}

export type ManagedUserResolver = (users: LegacyUserReadModel[], read: MembershipReaders) => Promise<LegacyUserReadModel[]>;

export function managedUserResolver(
  iam: IdentityConfig["iam"], source: "legacy" | "shadow", organizationConfigured: () => boolean
): ManagedUserResolver {
  const resolveRoles = managedRoleResolver(iam, source);
  return async (users, read) => {
    const roles = await resolveRoles(users, read.roles);
    const resolved = users.map(user => ({ ...user, roles: roles.get(user.id) ?? user.roles }));
    if (iam.organizationWriteMode !== "identity-native" || !iam.organizationWriteRouteIntegrationEnabled
      || !iam.organizationWriteIdentityNativeExecutionEnabled) return resolved;

    const owned = resolved.filter(user => !isProtectedOrganizationSubject(user)
      && identityNativeOrganizationWriteTargetDecision(iam, user.id).owned);
    if (!owned.length) return resolved;
    if (!organizationConfigured()) throw new Error("identity_native_organization_repository_not_configured");

    const candidates = await read.organizations([...new Set(owned.map(user => user.id))]);
    for (const user of owned) {
      const organizations = candidates.get(user.id);
      if (!organizations) throw new Error("identity_native_organization_candidate_missing");
      user.organizations = organizations;
    }
    return resolved;
  };
}
