import { legacyAccountStatus } from "./account-status.js";
import type { LegacyOrganization, LegacyUserReadModel } from "./legacy-identity.reader.js";
import type { RowDataPacket } from "mysql2/promise";
import type { IdentityUserRow, IdentityOrganizationShadowRow } from "./iam.repository.js";

export interface ManagedIdentityAccount {
  id: number;
  identity: IdentityUserRow;
  roles: string[];
  organizations: Pick<IdentityOrganizationShadowRow, "organizationId" | "metadata">[];
}

type ReadRows = (sql: string, params: unknown[]) => Promise<RowDataPacket[]>;

// The caller selects one detail or one page (at most 100 users) and passes
// the same snapshot connection for both optional membership projections.
export async function attachManagedMemberships(
  users: IdentityUserRow[], read: ReadRows, parseMetadata: (value: unknown) => unknown
): Promise<ManagedIdentityAccount[]> {
  if (!users.length) return [];
  const accounts = new Map<number, ManagedIdentityAccount>();
  for (const identity of users) {
    if (identity.legacyUserId === null) throw new Error("identity_user_missing_legacy_user_id");
    accounts.set(identity.legacyUserId, { id: identity.legacyUserId, identity, roles: [], organizations: [] });
  }
  const ids = [...accounts.keys()];
  const tables = await read(
    "SELECT table_name AS name FROM information_schema.tables WHERE table_schema = DATABASE() AND table_name IN (?)",
    [["identity_role_assignments_shadow", "identity_organization_memberships_shadow"]]
  );
  const present = new Set(tables.map(row => row.name));
  if (present.has("identity_role_assignments_shadow")) {
    const roles = await read(
      `SELECT legacy_user_id AS legacyUserId, role_name AS roleName
         FROM identity_role_assignments_shadow
        WHERE legacy_user_id IN (?) AND status = 'shadow'
        ORDER BY legacy_user_id, role_name`, [ids]
    );
    for (const row of roles) accounts.get(Number(row.legacyUserId))?.roles.push(String(row.roleName));
  }
  if (present.has("identity_organization_memberships_shadow")) {
    const memberships = await read(
      `SELECT legacy_user_id AS legacyUserId, organization_id AS organizationId, metadata
         FROM identity_organization_memberships_shadow
        WHERE legacy_user_id IN (?) AND status = 'shadow'
        ORDER BY legacy_user_id, organization_id`, [ids]
    );
    for (const row of memberships) {
      accounts.get(Number(row.legacyUserId))?.organizations.push({
        organizationId: Number(row.organizationId), metadata: parseMetadata(row.metadata)
      });
    }
  }
  return [...accounts.values()];
}

export function toManagedUser(account: ManagedIdentityAccount): LegacyUserReadModel {
  const { identity, id: legacyUserId, roles } = account;
  const metadata = recordMetadata(identity.metadata);
  const organizations = account.organizations.map(toLegacyOrganization);

  return {
    id: legacyUserId,
    username: identity.username,
    email: identity.email,
    status: legacyAccountStatus(identity.status),
    nickname: stringOrNull(metadata.legacyNickname),
    emailVerifiedAt: numberOrNull(metadata.legacyEmailVerifiedAt),
    createdAt: numberOrNull(metadata.legacyCreatedAt) ?? secondsFromIso(identity.createdAt),
    updatedAt: numberOrNull(metadata.legacyUpdatedAt) ?? secondsFromIso(identity.updatedAt),
    userInfo: metadata.legacyUserInfo ?? null,
    roles,
    organizations,
    source: "legacy"
  };
}

function toLegacyOrganization(organization: ManagedIdentityAccount["organizations"][number]): LegacyOrganization {
  const metadata = recordMetadata(organization.metadata);
  return {
    id: organization.organizationId,
    name: stringOrNull(metadata.legacyName) ?? String(organization.organizationId),
    title: stringOrNull(metadata.legacyTitle) ?? String(organization.organizationId),
    createdAt: numberOrNull(metadata.legacyCreatedAt),
    updatedAt: numberOrNull(metadata.legacyUpdatedAt)
  };
}

function secondsFromIso(value: string | null): number | null {
  if (!value) {
    return null;
  }

  const milliseconds = Date.parse(value);
  return Number.isFinite(milliseconds) ? Math.floor(milliseconds / 1000) : null;
}

function numberOrNull(value: unknown): number | null {
  if (typeof value === "number" && Number.isFinite(value)) {
    return value;
  }
  if (typeof value === "string" && value.trim() !== "") {
    const parsed = Number(value);
    return Number.isFinite(parsed) ? parsed : null;
  }

  return null;
}

function stringOrNull(value: unknown): string | null {
  return typeof value === "string" && value.trim() !== "" ? value : null;
}

function recordMetadata(value: unknown): Record<string, unknown> {
  return value && typeof value === "object" && !Array.isArray(value) ? (value as Record<string, unknown>) : {};
}
