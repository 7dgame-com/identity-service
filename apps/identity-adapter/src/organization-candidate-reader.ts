import type { RowDataPacket } from "mysql2/promise";
import type { LegacyOrganization } from "./legacy-identity.reader.js";

type ReadRows = (sql: string, params: unknown[]) => Promise<RowDataPacket[]>;

// An empty snapshot means no memberships. A missing snapshot means this user
// has never been materialized, even if an orphan membership still exists.
export async function readOrganizationCandidates(ids: number[], read: ReadRows): Promise<Map<number, LegacyOrganization[]>> {
  const result = new Map<number, LegacyOrganization[]>();
  for (let offset = 0; offset < ids.length; offset += 100) {
    const rows = await read(
      `SELECT s.legacy_user_id AS legacyUserId, o.legacy_organization_id AS id, o.name, o.title,
              JSON_UNQUOTE(JSON_EXTRACT(o.metadata, '$.legacyCreatedAt')) AS createdAt,
              JSON_UNQUOTE(JSON_EXTRACT(o.metadata, '$.legacyUpdatedAt')) AS updatedAt
         FROM identity_organization_membership_snapshots s
         LEFT JOIN identity_organization_memberships_candidate m ON m.legacy_user_id = s.legacy_user_id
         LEFT JOIN identity_organizations_candidate o ON o.identity_organization_id = m.identity_organization_id
        WHERE s.legacy_user_id IN (?)
        ORDER BY s.legacy_user_id, o.legacy_organization_id`, [ids.slice(offset, offset + 100)]
    );
    for (const row of rows) {
      const id = Number(row.legacyUserId);
      const organizations = result.get(id) ?? [];
      if (row.id !== null) {
        organizations.push({
          id: Number(row.id), name: String(row.name), title: String(row.title),
          createdAt: nullableNumber(row.createdAt), updatedAt: nullableNumber(row.updatedAt)
        });
      }
      result.set(id, organizations);
    }
  }
  return result;
}

export function nullableNumber(value: unknown): number | null {
  if (value === null || value === undefined || value === "") return null;
  const number = Number(value);
  return Number.isFinite(number) ? number : null;
}
