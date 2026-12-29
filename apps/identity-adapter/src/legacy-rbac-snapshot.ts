import type { RowDataPacket } from "mysql2/promise";
import type {
  LegacyPermission, LegacyRbacAssignment, LegacyRbacPolicySnapshot, LegacyUserListInput
} from "./legacy-identity.reader.js";
import { legacyRoleUserMatch } from "./managed-user-list.js";

type Read = (sql: string, values?: unknown[]) => Promise<RowDataPacket[]>;

export interface LegacyRbacSubjects {
  assignmentsFor(id: number): LegacyRbacAssignment[];
  permissionsFor(id: number): LegacyPermission[];
}

export interface LegacyRbacSnapshot {
  policy(): Promise<LegacyRbacPolicySnapshot>;
  permissions(userId: number): Promise<LegacyPermission[]>;
  userIds(page: LegacyUserListInput): Promise<number[]>;
  subjects(ids: number[]): Promise<LegacyRbacSubjects>;
}

// Keep this traversal independent of the candidate model. The legacy reader
// follows raw names, including parents that do not have a matching auth_item.
function legacyPermissionResolver(policy: LegacyRbacPolicySnapshot) {
  const permissions = new Map(policy.items.filter(item => item.type === "permission")
    .map(item => [item.name, item.description]));
  const children = new Map<string, string[]>();
  for (const { parent, child } of policy.relations) {
    const list = children.get(parent) ?? [];
    list.push(child);
    children.set(parent, list);
  }
  return (names: string[]): LegacyPermission[] => {
    const direct = new Set(names);
    const visited = new Set(names);
    const result: LegacyPermission[] = [];
    // Set iteration follows newly appended entries without re-queuing cycles.
    for (const name of visited) {
      if (permissions.has(name)) {
        result.push({ name, description: permissions.get(name) ?? null, source: direct.has(name) ? "direct" : "role-child" });
      }
      for (const child of children.get(name) ?? []) visited.add(child);
    }
    return result.sort((a, b) => a.name.localeCompare(b.name));
  };
}

async function readLegacyPolicy(read: Read): Promise<LegacyRbacPolicySnapshot> {
  const items = await read("SELECT name, description, type FROM auth_item WHERE type IN (1, 2) ORDER BY name ASC");
  const relations = await read("SELECT parent, child FROM auth_item_child ORDER BY parent ASC, child ASC");
  return {
    items: items.map(row => ({
      name: String(row.name), type: Number(row.type) === 1 ? "role" : "permission", description: row.description ?? null
    })),
    relations: relations.map(row => ({ parent: String(row.parent), child: String(row.child) }))
  };
}

// One instance per read-only transaction. Only the immutable input and
// in-memory resolver are used after releasing the connection.
export function legacyRbacSnapshot(read: Read): LegacyRbacSnapshot {
  let source: Promise<LegacyRbacPolicySnapshot> | undefined;
  const policy = () => source ??= readLegacyPolicy(read);
  return {
    policy,
    async permissions(userId) {
      const assignments = await read("SELECT item_name AS itemName FROM auth_assignment WHERE user_id = ?", [String(userId)]);
      if (!assignments.length) return [];
      return legacyPermissionResolver(await policy())(assignments.map(row => String(row.itemName)));
    },
    async userIds({ afterId, limit }) {
      const rows = await read("SELECT id FROM user WHERE id > ? ORDER BY id ASC LIMIT ?",
        [afterId, Math.max(1, Math.min(limit, 5000))]);
      return rows.map(row => Number(row.id));
    },
    async subjects(userIds) {
      const ids = [...new Set(userIds)];
      const names = new Map<number, string[]>();
      const assignments = new Map<number, LegacyRbacAssignment[]>();
      const batchSize = 100;
      for (let i = 0; i < ids.length; i += batchSize) {
        // The candidate requires a known role or permission, while the
        // legacy traversal starts from every assignment, even an orphan.
        const rows = await read(
          `SELECT u.id AS userId, aa.item_name AS name, ai.type
             FROM auth_assignment aa
             JOIN user u ON ${legacyRoleUserMatch}
             LEFT JOIN auth_item ai ON ai.name = aa.item_name
            WHERE u.id IN (?)
            ORDER BY u.id, aa.item_name`,
          [ids.slice(i, i + batchSize)]
        );
        for (const row of rows) {
          const id = Number(row.userId);
          const name = String(row.name);
          const raw = names.get(id) ?? [];
          raw.push(name);
          names.set(id, raw);
          const type = Number(row.type);
          if (type !== 1 && type !== 2) continue;
          const known = assignments.get(id) ?? [];
          known.push({ name, type: type === 1 ? "role" : "permission" });
          assignments.set(id, known);
        }
      }
      const resolve = names.size ? legacyPermissionResolver(await policy()) : () => [];
      return {
        assignmentsFor: id => assignments.get(id) ?? [],
        permissionsFor: id => resolve(names.get(id) ?? [])
      };
    }
  };
}
