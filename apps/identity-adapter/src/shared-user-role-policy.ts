import type { TargetAction } from "./shared-user-actions.js";

const rolesByLevel = ["user", "manager", "admin", "root"] as const;
export const roleLevels: ReadonlyMap<string, number> = new Map(rolesByLevel.map((role, i) => [role, i + 1]));
export const highestLevel = (roles: readonly string[]) => roles.reduce((n, role) => Math.max(n, roleLevels.get(role) ?? 0), 0);

export type CampusRole = Exclude<typeof rolesByLevel[number], "root">;

// Campus managers may manage peers. Only root may select an administrator.
export function campusRole(actor: readonly string[], target: readonly string[]): CampusRole | undefined {
  const actorLevel = highestLevel(actor);
  const targetLevel = highestLevel(target);
  if (actorLevel < 2 || !targetLevel) return;
  const role = rolesByLevel[targetLevel - 1];
  if (role === "root" || (role === "admin" && actorLevel !== 4)) return;
  return role;
}

function sameRoles(roles: readonly string[], expected: unknown) {
  if (expected === undefined) return true;
  if (!Array.isArray(expected) || expected.some(role => typeof role !== "string")) return false;
  const normalize = (values: readonly string[]) => [...new Set(values.filter(role => roleLevels.has(role)))].sort().join(",");
  return normalize(roles) === normalize(expected);
}

export const assignedRoles = (role: string) => role === "user" ? ["user"] : ["user", role];

export function targetRestriction(actor: readonly string[], target: readonly string[], action?: TargetAction) {
  if (target.includes("root")) return "root";
  if (highestLevel(target) > highestLevel(actor)) return "higher";
  if (action?.kind === "person" && action.operation !== "assign" && !actor.includes("root") &&
      (target.includes("admin") || (action.operation !== "delete" && target.includes("manager")))) {
    return "legacy";
  }
}

// Plugin role validity is checked before locking a target. Legacy person/auth
// validates the submitted role only after protecting the locked target.
export function roleChangeRestriction(
  actor: readonly string[], target: readonly string[],
  { legacy, role, body }: { legacy: boolean; role: string; body: Record<string, unknown> }
) {
  if (legacy && actor.includes("admin") && ["root", "admin"].includes(role)) return "legacy";
  const level = roleLevels.get(role);
  if (level === undefined || role === "root") return "invalid";
  if (["organization_id", "organization_ids", "organizationId", "organizationIds", "campus_id", "campusId",
    "scope", "scope_id", "scopeId", "scope_type", "scopeType"].some(key => Object.hasOwn(body, key))) {
    return "scoped";
  }
  if (level > highestLevel(actor)) return "higher";
  if (!sameRoles(target, body.expected_roles)) return "stale";
}
