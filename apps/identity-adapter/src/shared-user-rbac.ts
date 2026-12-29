export type PermissionEdge = {
  name: string;
  rule_name: string | null;
  rule_data: unknown;
  item_name: string | null;
  parent: string | null;
};

type PermissionCheck = { route: string; paths: string[]; namedPermission?: string };

function routeCandidates(route: string): string[] {
  const path = "@restful/" + route;
  const names = [path];
  for (let pos = path.lastIndexOf("/"); pos > 0; pos = path.lastIndexOf("/", pos - 1)) {
    names.push(path.slice(0, pos) + "/*");
  }
  return [...names, "/*"];
}

function personRule(value: unknown): boolean {
  const data = Buffer.isBuffer(value) ? value.toString("utf8") : value;
  if (typeof data !== "string" || !data.endsWith("}")) return false;
  const header = /^O:(\d+):"([^"]+)":\d+:\{/.exec(data);
  return !!header && header[2] === "api\\modules\\v1\\components\\PersonRule" && Number(header[1]) === Buffer.byteLength(header[2]);
}

export function permissionCheck(actorId: number, route: string, namedPermission?: string): PermissionCheck | undefined {
  if (!Number.isSafeInteger(actorId) || actorId <= 0 || !/^v1\/[a-z0-9-]+\/[a-z0-9-]+$/.test(route)) return undefined;
  if (namedPermission !== undefined && !/^(user-management|organization)\.[a-z0-9-]+$/.test(namedPermission)) return undefined;
  const paths = routeCandidates(route);
  return { route, paths, namedPermission };
}

// A route wildcard grants no named business permissions. Traverse each path
// including intermediate rules. Object rules outside this command domain deny.
export function hasSharedGrant({ route, paths, namedPermission }: PermissionCheck, rows: readonly PermissionEdge[]): boolean {
  type Node = { assigned: boolean; rule: "person" | "unknown" | null; parents: string[] };
  const nodes = new Map<string, Node>();
  for (const row of rows) {
    const node: Node = nodes.get(row.name) ?? {
      assigned: !!row.item_name,
      rule: row.rule_name == null ? null : personRule(row.rule_data) ? "person" : "unknown",
      parents: []
    };
    if (row.parent) node.parents.push(row.parent);
    nodes.set(row.name, node);
  }
  let deniedByPersonRule = false;
  function granted(name: string, seen: Set<string>): boolean {
    const node = nodes.get(name);
    if (!node || seen.has(name) || node.rule === "unknown") return false;
    seen.add(name);
    // PersonRule only accepts POST by a privileged actor. Other methods
    // abort the original mdm check before a broader wildcard can grant it.
    if (node.rule === "person" && (route !== "v1/person/create" ||
        !["root", "admin", "manager"].some(role => nodes.get(role)?.assigned))) {
      deniedByPersonRule = true;
      return false;
    }
    return node.assigned || node.parents.some(parent => granted(parent, seen));
  }
  const routesOk = paths.some(name => granted(name, new Set()));
  return routesOk && (!namedPermission || granted(namedPermission, new Set())) && !deniedByPersonRule;
}
