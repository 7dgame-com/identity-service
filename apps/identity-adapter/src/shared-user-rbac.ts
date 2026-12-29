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
  // Routes and named grants each need their own proof, even if they share
  // ancestors. Within a proof, visit each node once in the original DFS order.
  function granted(names: readonly string[]): boolean {
    const seen = new Set<string>();
    const pending = names.slice().reverse();
    while (pending.length) {
      const name = pending.pop()!;
      const node = nodes.get(name);
      if (!node || seen.has(name) || node.rule === "unknown") continue;
      seen.add(name);
      // A failed PersonRule aborts the whole check, including wider wildcards.
      if (node.rule === "person" && (route !== "v1/person/create" ||
          !["root", "admin", "manager"].some(role => nodes.get(role)?.assigned))) return false;
      if (node.assigned) return true;
      for (let i = node.parents.length - 1; i >= 0; i--) pending.push(node.parents[i]);
    }
    return false;
  }
  return granted(paths) && (!namedPermission || granted([namedPermission]));
}
