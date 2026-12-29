export interface ManagedUserListInput {
  page: number;
  pageSize: number;
  search?: string;
  status?: number;
  sort?: string;
  order?: "asc" | "desc";
}

// Usernames and emails are searched as text. Bind the pattern as a value,
// keeping the adapter's established trimming of blank searches.
export function managedUserSearch(search?: string): string | undefined {
  const term = search?.trim();
  return term ? "%" + term.replace(/[\\%_]/g, "\\$&") + "%" : undefined;
}

export function managedUserPage(input: ManagedUserListInput, total: number) {
  const page = Math.max(1, input.page);
  const pageSize = Math.max(1, Math.min(input.pageSize, 100));
  return { page, pageSize, total, totalPages: Math.ceil(total / pageSize) };
}

const legacyRoleRank = `MAX(CASE aa.item_name
  WHEN 'root' THEN 4 WHEN 'admin' THEN 3 WHEN 'manager' THEN 2 WHEN 'user' THEN 1 ELSE 0 END)`;

// Use the public user ID as the final key on both sources. Legacy reads
// calculate role rank, while the native table keeps its historical mappings.
export function managedUserOrder(input: ManagedUserListInput, source: "legacy" | "identity"): string {
  const direction = input.order === "asc" ? "ASC" : "DESC";
  const legacy = source === "legacy";
  const byId = (legacy ? "u.id " : "legacy_user_id ") + direction;
  let field: string;
  switch (input.sort) {
    case "username":
    case "email":
    case "created_at":
      field = (legacy ? "u." : "") + input.sort;
      break;
    case "nickname":
      field = legacy ? "u.nickname" : "username";
      break;
    case "roles":
      if (!legacy) return byId;
      field = legacyRoleRank;
      break;
    default:
      return byId;
  }
  return field + " " + direction + ", " + byId;
}
