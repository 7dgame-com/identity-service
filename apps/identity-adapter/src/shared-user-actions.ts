export type OrganizationOperation = "create" | "update" | "bind" | "unbind";
const manageInvitations = "user-management.manage-invitations";
type Mutation = "update" | "delete" | "assign";
export type TargetAction =
  | { kind: "target"; phase: "accounts" | "access"; operation: Mutation; permission: string }
  | { kind: "person"; phase: "accounts" | "access"; operation: Mutation; permission?: never }
  | { kind: "person"; phase: null; operation: "create"; permission?: never };

type SharedAction = TargetAction
  | { kind: "touch"; phase: "accounts"; permission?: never }
  | { kind: "profile"; phase: "accounts"; permission?: never }
  | { kind: "invitation"; phase: "accounts"; operation: "create" | "delete"; permission: typeof manageInvitations }
  | { kind: "campusPassword"; phase: "accounts"; permission?: never }
  | { kind: "createAccounts"; phase: "accounts"; batch: boolean; permission: string }
  | { kind: "organization"; phase: "access"; operation: OrganizationOperation; permission: string };

// Keep phase ownership and required business grants together. The disabled
// person/create command retains its legacy error but has no shared HTTP phase.
const actions = new Map<string, SharedAction>([
  ["v1/auth/touch", { kind: "touch", phase: "accounts" }],
  ["v1/user/update", { kind: "profile", phase: "accounts" }],
  ["v1/plugin-campus/password", { kind: "campusPassword", phase: "accounts" }],
  ["v1/plugin-user/create-invitation", { kind: "invitation", phase: "accounts", operation: "create", permission: manageInvitations }],
  ["v1/plugin-user/delete-invitation", { kind: "invitation", phase: "accounts", operation: "delete", permission: manageInvitations }],

  ["v1/person/create", { kind: "person", phase: null, operation: "create" }],
  ["v1/person/update", { kind: "person", phase: "accounts", operation: "update" }],
  ["v1/person/delete", { kind: "person", phase: "accounts", operation: "delete" }],
  ["v1/person/auth", { kind: "person", phase: "access", operation: "assign" }],

  ["v1/plugin-user/create-user", { kind: "createAccounts", phase: "accounts", batch: false, permission: "user-management.create-user" }],
  ["v1/plugin-user/batch-create-users", { kind: "createAccounts", phase: "accounts", batch: true, permission: "user-management.create-user" }],
  ["v1/plugin-user/update-user", { kind: "target", phase: "accounts", operation: "update", permission: "user-management.update-user" }],
  ["v1/plugin-user/delete-user", { kind: "target", phase: "accounts", operation: "delete", permission: "user-management.delete-user" }],
  ["v1/plugin-user/change-role", { kind: "target", phase: "access", operation: "assign", permission: "user-management.change-role" }],

  ["v1/organization/create", { kind: "organization", phase: "access", operation: "create", permission: "organization.create" }],
  ["v1/organization/update", { kind: "organization", phase: "access", operation: "update", permission: "organization.update" }],
  ["v1/organization/bind-user", { kind: "organization", phase: "access", operation: "bind", permission: "organization.bind-user" }],
  ["v1/organization/unbind-user", { kind: "organization", phase: "access", operation: "unbind", permission: "organization.bind-user" }]
]);
for (const command of actions.values()) Object.freeze(command);

const readPermissions = new Map<string, readonly string[]>([
  ["v1/plugin-user/users", ["user-management.list-users", "user-management.view-user"]],
  ["v1/plugin-user/invitations", [manageInvitations]],
  ["v1/plugin-user/invitation-records", [manageInvitations]],
  ["v1/organization/list", ["organization.list"]]
]);
for (const grants of readPermissions.values()) Object.freeze(grants);

export function sharedAction(action: string): Readonly<SharedAction> | undefined {
  return actions.get(action);
}

export function ownsSharedAction(phase: "off" | "accounts" | "access", action: string): boolean {
  const required = sharedAction(action)?.phase;
  return required === "accounts" ? phase === "accounts" || phase === "access"
    : required === "access" && phase === "access";
}

export function sharedReadPermissions(action: string): readonly string[] {
  return readPermissions.get(action) ?? [];
}
