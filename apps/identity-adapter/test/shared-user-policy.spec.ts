import { describe, expect, it } from "vitest";
import { sharedReadPermissions } from "../src/shared-user-actions.js";
import { hasSharedGrant, permissionCheck, type PermissionEdge } from "../src/shared-user-rbac.js";
import { roleChangeRestriction, targetRestriction } from "../src/shared-user-role-policy.js";

describe("shared authorization without a database", () => {
  it("exposes only the grants supported by each shared read route", () => {
    expect(sharedReadPermissions("v1/plugin-user/users")).toEqual(["user-management.list-users", "user-management.view-user"]);
    expect(sharedReadPermissions("v1/organization/list")).toEqual(["organization.list"]);
    for (const action of ["invitations", "invitation-records"]) {
      expect(sharedReadPermissions("v1/plugin-user/" + action)).toEqual(["user-management.manage-invitations"]);
    }
    expect(sharedReadPermissions("v1/plugin-user/create-invitation")).toEqual([]);
    expect(sharedReadPermissions("constructor")).toEqual([]);
  });

  it("applies the serialized PersonRule to the matching grant even when a wildcard is present", () => {
    const check = permissionCheck(9, "v1/person/create")!;
    const role = { name: "manager", parent: null, item_name: "manager", rule_name: null, rule_data: null };
    const name = "api\\modules\\v1\\components\\PersonRule";
    const edges: PermissionEdge[] = [
      { name: "@restful/v1/person/create", parent: "manager", item_name: null, rule_name: "人员",
        rule_data: Buffer.from('O:' + name.length + ':"' + name + '":0:{}') },
      { ...role, name: "/*", item_name: "/*" }
    ];
    expect(hasSharedGrant(check, edges)).toBe(false);
    expect(hasSharedGrant(check, [...edges, role])).toBe(true);
  });

  it("preserves the different legacy manager protections for update, deletion and assignment", () => {
    const actor = ["admin"];
    const target = ["user", "manager"];
    expect(targetRestriction(actor, target, { kind: "person", phase: "accounts", operation: "update" })).toBe("legacy");
    expect(targetRestriction(actor, target, { kind: "person", phase: "accounts", operation: "delete" })).toBeUndefined();
    expect(targetRestriction(actor, target, { kind: "person", phase: "access", operation: "assign" })).toBeUndefined();
    expect(targetRestriction(["root"], ["root"])).toBe("root");
  });

  it("compares expected platform roles as sets and ignores unrelated assignments", () => {
    const decide = (expected_roles: unknown) => roleChangeRestriction(["admin"], ["manager", "extra", "user"], {
      legacy: false, role: "user", body: { expected_roles }
    });
    expect(decide(["user", "manager", "user", "other"])).toBeUndefined();
    expect(decide(["manager"])).toBe("stale");
    expect(decide(["user", "manager", 10])).toBe("stale");
  });
});
