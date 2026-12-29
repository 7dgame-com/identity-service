import { describe, expect, it } from "vitest";
import { sharedReadPermissions } from "../src/shared-user-actions.js";
import { hasSharedGrant, permissionCheck, type PermissionEdge } from "../src/shared-user-rbac.js";
import { campusRole, roleChangeRestriction, targetRestriction } from "../src/shared-user-role-policy.js";
import { parseCampusSelection, selectCampusTargets, sortedIds, type CampusCandidate } from "../src/shared-user-selection.js";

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

  it("keeps grant order and stops on a failed PersonRule on an intermediate item", () => {
    const check = permissionCheck(9, "v1/person/delete")!;
    const name = "api\\modules\\v1\\components\\PersonRule";
    const leaf = { name: check.paths[0], item_name: null, rule_name: null, rule_data: null };
    const protectedPath = { ...leaf, parent: "restricted" };
    const plainPath = { ...leaf, parent: "manager" };
    const grants: PermissionEdge[] = [
      { name: "restricted", parent: "manager", item_name: null, rule_name: "人员",
        rule_data: 'O:' + name.length + ':"' + name + '":0:{}' },
      { ...leaf, name: "manager", parent: null, item_name: "manager" },
      { ...leaf, name: "/*", parent: null, item_name: "/*" }
    ];
    expect(hasSharedGrant(check, [protectedPath, plainPath, ...grants])).toBe(false);
    expect(hasSharedGrant(check, [plainPath, protectedPath, ...grants])).toBe(true);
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

describe("shared user selection", () => {
  it("sorts organization IDs but preserves first occurrence order for campus operations", () => {
    const ids = ["9", 2, 9, "2"];
    expect(sortedIds(ids)).toEqual([2, 9]);
    for (const input of [ids, JSON.stringify(ids), " 9,2,9,2 "]) {
      expect(parseCampusSelection(input, "")).toEqual({ requested: [9, 2], batch: true });
    }
    expect(ids).toEqual(["9", 2, 9, "2"]);
  });

  it("requires canonical positive IDs and never interprets malformed IDs as an empty selection", () => {
    expect(parseCampusSelection(2, "")).toEqual({ error: "user_ids 必须为数组" });
    for (const id of ["02", " 2", true, null, 0, -1, 1.5, Number.MAX_SAFE_INTEGER + 1]) {
      expect(parseCampusSelection([id], "")).toEqual({ error: "user_ids 仅允许正整数" });
      expect(sortedIds([id])).toBeUndefined();
    }
    expect(parseCampusSelection("2, 3", "")).toEqual({ error: "user_ids 仅允许正整数" });
  });

  it("distinguishes a deduplicated singleton from an explicit batch", () => {
    for (const scope of ["all", " batch ", "Bulk"]) {
      expect(parseCampusSelection("7,7", scope)).toEqual({ requested: [7], batch: true });
    }
    expect(parseCampusSelection("7,7", ["all"])).toEqual({ requested: [7], batch: false });
    for (const input of [undefined, null, " ", "[]", []]) {
      expect(parseCampusSelection(input, "single")).toEqual({ requested: [], batch: true });
    }
  });

  it("uses the highest recognized role and protects root, unknown users and administrators", () => {
    expect(campusRole(["user"], ["user"])).toBeUndefined();
    expect(campusRole(["root"], ["other"])).toBeUndefined();
    expect(campusRole(["root"], ["user", "root"])).toBeUndefined();
    expect(campusRole(["admin"], ["admin", "user"])).toBeUndefined();
    expect(campusRole(["manager"], ["manager", "user"])).toBe("manager");
    expect(campusRole(["root"], ["manager", "admin", "other"])).toBe("admin");
  });

  it("preserves the locked member order for implicit batches and fails closed on missing IDs", () => {
    const users = [{ username: "a" }, { username: "b" }, { username: "c" }];
    const members = new Map<number, CampusCandidate<typeof users[number]>>([
      [8, { user: users[0], role: "user" }],
      [3, { user: users[1], role: "manager" }],
      [6, { user: users[2], role: "user" }]
    ]);
    expect(selectCampusTargets({ requested: [], batch: true }, members)).toEqual({
      targets: [users[0], users[2]],
      skipped: [{ user_id: 3, username: "b", role: "manager", reason: "统一操作不处理 root/admin/manager 账号" }]
    });
    expect(selectCampusTargets({ requested: [3], batch: false }, members)).toEqual({ targets: [users[1]], skipped: [] });
    expect(selectCampusTargets({ requested: [6, 4, 2], batch: true }, members)).toEqual({ deniedId: 4 });
  });
});
