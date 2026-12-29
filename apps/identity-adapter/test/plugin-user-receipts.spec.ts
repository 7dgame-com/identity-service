import { describe, expect, it } from "vitest";
import { planPluginUserIdentityShadow } from "../src/plugin-user-write-identity-shadow.js";

const first = { id: 7, username: "one", email: "one@example.test", status: "0" };
const second = { username: "two", email: "two@example.test", status: 10 };
const created = { id: 22, username: "two", index: 1, success: true };
function batch(results: unknown[], metadata = {}) {
  return planPluginUserIdentityShadow({
    route: "batch-create-users", legacyStatus: 200, requestBody: { users: [first, second] },
    legacyBody: { code: 0, data: { results, ...metadata } }
  });
}

describe("plugin account receipts", () => {
  it.each(["id", "user_id", "userId", "legacy_user_id", "legacyUserId"])("uses the assigned %s over submitted IDs", key => {
    const plan = planPluginUserIdentityShadow({
      route: "create-user", legacyStatus: 201, requestBody: first, legacyBody: { data: { [key]: "11" } }
    });
    expect(plan.writes.map(write => write.legacyUserId)).toEqual([11]);
  });

  it.each([{}, { id: false }, { id: true }, { id: [1] }, { id: "9007199254740993" }, { id: -3 }, { id: 1, userId: 2 }])(
    "requires one valid, unambiguous server-assigned user ID for a create (%j)", data => {
      const plan = planPluginUserIdentityShadow({
        route: "create-user", legacyStatus: 201, requestBody: first, legacyBody: { data }
      });
      expect(plan.writes).toEqual([]);
      expect(plan.skippedReason).toBe("legacy-user-id-missing");
    }
  );

  it("uses the request target only for updates and deletes that return no ID", () => {
    for (const route of ["update-user", "delete-user"] as const) {
      const input = { route, legacyStatus: 200, requestBody: first };
      expect(planPluginUserIdentityShadow({ ...input, legacyBody: { code: 0 } }).writes[0].legacyUserId).toBe(7);
      expect(planPluginUserIdentityShadow({ ...input, legacyBody: { data: { id: 8 } } }).writes).toEqual([]);
    }
  });

  it("uses successful receipts only and preserves the correct submitted fields after reordering", () => {
    expect(batch([]).writes).toEqual([]);
    const plan = batch([{ id: 22, username: "two" }, { id: 11, username: "one" }]);
    expect(plan.writes.map(write => [write.legacyUserId, write.email, write.status])).toEqual([
      [22, second.email, "active"], [11, first.email, "inactive"]
    ]);
    const mixed = batch([{ index: 0, success: false, id: 7 }, created], { success: 1, failed: 1 });
    expect(mixed.writes.map(write => write.legacyUserId)).toEqual([22]);
    expect(mixed.skippedReason).toBeUndefined();
    expect(batch([created]).writes.map(write => write.legacyUserId)).toEqual([22]);
    expect(batch([{ id: 22, username: "two" }]).writes[0].email).toBe(second.email);
    expect(batch([{ id: 11 }, { id: 22 }]).writes.map(write => write.email)).toEqual([first.email, second.email]);
  });

  it("retains only confirmed rows and flags incomplete success receipts for compensation", () => {
    for (const invalid of [{ index: 0 }, { index: 9, id: 11 }, { index: null, id: 11 }, { index: 0, id: 11, username: "two" }]) {
      const plan = batch([invalid, created]);
      expect(plan.writes.map(write => write.legacyUserId)).toEqual([22]);
      expect(plan.skippedReason).toBe("legacy-batch-incomplete");
    }
    expect(batch([created], { success: 2 }).skippedReason).toBe("legacy-batch-incomplete");
  });

  it("does not guess an owner for a short positional response, duplicate row or duplicate ID", () => {
    expect(batch([{ id: 33 }]).writes).toEqual([]);
    expect(batch([created, { index: 1, id: 44 }]).writes).toEqual([]);
    expect(batch([created, { index: 1, id: 44, username: "one" }]).writes).toEqual([]);
    expect(batch([created, { index: 0, id: 22 }]).writes).toEqual([]);
  });
});
