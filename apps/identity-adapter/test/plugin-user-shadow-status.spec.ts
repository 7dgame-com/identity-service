import { describe, expect, it } from "vitest";
import { planPluginUserIdentityShadow } from "../src/plugin-user-write-identity-shadow.js";

describe("plugin account status projection", () => {
  it("copies confirmed identifiers without manufacturing an email change", () => {
    const { writes } = planPluginUserIdentityShadow({
      route: "update-user", requestBody: { id: 7, email: "user@example.test" }, legacyStatus: 200,
      legacyBody: { code: 0, data: { id: 7, username: "  学员 ", email: " user@example.test  " } }
    });
    expect(writes[0]).toMatchObject({
      username: "  学员 ", email: " user@example.test  ", patch: { username: true, email: true }
    });
  });

  it("respects explicit nulls instead of copying submitted aliases", () => {
    const { writes } = planPluginUserIdentityShadow({
      route: "update-user", legacyStatus: 200,
      requestBody: { id: 7, name: "alias", account: "fallback", email: "old@example.test", nickname: "old" },
      legacyBody: { data: { id: 7, username: null, email: null, nickname: null } }
    });
    expect(writes[0]).toMatchObject({ username: null, email: null, metadata: { legacyNickname: null } });
  });

  it("uses submitted text only when a compact receipt omits the field", () => {
    const { writes } = planPluginUserIdentityShadow({
      route: "batch-create-users", legacyStatus: 200,
      requestBody: { users: [{ username: " one ", email: " one@example.test " }, { username: " two ", email: "stale" }] },
      legacyBody: { data: { results: [
        { id: 7, index: 0, success: true }, { id: 8, index: 1, username: "two", email: null, success: true }
      ] } }
    });
    expect(writes.map(row => [row.username, row.email])).toEqual([["one", "one@example.test"], ["two", null]]);
  });

  it("takes nickname and timestamps from the confirmed account without trusting submitted timestamps", () => {
    const plan = planPluginUserIdentityShadow({
      route: "update-user", requestBody: { id: 7, nickname: "raw", created_at: 8, updated_at: 9 }, legacyStatus: 200,
      legacyBody: { code: 0, data: { id: 7, nickname: " saved ", created_at: "100", updated_at: 200 } }
    });
    expect(plan.writes[0].metadata).toMatchObject({ legacyNickname: " saved ", legacyCreatedAt: 100, legacyUpdatedAt: 200 });
    const batch = planPluginUserIdentityShadow({
      route: "batch-create-users", requestBody: { users: [{ username: "a", nickname: "  学员  ", created_at: 123 }] },
      legacyStatus: 200, legacyBody: { code: 0, data: { results: [{ index: 0, id: 7, success: true }] } }
    });
    expect(batch.writes[0].metadata.legacyNickname).toBe("学员");
    expect(batch.writes[0].metadata).not.toHaveProperty("legacyCreatedAt");
  });

  it("uses the main API defaults and numeric conversion when batch receipts omit status", () => {
    const statuses = [10, "10", 0, "0", 9, "9", null, undefined, " 10 ", " 0 ", 1, -1, "active", ""];
    const users = statuses.map((status, index) => ({ username: "user" + index, status }));
    const results = users.map((user, index) => ({ index, success: true, id: 100 + index, username: user.username }));
    const plan = planPluginUserIdentityShadow({
      route: "batch-create-users", requestBody: { users }, legacyStatus: 200,
      legacyBody: { code: 0, data: { results: results.reverse() } }
    });
    expect(plan.writes.map(write => write.status)).toEqual([
      "active", "active", "inactive", "inactive", "inactive", "inactive", "active",
      "active", "active", "inactive", "inactive", "inactive", "inactive", "inactive"
    ].reverse());
    expect(plan.writes.find(write => write.legacyUserId === 101)?.metadata.evidence).toMatchObject({ status: "10" });
  });

  it.each([
    [10, "active"], ["10", "active"], ["active", "active"], ["inactive", "inactive"],
    ["0", "inactive"], [0, "inactive"], [9, "inactive"], ["9", "inactive"]
  ] as const)("prefers the successful reply status %s over the submitted value", (status, expected) => {
    const requestBody = { id: 15, status: expected === "active" ? 0 : 10 };
    const { writes } = planPluginUserIdentityShadow({
      route: "update-user", requestBody, legacyStatus: 200, legacyBody: { data: { id: 15, status } }
    });
    expect(writes[0]).toMatchObject({ status: expected, legacyUserId: 15 });
  });

  it("keeps deletion inactive and ignores rejected batch rows", () => {
    expect(planPluginUserIdentityShadow({
      route: "delete-user", requestBody: { id: 15 }, legacyStatus: 200, legacyBody: { data: { status: "10" } }
    }).writes[0].status).toBe("inactive");
    expect(planPluginUserIdentityShadow({
      route: "batch-create-users", requestBody: { users: [{ status: "10" }] }, legacyStatus: 200,
      legacyBody: { data: { results: [{ index: 0, success: false, id: 101 }] } }
    }).writes).toEqual([]);
  });
});
