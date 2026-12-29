import { describe, expect, it } from "vitest";
import { legacyWriteIssue, legacyWriteRejected } from "../src/legacy-write-result.js";

describe("legacy account write rejections", () => {
  it.each([
    { success: 0, assigned: [], available: [] },
    { code: 0, data: { success: 0, failed: 1 } },
    { code: "0", data: { status: 0 } },
    { success: true, data: { userInfo: { info: { success: false, code: 4001 } } } },
    { code: 200, success: true },
    { code: 0, data: { results: [{ success: false }, { success: true }] } }
  ])("preserves successful receipts and numeric counts %j", body => {
    expect(legacyWriteRejected({ status: 200, body })).toBe(false);
  });

  it.each([
    { success: false, code: 0 },
    { code: 0, name: "Forbidden", status: 403 },
    { code: 2003 },
    { code: " 4220 " },
    { code: -1 },
    { code: 4004, success: true },
    { code: 0, data: { success: false } }
  ])("stops at an explicit rejection %j", body => {
    expect(legacyWriteRejected({ status: 200, body })).toBe(true);
  });

  it("keeps historical confirmations and explicit no-content deletes", () => {
    expect(legacyWriteIssue("delete-user", { status: 204, body: {} })).toBeNull();
    expect(legacyWriteIssue("people-auth", { status: 200, body: { success: 0, assigned: [] } })).toBeNull();
    expect(legacyWriteIssue("change-role", { status: 200, body: { data: { id: 8 } } })).toBeNull();
    expect(legacyWriteIssue("update-user", { status: 200, body: { code: "0" } })).toBeNull();
    expect(legacyWriteIssue("create-user", { status: 201, body: { data: { user_id: 8 } } })).toBeNull();
    expect(legacyWriteIssue("batch-create-users", { status: 200, body: { results: [{ id: 8 }] } })).toBeNull();
  });

  it.each([null, {}, [], "private-reply", { message: "private-reply" }, { code: {} }, { success: "false", data: { id: 9 } }])(
    "flags uncertain writes without storing the response %j", body => {
      for (const route of ["delete-user", "update-user", "update-profile", "change-role", "people-auth"] as const) {
        const issue = legacyWriteIssue(route, { status: 200, body });
        expect(issue).toMatchObject({
          status: "failed", identityStatus: "skipped", errorCode: "LegacyResponseUnconfirmed", compensationStatus: "required",
          metadata: { compensation: { phase: "legacy", reason: "unconfirmed-legacy-response" } }
        });
        expect(issue?.metadata).not.toHaveProperty("responseReplay");
        expect(JSON.stringify(issue)).not.toContain("private-reply");
      }
    }
  );
});
