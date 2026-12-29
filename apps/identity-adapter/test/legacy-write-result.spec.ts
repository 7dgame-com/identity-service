import { describe, expect, it } from "vitest";
import { legacyWriteRejected } from "../src/legacy-write-result.js";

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
    { code: 2003 },
    { code: " 4220 " },
    { code: -1 },
    { code: 4004, success: true },
    { code: 0, data: { success: false } }
  ])("stops at an explicit rejection %j", body => {
    expect(legacyWriteRejected({ status: 200, body })).toBe(true);
  });
});
