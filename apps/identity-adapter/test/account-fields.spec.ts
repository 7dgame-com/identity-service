import { describe, expect, it } from "vitest";
import { emailField } from "../src/account-fields.js";

describe("account form email and main API mail relay compatibility", () => {
  const atLimit = "a".repeat(64) + "@" + ["b".repeat(63), "c".repeat(63), "d".repeat(53), "invalid"].join(".");

  it.each([
    "a+b@example.invalid", "o'neil@test.invalid", "b!#$%&*=/^?{|}~-z@a-b.example.invalid",
    "a.b@x." + "z".repeat(63), atLimit
  ])("accepts a relay address without changing its case or punctuation (%#)", email => {
    expect(atLimit.length).toBe(254);
    expect(emailField.parse(" " + email.toUpperCase() + " ")).toBe(email.toUpperCase());
  });

  it.each([
    "a".repeat(65) + "@test.invalid", "a@" + "b".repeat(64) + ".invalid", "a@x." + "z".repeat(64),
    atLimit + "x", "a@host-.invalid", "a@-host.invalid", "a..b@test.invalid", "a@localhost", "a@x.t1"
  ])("rejects addresses outside the relay format (%#)", email => {
    expect(emailField.safeParse(email).error?.issues.map(issue => issue.message)).toEqual(["邮箱格式不正确"]);
  });

  it.each([
    [null, "邮箱地址不能为空"], ["   ", "邮箱地址不能为空"], [12, "邮箱地址必须是字符串"]
  ])("retains required and type errors (%#)", (input, message) => {
    expect(emailField.safeParse(input).error?.issues.map(issue => issue.message)).toEqual([message]);
  });
});
