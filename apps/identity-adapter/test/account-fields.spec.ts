import { describe, expect, it } from "vitest";
import { z } from "zod";
import { confirmationDeliveryFields, deliveryFields, emailField } from "../src/account-fields.js";

describe("account delivery fields", () => {
  const form = z.object(deliveryFields);

  it.each(["zh", "en-us", "zh_CN", "fr-CA-extra", "   ", false, 0])("rejects invalid locale %j", locale => {
    expect(form.safeParse({ locale }).success).toBe(false);
  });

  it.each([{}, { locale: "" }, { locale: null, i18n: null }])("uses the default language for %j", input => {
    expect(form.parse(input).locale).toBeUndefined();
  });

  it("preserves complete translations and trims the requested language", () => {
    const i18n = { "zh-CN": { title: "测试" }, "fr-CA": {} };
    expect(form.parse({ locale: " zh-CN ", i18n })).toEqual({ locale: "zh-CN", i18n });
    expect(form.parse({ i18n: [] })).toEqual({ i18n: {} });
  });

  it.each([{ zh: {} }, { "en-US": null }, { "en-US": "text" }])("validates each translation %j", i18n => {
    expect(form.safeParse({ i18n }).error?.flatten().fieldErrors.i18n).toHaveLength(1);
  });

  it("checks the raw confirmation locale but only the top-level translation object", () => {
    const confirmation = z.object(confirmationDeliveryFields);
    for (const locale of ["", " en-US ", null]) {
      expect(confirmation.safeParse({ locale }).success).toBe(false);
    }
    expect(confirmation.safeParse({ i18n: null }).success).toBe(false);
    expect(confirmation.parse({ locale: "zh-CN", i18n: { zh: null } }))
      .toEqual({ locale: "zh-CN", i18n: { zh: null } });
  });
});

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
