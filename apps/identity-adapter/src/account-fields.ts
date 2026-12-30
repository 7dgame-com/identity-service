import { z } from "zod";
import { validEmail } from "./mail-address.js";

// Match the Chinese field errors consumed by the account forms without changing Zod's global locale.
const text = (label: string) => z.string({
  error: issue => issue.input == null ? label + "不能为空" : label + "必须是字符串"
});

export const emailField = text("邮箱地址").trim().refine(validEmail, {
  error: issue => issue.input === "" ? "邮箱地址不能为空" : "邮箱格式不正确"
});
export const codeField = text("验证码").trim().regex(/^\d{6}$/, {
  error: issue => issue.input === "" ? "验证码不能为空" : "验证码必须是 6 位数字"
});
export const passwordField = (label: string) => text(label)
  .min(1, label + "不能为空").max(1024, label + "不能超过 1024 个字符");

const localePattern = /^[a-z]{2}-[A-Z]{2}$/;
const localeMessage = "locale 必须为完整格式，如 en-US";
const translations = z.record(z.string(), z.unknown(), { error: "i18n 必须为对象" });

// The legacy forms represent an empty translation dictionary as [].
const dictionary = (value: unknown) => Array.isArray(value) && value.length === 0 ? {} : value;
const formTranslations = translations.superRefine((entries, ctx) => {
  for (const [locale, texts] of Object.entries(entries)) {
    if (!localePattern.test(locale)) {
      ctx.addIssue({ code: "custom", message: "i18n 的 key 必须是完整 locale（如 en-US）。" });
      return;
    }
    if (!texts || typeof texts !== "object") {
      ctx.addIssue({ code: "custom", message: "i18n 的每个 locale 文案必须是对象。" });
      return;
    }
  }
});

// Binding and reset accept an omitted language and trim a supplied one.
export const deliveryFields = {
  locale: z.preprocess(value => value == null || value === "" ? undefined : value,
    text("语言代码").trim().regex(localePattern, localeMessage).optional()),
  i18n: z.preprocess(value => value == null ? undefined : dictionary(value), formTranslations.optional())
};

// Current-address confirmation checks the raw locale and only the outer dictionary.
export const confirmationDeliveryFields = {
  locale: text("语言代码").regex(localePattern, localeMessage).optional(),
  i18n: z.preprocess(dictionary, translations.optional())
};
