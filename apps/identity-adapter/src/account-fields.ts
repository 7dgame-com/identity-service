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
export const deliveryFields = {
  locale: text("语言代码").trim().optional(),
  i18n: z.record(z.string(), z.unknown(), { error: "i18n 必须为对象" }).optional()
};
