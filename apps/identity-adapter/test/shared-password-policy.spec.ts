import bcrypt from "bcryptjs";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { PoolConnection } from "mysql2/promise";
import { AccountPasswordService } from "../src/account-password.service.js";
import { AccountPasswordResetService } from "../src/account-password-reset.service.js";
import { AccountRegistrationService } from "../src/account-registration.service.js";
import { verifyLegacyPassword } from "../src/legacy-password.js";
import { validatePasswordPolicy } from "../src/password-policy.js";
import { executeSharedCommand } from "../src/shared-user-commands.js";

const boundary = "Aa1" + "界".repeat(23);
const tooManyBytes = boundary + "!";
const blocked = ["PassWord1234!", "Sunrise1\0", "Sunrise1\ud800", "Aa1😄😄😄😄", tooManyBytes];

afterEach(() => vi.unstubAllEnvs());

describe("shared password policy", () => {
  it.each(["accounts", "access"])("rejects truncated, malformed, short and common passwords in %s", phase => {
    vi.stubEnv("IDENTITY_SHARED_WRITE_PHASE", phase);
    for (const password of blocked) expect(validatePasswordPolicy(password).length).toBeGreaterThan(0);
    expect(Buffer.byteLength(boundary)).toBe(72);
    expect(validatePasswordPolicy(boundary)).toEqual([]);
    expect(validatePasswordPolicy("Aa1😄😄😄😄😄")).toEqual([]);
    expect(validatePasswordPolicy("Aa1" + "b".repeat(61))).toEqual([]);
    expect(validatePasswordPolicy("Aa1" + "b".repeat(62))).toContain("密码长度不能超过 64 个字符");
    expect(validatePasswordPolicy("onetwothree").length).toBeGreaterThan(0);
    expect(validatePasswordPolicy("Welcome12345!")).toContain("该密码过于常见，请选择更安全的密码");
    for (const context of [{ username: "River" }, { email: "river@example.invalid" }, { newEmail: "river@example.invalid" }]) {
      expect(validatePasswordPolicy("WarmRiver?2", context)).toContain("密码不能包含用户名或邮箱信息");
    }
  });

  it("preserves the off policy and permits checking existing credentials after cutover", async () => {
    vi.stubEnv("IDENTITY_SHARED_WRITE_PHASE", "off");
    const password = "Password1234!";
    expect(validatePasswordPolicy(password)).toEqual([]);
    const hash = await bcrypt.hash(password, 4);
    vi.stubEnv("IDENTITY_SHARED_WRITE_PHASE", "accounts");
    expect(validatePasswordPolicy(password).length).toBeGreaterThan(0);
    expect(await verifyLegacyPassword(password, hash)).toBe(true);
  });

  it("applies the shared checks before native registration, password changes and reset code consumption", async () => {
    vi.stubEnv("IDENTITY_SHARED_WRITE_PHASE", "accounts");
    vi.stubEnv("IDENTITY_TOKEN_ISSUANCE_ENABLED", "true");
    vi.stubEnv("IDENTITY_ACCOUNT_PASSWORD_CHANGE_NATIVE_ENABLED", "true");
    vi.stubEnv("IDENTITY_ACCOUNT_PASSWORD_RESET_NATIVE_ENABLED", "true");
    const account = { id: 7, username: "learner", email: "learner@example.invalid", emailVerifiedAt: 1, status: 10 };
    const ready = { isConfigured: () => true };
    const operations = { ...ready, begin: vi.fn(), pendingRevocations: vi.fn(), findCompleted: vi.fn(), fail: vi.fn() };
    const passwords = { ...ready, getCredentialByEmail: () => account, getCredentialById: () => account,
      verifyPassword: () => true, changePassword: vi.fn() };
    const codes = { ...ready, verifyCode: () => ({ legacyUserId: 7 }), consume: vi.fn() };
    const jwt = { verifyAccessToken: () => ({ uid: 7, username: account.username }) };
    const registration = new AccountRegistrationService(ready as never, operations as never, {} as never);
    const change = new AccountPasswordService(passwords as never, operations as never, ready as never, ready as never, jwt as never);
    const reset = new AccountPasswordResetService(passwords as never, codes as never, operations as never,
      ready as never, ready as never, ready as never);
    for (const password of blocked) {
      const errors = validatePasswordPolicy(password);
      for (const path of ["/v1/auth/register", "/v1/wechat/register"]) {
        await expect(registration.register(path, { ...account, password, token: "unit" }))
          .rejects.toMatchObject({ status: 400, response: { password: errors } });
      }
      await expect(change.changePassword({
        old_password: "legacy", new_password: password, confirm_password: password
      }, "Bearer unit")).rejects.toMatchObject({
        status: 400, response: { error: { code: "VALIDATION_ERROR", details: { new_password: errors } } }
      });
      await expect(reset.handle("/v1/password/reset", { email: account.email, code: "123456", password }))
        .rejects.toMatchObject({ status: 400, response: { error: { code: "VALIDATION_ERROR", details: { password: errors } } } });
    }
    expect(codes.consume).not.toHaveBeenCalled();
    expect(passwords.changePassword).not.toHaveBeenCalled();
  });

  it("validates admin, batch and school password inputs before writing", async () => {
    vi.stubEnv("IDENTITY_SHARED_WRITE_PHASE", "access");
    const query = vi.fn(async (sql: string, params: unknown[]) => {
      const user = { id: 7, username: "learner", email: "learner@example.invalid", status: 10 };
      if (sql.startsWith("SELECT id,username,nickname")) return [[{ ...user, id: params[0] }]];
      if (sql.includes("SELECT i.name FROM auth_assignment")) return [[{ name: params[0] === "1" ? "root" : "user" }]];
      if (sql.includes("WITH RECURSIVE")) return [["/*", "user-management.create-user", "user-management.update-user"]
        .map(name => ({ name, item_name: name }))];
      if (sql.startsWith("SELECT id FROM organization")) return [[{ id: 1 }]];
      if (sql.includes("FROM user u JOIN user_organization")) return [[user]];
      throw new Error("Unexpected query");
    });
    const run = (action: string, body: Record<string, unknown>) =>
      executeSharedCommand({ query } as unknown as PoolConnection, { actorId: 1, device: false, action, params: {}, body });
    for (const password of blocked) {
      const errors = validatePasswordPolicy(password);
      const input = { username: "learner", role: "user", password };
      await expect(run("v1/plugin-user/create-user", input)).resolves.toMatchObject({ status: 400, body: { errors } });
      await expect(run("v1/plugin-user/update-user", { id: 7, password })).resolves.toMatchObject({ status: 400, body: { errors } });
      await expect(run("v1/plugin-user/batch-create-users", { users: [input] })).resolves.toMatchObject({
        status: 400, body: { data: { failed: 1, results: [{ error: errors.join("；") }] } }
      });
      await expect(run("v1/plugin-campus/password", { organization_id: 1, user_ids: [7], password })).resolves.toMatchObject({
        status: 200, body: { data: { failed_count: 1, results: [{ success: false, errors }] } }
      });
    }
    await expect(run("v1/plugin-user/update-user", { id: 7, email: "river@example.invalid", password: "WarmRiver?2" }))
      .resolves.toMatchObject({ status: 400, body: { errors: ["密码不能包含用户名或邮箱信息"] } });
    expect(query.mock.calls.every(([sql]) => /^(SELECT|WITH RECURSIVE)/.test(sql))).toBe(true);
  });
});
