import { mysqlServerKey } from "../src/mysql-server-key.js";
import { generateKeyPairSync } from "node:crypto";
import { readFileSync } from "node:fs";
import mysql, { type Connection } from "mysql2/promise";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { AccountEmailRepository } from "../src/account-email.repository.js";
import { AccountEmailService } from "../src/account-email.service.js";
import type { AccountInvitationService } from "../src/account-invitation.service.js";
import {
  AccountLifecycleOperationInProgressError, AccountLifecycleOperationRepository,
  operationKeyForPasswordChange, operationKeyForPasswordReset
} from "../src/account-lifecycle-operation.repository.js";
import { AccountLifecycleService } from "../src/account-lifecycle.service.js";
import { AccountPasswordResetService } from "../src/account-password-reset.service.js";
import { AccountPasswordRepository } from "../src/account-password.repository.js";
import { AccountPasswordService } from "../src/account-password.service.js";
import type { AccountRegistrationService } from "../src/account-registration.service.js";
import { EmailChangeTokenRepository } from "../src/email-change-token.repository.js";
import type { EmailDeliveryService } from "../src/email-delivery.service.js";
import { EmailVerificationChallengeRepository } from "../src/email-verification-challenge.repository.js";
import { IdentitySessionRepository, InvalidRefreshTokenError } from "../src/identity-session.repository.js";
import { JwtIssuerService } from "../src/jwt-issuer.service.js";
import { hashLegacyPassword, verifyLegacyPassword } from "../src/legacy-password.js";
import type { LegacySessionRevocationService } from "../src/legacy-session-revocation.service.js";
import { PasswordResetChallengeRepository } from "../src/password-reset-challenge.repository.js";

// Load the deployed identity DDL into a fresh loopback database. Never reuse
// an existing schema, send mail or contact the legacy revocation endpoint.
describe.runIf(process.env.IDENTITY_SHARED_COMMANDS_MYSQL === "1")("shared account lifecycle on MySQL", () => {
  const database = "shared_lifecycle_test";
  const original = "Winter-2026?Sun";
  const replacement = "Spring-2027?Rain";
  const mail = vi.fn(async (_message: { email: string; code: string }) => {});
  const mailConfigured = vi.fn(() => true);
  const revoke = vi.fn<LegacySessionRevocationService["revokeUserSessions"]>()
    .mockResolvedValue({ attempted: true, ok: true, revoked: 0 });
  const repositories: { onModuleDestroy(): Promise<void> }[] = [];
  let db: Connection;
  let created = false;
  let jwt: JwtIssuerService;
  let emails: AccountEmailRepository;
  let passwords: AccountPasswordRepository;
  let operations: AccountLifecycleOperationRepository;
  let sessions: IdentitySessionRepository;
  let lifecycle: AccountLifecycleService;

  beforeAll(async () => {
    const password = process.env.IDENTITY_DB_PASSWORD;
    const port = Number(process.env.IDENTITY_DB_PORT);
    const user = process.env.IDENTITY_DB_USER || "root";
    if (process.env.NODE_ENV === "production" || !password || !Number.isInteger(port) || port <= 0 || port > 65535) {
      throw new Error("Explicit disposable loopback MySQL credentials required");
    }
    db = await mysql.createConnection({ ...mysqlServerKey("IDENTITY_DB"), host: "127.0.0.1", user, password, port });
    await db.query("CREATE DATABASE ?? CHARACTER SET utf8mb4", [database]);
    created = true;
    await db.query("USE ??", [database]);
    const ddl = readFileSync(new URL("../../../deploy/mysql/init.sql", import.meta.url), "utf8").split(";");
    for (const name of ["account_lifecycle_operations", "identity_refresh_sessions", "email_verification_challenges",
      "email_change_tokens", "password_reset_challenges"]) {
      const create = ddl.find(statement => statement.trimStart().startsWith("CREATE TABLE IF NOT EXISTS " + mysql.escapeId(name) + " ("));
      if (!create) throw new Error("Missing lifecycle DDL: " + name);
      await db.query(create);
    }
    await db.query("CREATE TABLE user(id INT PRIMARY KEY, username VARCHAR(100), email VARCHAR(255) UNIQUE," +
      "email_verified_at INT, status INT NOT NULL DEFAULT 10, password_hash VARCHAR(255), updated_at INT)");
    await db.execute("INSERT INTO user (id,username,email,email_verified_at,password_hash) VALUES " +
      "(1,'learner',NULL,NULL,NULL), (2,'editor','old@example.invalid',1,NULL)," +
      "(3,'writer','change@example.invalid',1,?), (4,'reader','reset@example.invalid',1,NULL)," +
      "(5,'inactive','inactive@example.invalid',1,NULL), (6,'member','race@example.invalid',1,NULL)," +
      "(7,'guest',NULL,NULL,NULL), (8,'parent','parallel-reset@example.invalid',1,NULL)," +
      "(9,'sender','expired@example.invalid',1,NULL), (10,'tester','lock-reset@example.invalid',1,NULL)," +
      "(11,'language','lang-change@example.invalid',1,NULL), (12,'locale','lang-reset@example.invalid',1,NULL)",
      [await hashLegacyPassword(original)]);
    await db.query("UPDATE user SET status=0 WHERE id=5");
    for (const prefix of ["LEGACY_DB", "LEGACY_WRITE_DB", "IDENTITY_DB"]) {
      vi.stubEnv(prefix + "_HOST", "127.0.0.1");
      vi.stubEnv(prefix + "_PORT", String(port));
      vi.stubEnv(prefix + "_USER", user);
      vi.stubEnv(prefix + "_PASSWORD", password);
      vi.stubEnv(prefix + "_NAME", database);
    }
    vi.stubEnv("IDENTITY_SHARED_WRITE_PHASE", "accounts");
    vi.stubEnv("IDENTITY_ACCOUNT_LIFECYCLE_MODE", "native");
    for (const scope of ["LIFECYCLE", "EMAIL", "PASSWORD", "EMAIL_VERIFY_NATIVE", "EMAIL_CHANGE_NATIVE",
      "PASSWORD_CHANGE_NATIVE", "PASSWORD_RESET_NATIVE"]) vi.stubEnv("IDENTITY_ACCOUNT_" + scope + "_ENABLED", "true");
    vi.stubEnv("IDENTITY_EMAIL_RATE_LIMIT_SECONDS", "60");
    vi.stubEnv("IDENTITY_PASSWORD_RESET_RATE_LIMIT_SECONDS", "60");
    vi.stubEnv("IDENTITY_EMAIL_MAX_ATTEMPTS", "5");
    vi.stubEnv("IDENTITY_PASSWORD_RESET_MAX_ATTEMPTS", "5");
    const keys = generateKeyPairSync("ec", { namedCurve: "P-256" });
    vi.stubEnv("IDENTITY_JWT_PRIVATE_KEY_PEM", keys.privateKey.export({ type: "pkcs8", format: "pem" }).toString());
    vi.stubEnv("IDENTITY_JWT_PUBLIC_KEY_PEM", keys.publicKey.export({ type: "spki", format: "pem" }).toString());
    vi.stubGlobal("fetch", vi.fn(async () => { throw new Error("HTTP disabled for this test"); }));
    jwt = new JwtIssuerService();
    emails = new AccountEmailRepository();
    const challenges = new EmailVerificationChallengeRepository();
    const tokens = new EmailChangeTokenRepository();
    const resets = new PasswordResetChallengeRepository();
    operations = new AccountLifecycleOperationRepository();
    passwords = new AccountPasswordRepository();
    sessions = new IdentitySessionRepository();
    repositories.push(emails, challenges, tokens, resets, operations, passwords, sessions);
    const legacy = { isConfigured: () => true, revokeUserSessions: revoke } as unknown as LegacySessionRevocationService;
    const delivery = { isConfigured: mailConfigured, sendEmailVerificationCode: mail, sendPasswordResetCode: mail } as unknown as EmailDeliveryService;
    lifecycle = new AccountLifecycleService(
      {} as AccountRegistrationService,
      new AccountPasswordService(passwords, operations, sessions, legacy, jwt),
      new AccountPasswordResetService(passwords, resets, operations, sessions, legacy, delivery),
      new AccountEmailService(emails, challenges, tokens, delivery, jwt),
      {} as AccountInvitationService
    );
  }, 20000);

  afterEach(() => {
    expect(fetch).not.toHaveBeenCalled();
    mail.mockClear();
    mailConfigured.mockReset();
    revoke.mockClear();
    vi.restoreAllMocks();
  });

  afterAll(async () => {
    try {
      await Promise.all(repositories.map(repository => repository.onModuleDestroy()));
      if (created) await db.query("DROP DATABASE ??", [database]);
    } finally {
      await db?.end();
      vi.unstubAllGlobals();
      vi.unstubAllEnvs();
    }
  });

  function call(id: number | null, route: string, body: unknown = {}, query = "") {
    const scope = route.startsWith("email/") ? "email" : "password";
    const path = "/v1/" + route;
    const authorization = id ? "Bearer " + jwt.issue({
      id, username: "member" + id, status: 10, nickname: null, email: null, emailVerifiedAt: null,
      createdAt: null, updatedAt: null, userInfo: null, roles: ["user"], organizations: [], source: "legacy"
    }, "session-" + id).accessToken : undefined;
    return lifecycle.proxy(scope, {
      method: ["email/cooldown", "email/status"].includes(route) ? "GET" : "POST",
      originalUrl: path + query, headers: { authorization }, body
    }, path);
  }

  function lastCode(email: string) {
    const message = mail.mock.lastCall?.[0];
    expect(message).toMatchObject({ email, code: expect.stringMatching(/^\d{6}$/) });
    return message!.code;
  }

  const issue = (id: number) => sessions.issue({
    legacyUserId: id, username: null, sessionId: "session-" + id, expiresAt: new Date(Date.now() + 60_000)
  });

  it("reads email status and cooldown without the webhook and rejects writes that need delivery", async () => {
    mailConfigured.mockReturnValue(false);
    await expect(call(7, "email/status")).resolves.toMatchObject({ status: 200, body: { data: { email: null } } });
    await expect(call(7, "email/cooldown", {}, "?email=disabled@example.invalid")).resolves.toMatchObject({
      status: 200, body: { data: { can_send: true, retry_after: 0 } }
    });
    await expect(call(7, "email/send-verification", { email: "disabled@example.invalid" }))
      .rejects.toMatchObject({ status: 503, response: { code: "EMAIL_WEBHOOK_NOT_CONFIGURED" } });
    expect(mail).not.toHaveBeenCalled();
  });

  it("validates relay addresses before creating a challenge or reporting a cooldown", async () => {
    const email = "a".repeat(65) + "@relay.invalid";
    const invalid = { status: 400, response: { error: { details: { email: ["邮箱格式不正确"] } } } };
    await expect(call(7, "email/cooldown", {}, "?email=" + email)).rejects.toMatchObject(invalid);
    // U+212A lowercases to ASCII k. Validate the supplied address first.
    await expect(call(7, "email/cooldown", {}, "?email=" + encodeURIComponent("\u212A@relay.invalid")))
      .rejects.toMatchObject(invalid);
    await expect(call(7, "email/send-verification", { email })).rejects.toMatchObject(invalid);
    await expect(call(null, "password/request-reset", { email })).rejects.toMatchObject(invalid);
    expect(mail).not.toHaveBeenCalled();
    const [rows] = await db.execute("SELECT id FROM email_verification_challenges WHERE email=?", [email]);
    expect(rows).toEqual([]);
  });

  it("allows relay punctuation in both a send and a cooldown lookup", async () => {
    const email = "saved%name@example.invalid";
    await expect(call(7, "email/send-verification", { email })).resolves.toMatchObject({ status: 200 });
    expect(mail).toHaveBeenCalledTimes(1);
    await expect(call(7, "email/cooldown", {}, "?email=" + encodeURIComponent(email))).resolves.toMatchObject({
      body: { data: { email, can_send: false } }
    });
  });

  it.each([
    ["email/send-verification", 7, "lang-verify@example.invalid"],
    ["email/send-change-confirmation", 11, "lang-change@example.invalid"],
    ["password/request-reset", null, "lang-reset@example.invalid"]
  ] as const)("rejects an undeliverable locale before reserving %s", async (route, id, email) => {
    await expect(call(id, route, { email, locale: "zh_cn" })).rejects.toMatchObject({
      status: 400, response: { error: { code: "VALIDATION_ERROR", details: { locale: ["locale 必须为完整格式，如 en-US"] } } }
    });
    expect(mail).not.toHaveBeenCalled();
    const table = id === null ? "password_reset_challenges" : "email_verification_challenges";
    const [rows] = await db.execute("SELECT id FROM " + table + " WHERE email=?", [email]);
    expect(rows).toEqual([]);
    await expect(call(id, route, { email, locale: "zh-CN" })).resolves.toMatchObject({ status: 200 });
    expect(mail).toHaveBeenCalledTimes(1);
  });

  it("binds once to the requesting account, enforces cooldown and refuses a replay", async () => {
    const email = "learner@example.invalid";
    await call(1, "email/send-verification", { email: email.toUpperCase() });
    const code = lastCode(email);
    await expect(call(1, "email/cooldown", {}, "?email=" + email)).resolves.toMatchObject({
      body: { data: { can_send: false, limit_seconds: 60, retry_after: expect.any(Number) } }
    });
    await expect(call(1, "email/send-verification", { email })).rejects.toMatchObject({ status: 429 });
    expect(mail).toHaveBeenCalledOnce();
    await expect(call(7, "email/verify", { email, code })).rejects.toMatchObject({ status: 400 });
    const bind = () => call(1, "email/verify", { email, code });
    const results = await Promise.allSettled([bind(), bind()]);
    expect(results.filter(item => item.status === "fulfilled")).toHaveLength(1);
    expect(results.find(item => item.status === "rejected")?.reason).toMatchObject({ status: 400 });
    await expect(bind()).rejects.toMatchObject({ status: 400 });
    await expect(call(1, "email/status")).resolves.toMatchObject({ body: { data: { email, email_verified: true } } });
  });

  it.each([
    ["email/send-verification", "parallel-verify@example.invalid", 7],
    ["password/request-reset", "parallel-reset@example.invalid", null]
  ] as const)("serializes simultaneous %s challenges for one normalized email", async (path, email, id) => {
    const results = await Promise.allSettled([
      call(id, path, { email }),
      call(id, path, { email: email.toUpperCase() })
    ]);
    expect(results.filter(item => item.status === "fulfilled")).toHaveLength(1);
    expect(results.find(item => item.status === "rejected")?.reason).toMatchObject({ status: 429 });
    expect(mail).toHaveBeenCalledOnce();
    lastCode(email);
  });

  it("allows a single owner to retry a failed operation", async () => {
    const input = { operationKey: "retry:parallel", operationType: "password.change", username: null, email: null };
    await operations.begin(input);
    await operations.fail({ ...input, errorCode: "TEST" });
    const outcomes = await Promise.allSettled(Array.from({ length: 8 }, () => operations.begin(input)));
    expect(outcomes.filter(item => item.status === "fulfilled")).toHaveLength(1);
    for (const item of outcomes) {
      if (item.status === "rejected") expect(item.reason).toBeInstanceOf(AccountLifecycleOperationInProgressError);
    }
    await expect(operations.begin(input)).rejects.toBeInstanceOf(AccountLifecycleOperationInProgressError);
  });

  it.each([
    ["email/send-verification", "email/verify", "email_verification_challenges", "lock-verify@example.invalid", 7],
    ["password/request-reset", "password/verify-code", "password_reset_challenges", "lock-reset@example.invalid", null]
  ] as const)("counts concurrent incorrect codes and locks %s at the limit", async (send, verify, table, email, id) => {
    await call(id, send, { email });
    const code = lastCode(email);
    const wrong = code === "000000" ? "111111" : "000000";
    const checks = Array.from({ length: 5 }, () => call(id, verify, { email, code: wrong }));
    for (const result of await Promise.allSettled(checks)) {
      expect(result).toMatchObject({ status: "rejected", reason: { status: 400 } });
    }
    const [rows] = await db.query("SELECT attempts,locked_until IS NOT NULL AS locked FROM ?? WHERE email=?", [table, email]);
    expect(rows).toEqual([{ attempts: 5, locked: 1 }]);
    await expect(call(id, verify, { email, code })).rejects.toMatchObject({
      status: 429, response: { error: { code: "ACCOUNT_LOCKED" } }
    });
  });

  it("requires the previous email confirmation token and a fresh code to unbind a verified address", async () => {
    const email = "new@example.invalid";
    await call(2, "email/send-change-confirmation");
    const code = lastCode("old@example.invalid");
    const result = await call(2, "email/verify-change-confirmation", { code });
    const { change_token } = (result.body as { data: { change_token: string } }).data;
    expect(change_token).toBeTruthy();
    await expect(call(2, "email/verify-change-confirmation", { code })).rejects.toMatchObject({ status: 400 });
    await call(2, "email/send-verification", { email });
    const target = { email, code: lastCode(email) };
    await expect(call(2, "email/verify", target)).rejects.toMatchObject({ status: 400 });
    await expect(call(2, "email/verify", { ...target, change_token })).resolves.toMatchObject({ status: 200 });
    expect(await emails.getUserById(2)).toMatchObject({ email, emailVerifiedAt: expect.any(Number) });
    await expect(call(2, "email/unbind", { code: target.code })).rejects.toMatchObject({ status: 400 });
    await db.execute("UPDATE email_verification_challenges SET created_at='2020-01-01' WHERE email=?", [email]);
    await call(2, "email/send-verification", { email });
    await expect(call(2, "email/unbind", { code: lastCode(email) })).resolves.toMatchObject({ status: 200 });
    expect(await emails.getUserById(2)).toMatchObject({ email: null, emailVerifiedAt: null });
  });

  it("does not accept an active-looking token or send reset mail for an inactive user", async () => {
    await expect(call(5, "email/status")).rejects.toMatchObject({ status: 401 });
    await expect(call(5, "password/change", { old_password: original, new_password: replacement, confirm_password: replacement }))
      .rejects.toMatchObject({ status: 401 });
    await expect(call(null, "password/request-reset", { email: "inactive@example.invalid" })).rejects.toMatchObject({ status: 400 });
    expect(mail).not.toHaveBeenCalled();
    expect(revoke).not.toHaveBeenCalled();
  });

  it("refuses duplicate addresses, missing credentials and expired codes before any account change", async () => {
    const email = "expired@example.invalid";
    await expect(call(null, "email/status")).rejects.toMatchObject({ status: 401 });
    await expect(call(null, "password/change")).rejects.toMatchObject({ status: 401 });
    await expect(call(7, "email/send-verification", { email })).rejects.toMatchObject({ status: 400 });
    expect(mail).not.toHaveBeenCalled();
    await call(9, "email/send-change-confirmation");
    const code = lastCode(email);
    await db.execute("UPDATE email_verification_challenges SET expires_at='2020-01-01' WHERE email=?", [email]);
    await expect(call(9, "email/unbind", { code })).rejects.toMatchObject({ status: 400 });
    await call(null, "password/request-reset", { email });
    await db.execute("UPDATE password_reset_challenges SET expires_at='2020-01-01' WHERE email=?", [email]);
    await expect(call(null, "password/reset", { email, code: lastCode(email), password: replacement }))
      .rejects.toMatchObject({ status: 400 });
    expect(await passwords.getCredentialById(9)).toMatchObject({ email, passwordHash: null });
    expect(revoke).not.toHaveBeenCalled();
  });

  it("commits a password change once and retries failed legacy revocation without repeating the change", async () => {
    const { refreshToken } = await issue(3);
    const change = (old_password = original) => call(3, "password/change", {
      old_password, new_password: replacement, confirm_password: replacement
    });
    const key = operationKeyForPasswordChange(3, original, replacement);
    await expect(change("Wrong!123")).rejects.toMatchObject({ status: 400 });
    await expect(sessions.findValidSession(refreshToken)).resolves.toMatchObject({ legacyUserId: 3 });
    revoke.mockResolvedValueOnce({ attempted: true, ok: false });
    await expect(change()).rejects.toMatchObject({ status: 503, response: { code: "SESSION_REVOCATION_PENDING" } });
    const hash = (await passwords.getCredentialById(3))!.passwordHash!;
    expect(await verifyLegacyPassword(original, hash)).toBe(false);
    expect(await verifyLegacyPassword(replacement, hash)).toBe(true);
    expect(await operations.pendingRevocations(key)).toEqual([3]);
    await expect(sessions.findValidSession(refreshToken)).rejects.toBeInstanceOf(InvalidRefreshTokenError);
    await expect(change()).resolves.toMatchObject({ status: 200 });
    expect(await operations.pendingRevocations(key)).toBeNull();
    expect(await operations.findCompleted(key)).toMatchObject({ id: 3 });
    expect((await passwords.getCredentialById(3))!.passwordHash).toBe(hash);
    await expect(change()).rejects.toMatchObject({ status: 409, response: { code: "ALREADY_APPLIED" } });
    expect(revoke).toHaveBeenCalledTimes(2);
    expect(revoke).toHaveBeenCalledWith(3, "password.change");
  }, 20000);

  it("consumes the reset code once and completes a failed Identity revocation on retry", async () => {
    const email = "reset@example.invalid";
    const { refreshToken } = await issue(4);
    await call(null, "password/request-reset", { email });
    const code = lastCode(email);
    await expect(call(null, "password/request-reset", { email })).rejects.toMatchObject({ status: 429 });
    const verify = () => call(null, "password/verify-code", { email, code });
    await expect(verify()).resolves.toMatchObject({ body: { valid: true } });
    const reset = (password = replacement) => call(null, "password/reset", { email, code, password });
    const key = operationKeyForPasswordReset(email, code, replacement);
    vi.spyOn(sessions, "revokeUserSessions").mockRejectedValueOnce(new Error("Test revocation unavailable"));
    await expect(reset()).rejects.toMatchObject({ status: 503, response: { code: "SESSION_REVOCATION_PENDING" } });
    expect(revoke).toHaveBeenCalledWith(4, "password.reset");
    expect(await operations.pendingRevocations(key)).toEqual([4]);
    const hash = (await passwords.getCredentialById(4))!.passwordHash!;
    expect(await verifyLegacyPassword(replacement, hash)).toBe(true);
    await expect(verify()).rejects.toMatchObject({ status: 400 });
    await expect(reset("OtherPassword-567")).rejects.toMatchObject({ status: 400 });
    await expect(reset()).resolves.toMatchObject({ status: 200 });
    await expect(sessions.findValidSession(refreshToken)).rejects.toBeInstanceOf(InvalidRefreshTokenError);
    expect((await passwords.getCredentialById(4))!.passwordHash).toBe(hash);
    expect(await operations.findCompleted(key)).toMatchObject({ id: 4 });
    await expect(reset()).rejects.toMatchObject({ status: 409 });
  }, 20000);

  it("refuses stale unbind and recovery requests after the account email changes", async () => {
    const email = "race@example.invalid";
    const previous = (await emails.getUserById(6))!;
    await call(null, "password/request-reset", { email });
    const code = lastCode(email);
    await db.query("UPDATE user SET email='other@example.invalid' WHERE id=6");
    await expect(emails.unbindEmail(6, 2, previous)).rejects.toMatchObject({ code: "UNBIND_FAILED" });
    await expect(call(null, "password/reset", { email, code, password: replacement })).rejects.toMatchObject({ status: 400 });
    expect(await passwords.getCredentialById(6)).toMatchObject({ email: "other@example.invalid", passwordHash: null });
  });
});
