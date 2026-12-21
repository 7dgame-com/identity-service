import "reflect-metadata";
import { generateKeyPairSync, sign } from "node:crypto";
import type { ExecutionContext } from "@nestjs/common";
import bcrypt from "bcryptjs";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { DeviceSnAccessGuard } from "../src/device-sn-access.guard.js";
import { RedisClient } from "../src/invitation-redis.reader.js";
import { JwtIssuerService } from "../src/jwt-issuer.service.js";
import type { LegacyUserReadModel } from "../src/legacy-identity.reader.js";
import { TokenIssuanceService } from "../src/token-issuance.service.js";

const { privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
const user: LegacyUserReadModel = {
  id: 7, username: "test", email: null, status: 10, nickname: null, emailVerifiedAt: null,
  createdAt: null, updatedAt: null, userInfo: {}, roles: ["user"], organizations: [], source: "legacy"
};
const credentials = { username: "test", password: "unit-only" };
const credential = { ...user, passwordHash: bcrypt.hashSync(credentials.password, 4) };

function fixture(phase = "accounts") {
  vi.stubEnv("IDENTITY_SHARED_WRITE_PHASE", phase);
  const jwt = new JwtIssuerService();
  const reader = {
    getUserCredentialByUsername: vi.fn(async () => credential),
    getUserById: vi.fn(async () => user),
    assertDeviceSnAuthorized: vi.fn()
  };
  const sessions = {
    isConfigured: () => true,
    issue: vi.fn(async ({ sessionId }: { sessionId: string }) => ({ sessionId, refreshToken: "issued" })),
    findValidSession: vi.fn(async () => ({ legacyUserId: user.id, sessionId: "legacy" })),
    rotate: vi.fn(async (_: string, { sessionId }: { sessionId: string }) => ({ sessionId, refreshToken: "rotated" })),
    revoke: vi.fn()
  };
  const service = new TokenIssuanceService(reader as never, sessions as never, jwt, {} as never);
  const guard = new DeviceSnAccessGuard(jwt, reader as never);
  return { jwt, reader, sessions, service, guard };
}

function context(token: string, path = "/v1/password/change", body?: unknown) {
  return {
    switchToHttp: () => ({ getRequest: () => ({ method: "POST", path, headers: { authorization: "Bearer " + token }, body }) })
  } as ExecutionContext;
}

function payload(token: string) {
  return JSON.parse(Buffer.from(token.split(".")[1], "base64url").toString("utf8"));
}

beforeEach(() => {
  vi.stubEnv("IDENTITY_JWT_PRIVATE_KEY_PEM", privateKey.export({ type: "pkcs8", format: "pem" }).toString());
  vi.stubEnv("IDENTITY_JWT_ISSUER", "shared-session-test");
  vi.stubEnv("IDENTITY_TOKEN_ISSUANCE_ENABLED", "true");
  vi.stubEnv("IDENTITY_INVITATION_REDIS_URL", "redis://127.0.0.1:6379/1");
  vi.spyOn(RedisClient.prototype, "connect").mockResolvedValue(undefined);
  vi.spyOn(RedisClient.prototype, "command").mockResolvedValue("2");
});
afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
});

describe("shared session version", () => {
  it("does not read Redis, change JWT shape or accept an extra QR field in off mode", async () => {
    const { service, guard, jwt, reader } = fixture("off");
    const login = await service.login(credentials);
    const token = login.token.accessToken;
    expect(payload(token)).not.toHaveProperty("session_version");
    expect(jwt.verifyAccessToken(token)).not.toHaveProperty("sessionVersion");
    await expect(guard.canActivate(context(token))).resolves.toBe(true);
    expect(reader.getUserCredentialByUsername).toHaveBeenCalledOnce();
    await expect(service.issueLegacyUserToken({ legacyUserId: 7, sessionVersion: 0 })).rejects.toMatchObject({ status: 400 });
    await service.refresh({ refreshToken: "legacy" });
    expect(RedisClient.prototype.connect).not.toHaveBeenCalled();
  });

  it.each(["accounts", "access"])("treats old tokens as version 0 in %s, including IAM request bodies", async phase => {
    const old = fixture("off").jwt.issue(user, "legacy").accessToken;
    const { guard, service, jwt } = fixture(phase);
    vi.mocked(RedisClient.prototype.command).mockResolvedValue(null);
    expect(jwt.verifyAccessToken(old).sessionVersion).toBe(0);
    await expect(guard.canActivate(context(old))).resolves.toBe(true);
    const refreshed = await service.refresh({ refreshToken: "legacy" });
    expect(payload(refreshed.token.accessToken).session_version).toBe(0);
    vi.mocked(RedisClient.prototype.command).mockResolvedValue("1");
    const current = (await service.issueRegisteredUser(user)).token.accessToken;
    expect(payload(current).session_version).toBe(1);
    await expect(guard.canActivate(context(current))).resolves.toBe(true);
    for (const path of ["/V1/EMAIL/VERIFY/", "/internal/shared-user/execute", "/internal/shared-user/authorize",
      "/internal/iam/plugin/me", "/v1/plugin-user/users", "/userinfo", "/authorize"]) {
      await expect(guard.canActivate(context(old, path))).rejects.toMatchObject({ status: 401 });
    }
    await expect(guard.canActivate(context(current, "/internal/iam/plugin/verify-token", { token: " " + old + " " })))
      .rejects.toMatchObject({ status: 401 });
    expect(RedisClient.prototype.command).toHaveBeenCalledWith("GET", "auth:session-version:v1:7");
    for (const path of ["/v1/auth/login", "/v1/auth/refresh", "/v1/password/request-reset", "/v1/password/reset"]) {
      await expect(guard.canActivate(context(old, path))).resolves.toBe(true);
    }
  });

  it("binds login and refresh to the version in the persisted session, ignoring caller overrides", async () => {
    const { service, jwt, sessions } = fixture();
    const login = await service.login(credentials);
    const claims = jwt.verifyAccessToken(login.token.accessToken);
    expect(claims.sessionVersion).toBe(2);
    expect(claims.sessionId).toMatch(/^sv1\.2\./);
    expect(claims.sessionId).toEqual(sessions.issue.mock.calls[0][0].sessionId);
    sessions.findValidSession.mockResolvedValue({ sessionId: claims.sessionId!, legacyUserId: 7 });
    const refreshed = await service.refresh({ refreshToken: "issued", sessionVersion: 9 });
    const rotated = jwt.verifyAccessToken(refreshed.token.accessToken);
    expect(rotated.sessionVersion).toBe(2);
    expect(rotated.sessionId).not.toBe(claims.sessionId);
    expect(rotated.sessionId).toEqual(sessions.rotate.mock.calls[0][1].sessionId);
    vi.mocked(RedisClient.prototype.command).mockResolvedValue("3");
    await expect(service.refresh({ refreshToken: "issued", sessionVersion: 3 })).rejects.toMatchObject({ status: 401 });
    expect(sessions.rotate).toHaveBeenCalledOnce();
  });

  it("rejects a stale or malformed QR claim but supports service issuance without a QR claim", async () => {
    const { service, sessions } = fixture();
    const issue = (sessionVersion?: unknown) => service.issueLegacyUserToken({ legacyUserId: 7, sessionVersion });
    for (const value of [0, 1, 3]) await expect(issue(value)).rejects.toMatchObject({ status: 401 });
    for (const value of [null, "2", -1, 1.5, Number.MAX_SAFE_INTEGER + 1]) {
      await expect(issue(value)).rejects.toMatchObject({ status: 400 });
    }
    expect(sessions.issue).not.toHaveBeenCalled();
    expect(payload((await issue(2)).token.accessToken).session_version).toBe(2);
    expect(payload((await issue()).token.accessToken).session_version).toBe(2);
  });

  it("rejects stale legacy or malformed refresh records even if batch revocation is still pending", async () => {
    const { service, sessions } = fixture();
    for (const sessionId of ["legacy", "sv1.0.old", "sv1.NaN.old", "sv1.02.old", "sv1.9007199254740992.old"]) {
      sessions.findValidSession.mockResolvedValue({ legacyUserId: 7, sessionId });
      await expect(service.refresh({ refreshToken: "old" })).rejects.toMatchObject({ status: 401 });
    }
    expect(sessions.rotate).not.toHaveBeenCalled();
  });

  it("does not upgrade an old password check after a concurrent reset or deactivation", async () => {
    const { reader, service, sessions } = fixture();
    for (const changed of [{ ...credential, status: 0 }, { ...credential, passwordHash: "changed" }]) {
      reader.getUserCredentialByUsername.mockResolvedValueOnce(credential).mockResolvedValueOnce(changed);
      await expect(service.login(credentials)).rejects.toMatchObject({ status: 401 });
    }
    expect(sessions.issue).not.toHaveBeenCalled();
  });

  it("returns no token if revocation races a new issue or rotation", async () => {
    const { sessions, service } = fixture();
    vi.mocked(RedisClient.prototype.command).mockResolvedValueOnce("1").mockResolvedValueOnce("2");
    await expect(service.issueLegacyUserToken({ legacyUserId: 7, sessionVersion: 1 })).rejects.toMatchObject({ status: 401 });
    expect(sessions.revoke).toHaveBeenCalledWith("issued");
    vi.mocked(RedisClient.prototype.command).mockResolvedValueOnce(null).mockResolvedValueOnce("1");
    await expect(service.refresh({ refreshToken: "old" })).rejects.toMatchObject({ status: 401 });
    expect(sessions.revoke).toHaveBeenCalledWith("rotated");
  });

  it("denies malformed signed claims before checking storage", async () => {
    const { jwt, guard } = fixture();
    const base = jwt.issue(user, "ordinary").accessToken;
    for (const session_version of [null, "0", false, -1, 0.5, Number.MAX_SAFE_INTEGER + 1]) {
      const input = base.split(".")[0] + "." + Buffer.from(JSON.stringify({ ...payload(base), session_version })).toString("base64url");
      const signature = sign("sha256", Buffer.from(input), { key: privateKey, dsaEncoding: "ieee-p1363" });
      await expect(guard.canActivate(context(input + "." + signature.toString("base64url")))).rejects.toMatchObject({ status: 401 });
    }
    expect(RedisClient.prototype.command).not.toHaveBeenCalled();
  });

  it("fails closed on missing, malformed or unavailable Redis, including device tokens", async () => {
    const { jwt, guard, service } = fixture();
    const token = jwt.issue(user, "legacy", { authMethod: "device_sn", deviceSnId: 42 }).accessToken;
    for (const value of ["", "00", "2.0", "-1", "9007199254740992"]) {
      vi.mocked(RedisClient.prototype.command).mockResolvedValueOnce(value);
      await expect(guard.canActivate(context(token, "/userinfo"))).rejects.toMatchObject({ status: 503 });
    }
    vi.mocked(RedisClient.prototype.connect).mockRejectedValueOnce(new Error("redis unavailable"));
    await expect(service.issueLegacyUserToken({ legacyUserId: 7 })).rejects.toMatchObject({ status: 503 });
    vi.stubEnv("IDENTITY_INVITATION_REDIS_URL", "");
    await expect(fixture().service.login(credentials)).rejects.toMatchObject({ status: 503 });
  });
});
