import "reflect-metadata";
import { generateKeyPairSync, sign } from "node:crypto";
import type { INestApplication } from "@nestjs/common";
import { Test } from "@nestjs/testing";
import mysql from "mysql2/promise";
import request from "supertest";
import { listenTestApp } from "./listen-test-app.js";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { AppModule } from "../src/app.module.js";
import { RedisClient } from "../src/invitation-redis.reader.js";
import { JwtIssuerService } from "../src/jwt-issuer.service.js";
import type { LegacyUserReadModel } from "../src/legacy-identity.reader.js";

const path = "/internal/session/subject";
const key = "test-only-".repeat(4);
const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
const user: LegacyUserReadModel = {
  id: 7, username: "test", email: null, status: 10, nickname: null, emailVerifiedAt: null,
  createdAt: null, updatedAt: null, userInfo: {}, roles: ["user"], organizations: [], source: "legacy"
};
const query = vi.fn();
let app: INestApplication;
let authorization: string;

async function start() {
  const module = await Test.createTestingModule({ imports: [AppModule] }).compile();
  app = module.createNestApplication();
  await listenTestApp(app);
  return request(app.getHttpServer());
}

function withClaims(changes: Record<string, unknown>) {
  const [header, body] = authorization.slice(7).split(".");
  const data = { ...JSON.parse(Buffer.from(body, "base64url").toString()), ...changes };
  const input = header + "." + Buffer.from(JSON.stringify(data)).toString("base64url");
  const signature = sign("sha256", Buffer.from(input), { key: privateKey, dsaEncoding: "ieee-p1363" });
  return "Bearer " + input + "." + signature.toString("base64url");
}

beforeEach(() => {
  vi.stubEnv("LEGACY_DB_HOST", "127.0.0.1");
  vi.stubEnv("LEGACY_DB_USER", "test");
  vi.stubEnv("AIUI_SERVICE_KEY", key);
  vi.stubEnv("IDENTITY_INTERNAL_API_TOKEN", "other-service-key".repeat(3));
  vi.stubEnv("IDENTITY_SHARED_WRITE_PHASE", "access");
  vi.stubEnv("IDENTITY_JWT_ISSUER", "session-test");
  vi.stubEnv("IDENTITY_JWT_AUDIENCE", "xrugc-api");
  vi.stubEnv("IDENTITY_JWT_PRIVATE_KEY_PEM", privateKey.export({ type: "pkcs8", format: "pem" }).toString());
  vi.stubEnv("IDENTITY_JWT_PUBLIC_KEY_PEM", publicKey.export({ type: "spki", format: "pem" }).toString());
  vi.stubEnv("IDENTITY_INVITATION_REDIS_URL", "redis://127.0.0.1:6379/1");
  vi.spyOn(RedisClient.prototype, "connect").mockResolvedValue(undefined);
  vi.spyOn(RedisClient.prototype, "command").mockResolvedValue("3");
  vi.spyOn(mysql, "createPool").mockReturnValue({ query, end: vi.fn() } as never);
  query.mockReset().mockResolvedValue([[{ organizationId: 2 }, { organizationId: 5 }]]);
  authorization = "Bearer " + new JwtIssuerService().issue(user, "sv1.3.subject").accessToken;
});

afterEach(async () => {
  await app?.close();
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
});

describe("AIUI human session subject", () => {
  it("reports only an active user's current subject and organizations", async () => {
    const api = await start();
    const headers = { authorization, "x-aiui-service-key": key };
    await api.get(path).set(headers).expect("Cache-Control", "no-store")
      .expect(200, { userId: 7, sessionKind: "human", organizationIds: [2, 5] });
    expect(RedisClient.prototype.command).toHaveBeenCalledWith("GET", "auth:session-version:v1:7");
    expect(query).toHaveBeenCalledWith(expect.stringContaining("u.status = 10"), [7]);
    query.mockResolvedValueOnce([[{ organizationId: null }]]);
    await api.get(path).set(headers).expect(200, { userId: 7, sessionKind: "human", organizationIds: [] });
    query.mockResolvedValueOnce([[]]);
    await api.get(path).set(headers).expect(401);
  });

  it.each([
    ["AIUI_SERVICE_KEY", ""], ["AIUI_SERVICE_KEY", "short"], ["IDENTITY_SHARED_WRITE_PHASE", "accounts"],
    ["IDENTITY_SHARED_WRITE_PHASE", "off"], ["IDENTITY_JWT_AUDIENCE", ""], ["IDENTITY_JWT_PUBLIC_KEY_PEM", "invalid"]
  ])("fails closed when %s is unavailable or disabled", async (name, value) => {
    vi.stubEnv(name, value);
    const api = await start();
    await api.get(path).set({ authorization, "x-aiui-service-key": key }).expect(503);
    expect(query).not.toHaveBeenCalled();
  });

  it("requires one dedicated service key and one bearer token", async () => {
    const api = await start();
    await api.get(path).set({ authorization }).expect(403);
    await api.get(path).set({ authorization, "x-aiui-service-key": "other-service-key".repeat(3) }).expect(403);
    await api.get(path).set({ authorization, "x-aiui-service-key": [key, key] }).expect(403);
    await api.get(path).set({ "x-aiui-service-key": key }).expect(401);
    await api.get(path).set({ Authorization: [authorization, authorization], "x-aiui-service-key": key }).expect(401);
    expect(RedisClient.prototype.command).not.toHaveBeenCalled();
    expect(query).not.toHaveBeenCalled();
  });

  it("rejects device logins, a mismatched subject, expired, malformed or non-session tokens", async () => {
    const api = await start();
    const check = (token: string) => api.get(path).set({ authorization: token, "x-aiui-service-key": key });
    const jwt = new JwtIssuerService();
    const device = jwt.issue(user, "sv1.3.device", { authMethod: "device_sn", deviceSnId: 4 });
    await check("Bearer " + device.accessToken).expect(403);
    await check("Bearer " + jwt.issueOidcIdToken({
      user, audience: "xrugc-api", issuer: "session-test", authTime: new Date()
    }).accessToken).expect(401);
    await check(authorization + "bad").expect(401);
    for (const claims of [
      { sub: "8" }, { uid: true, sub: "1" }, { exp: 1 }, { iat: Math.floor(Date.now() / 1000) + 9 },
      { session_id: "" }, { iss: "another" }, { aud: "another" }, { device_sn_id: 4 }, { auth_method: "other" }
    ]) await check(withClaims(claims)).expect(401);
    expect(query).not.toHaveBeenCalled();
  });

  it("checks revocations every time and never falls back when either store is unavailable", async () => {
    const api = await start();
    const read = () => api.get(path).set({ authorization, "x-aiui-service-key": key });
    vi.mocked(RedisClient.prototype.command).mockResolvedValueOnce("4").mockRejectedValueOnce(new Error("offline"));
    await read().expect(401);
    await read().expect(503);
    expect(query).not.toHaveBeenCalled();
    query.mockRejectedValueOnce(new Error("database details")).mockResolvedValueOnce([[{ organizationId: 0 }]]);
    const response = await read().expect(503);
    expect(response.text).not.toContain("database details");
    await read().expect(503);
  });
});
