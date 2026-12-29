import { afterEach, describe, expect, it, vi } from "vitest";
import { ProfileWriteService } from "../src/profile-write.service.js";
import { profileWriteRequestFingerprint } from "../src/profile-write-operation.repository.js";

function fixture(status = 200) {
  vi.stubEnv("IDENTITY_IAM_PROFILE_WRITE_MODE", "dual-write");
  vi.stubEnv("IDENTITY_IAM_PROFILE_WRITE_DUAL_WRITE_EXECUTION_ENABLED", "true");
  vi.stubEnv("IDENTITY_IAM_PROFILE_WRITE_ROLLOUT_MODE", "full");
  vi.stubEnv("IDENTITY_IAM_PROFILE_WRITE_LEGACY_API_BASE_URL", "http://legacy.invalid");
  const begin = vi.fn(async (_input: { operationKey: string; metadata: unknown }) => ({ duplicate: false }));
  const write = vi.fn(async (_input: { metadata: { profile: unknown } }) => 1);
  const fetchMock = vi.fn(async (_url: URL, _init: RequestInit) => Response.json({ success: status === 200 }, { status }));
  vi.stubGlobal("fetch", fetchMock);
  const service = new ProfileWriteService(
    { isConfigured: () => true, begin, update: vi.fn() } as never,
    { isConfigured: () => true, upsertIdentityUserProfileShadow: write } as never,
    { verifyAccessToken: () => ({ uid: 7, username: "user" }) } as never,
    {} as never
  );
  const submit = (body: unknown) => service.proxy({
    method: "PUT", body, headers: { authorization: "Bearer fixture", "idempotency-key": "existing-client" }
  }, "v1/user/update");
  return { submit, begin, write, fetchMock };
}

describe("dual-write profile payloads", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    vi.unstubAllEnvs();
  });

  it.each([
    { info: '{"lang":"中文","nested":{"empty":null}}', expected: { lang: "中文", nested: { empty: null } } },
    { info: "{'list':[1,null]}", expected: { list: [1, null] } },
    { info: '[1,{"item":true}]', expected: [1, { item: true }] },
    { info: "[]", expected: [] },
    { info: "{}", expected: {} },
    { info: null, expected: null }
  ])("keeps the original request and key but stores structured info for $info", async ({ info, expected }) => {
    const { submit, fetchMock, begin, write } = fixture();
    const body = Object.freeze({ nickname: "current", info });
    const response = await submit(body);
    expect(response).toEqual({ status: 200, body: { success: true }, mode: "dual-write" });
    expect(fetchMock.mock.calls[0][1].body).toBe(JSON.stringify(body));
    expect(begin.mock.calls[0][0].operationKey).toContain(profileWriteRequestFingerprint(body).slice(0, 48));
    expect(write.mock.calls[0][0].metadata.profile).toEqual({ nickname: "current", info: expected });
  });

  it("redacts nested fields in both the pending operation and the stored profile", async () => {
    const { submit, begin, write } = fixture();
    await submit({ info: JSON.stringify({ details: [{ name: "kept", token: "private-value" }] }) });
    expect(JSON.stringify(begin.mock.calls)).not.toContain("private-value");
    expect(write.mock.calls[0][0].metadata.profile).toEqual({
      info: { details: [{ name: "kept", token: "[redacted]" }] }
    });
  });

  it("keeps rejected text out of the pending operation and delegates validation to the original API", async () => {
    const { submit, begin, fetchMock, write } = fixture(400);
    const body = { info: '{"secret":"private-value",}' };
    await expect(submit(body)).rejects.toMatchObject({ status: 400 });
    expect(fetchMock.mock.calls[0][1].body).toBe(JSON.stringify(body));
    expect(JSON.stringify(begin.mock.calls)).not.toContain("private-value");
    expect(write).not.toHaveBeenCalled();
  });
});
