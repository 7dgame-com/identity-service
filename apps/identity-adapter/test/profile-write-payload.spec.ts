import { afterEach, describe, expect, it, vi } from "vitest";
import { ProfileWriteService } from "../src/profile-write.service.js";
import { profileWriteRequestFingerprint } from "../src/profile-write-operation.repository.js";

function fixture(status = 200, mode = "dual-write") {
  vi.stubEnv("IDENTITY_IAM_PROFILE_WRITE_MODE", mode);
  vi.stubEnv("IDENTITY_IAM_PROFILE_WRITE_DUAL_WRITE_EXECUTION_ENABLED", "true");
  vi.stubEnv("IDENTITY_IAM_PROFILE_WRITE_ROLLOUT_MODE", "full");
  vi.stubEnv("IDENTITY_IAM_PROFILE_WRITE_LEGACY_API_BASE_URL", "http://legacy.invalid");
  const begin = vi.fn(async (_input: { operationKey: string; metadata: unknown }) => ({ duplicate: false }));
  const write = vi.fn(async (_input: { metadata: { profile: unknown } }) => 1);
  const fetchMock = vi.fn(async (_url: URL, _init: RequestInit) => Response.json({ success: status === 200 }, { status }));
  vi.stubGlobal("fetch", fetchMock);
  const update = vi.fn();
  const service = new ProfileWriteService(
    { isConfigured: () => true, begin, update } as never,
    { isConfigured: () => true, upsertIdentityUserProfileShadow: write } as never,
    { verifyAccessToken: () => ({ uid: 7, username: "user" }) } as never,
    {} as never
  );
  const submit = (body: unknown) => service.proxy({
    method: "PUT", body, headers: { authorization: "Bearer fixture", "idempotency-key": "existing-client" }
  }, "v1/user/update");
  return { submit, begin, write, update, fetchMock };
}

describe("dual-write profile payloads", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    vi.unstubAllEnvs();
  });

  it.each([
    { status: 200, body: { success: false, message: "rejected" } },
    { status: 200, body: { code: "4001", success: true } },
    { status: 200, body: { code: 0, data: { success: false } } },
    { status: 302, body: { success: true } }
  ])("forwards a rejected profile response without writing the shadow $body", async ({ status, body }) => {
    const { submit, update, write, fetchMock } = fixture();
    fetchMock.mockResolvedValueOnce(Response.json(body, { status }));
    expect(await submit({ nickname: "no change" })).toEqual({ status, body, mode: "dual-write" });
    expect(write).not.toHaveBeenCalled();
    expect(update).toHaveBeenCalledWith(expect.objectContaining({
      status: "failed", legacyStatus: String(status), identityStatus: "skipped", compensationStatus: "none", errorCode: "LegacyRejected"
    }));
  });

  it.each([
    { status: 200, text: "" },
    { status: 200, text: "<html>private-value</html>" },
    { status: 200, text: '{"code":0,"data":' },
    { status: 202, text: '{"success":true}' }
  ])("does not apply an unconfirmed profile reply $status $text", async ({ status, text }) => {
    const { submit, write, update, fetchMock } = fixture();
    fetchMock.mockResolvedValueOnce(new Response(text, { status }));
    const response = await submit({ nickname: "pending" });
    expect(response.status).toBe(status);
    expect(write).not.toHaveBeenCalled();
    expect(update).toHaveBeenCalledWith(expect.objectContaining({
      status: "failed", compensationStatus: "required", identityStatus: "skipped", errorCode: "LegacyResponseUnconfirmed"
    }));
    expect(JSON.stringify(update.mock.calls)).not.toContain("private-value");
  });

  it.each([{ id: 8 }, { user_id: "8" }, { id: 7, legacyUserId: 8 }, { id: null }])(
    "does not confirm the caller's profile from a conflicting receipt %j", async target => {
      const { submit, update, write, fetchMock } = fixture();
      const body = { success: true, data: { ...target, nickname: "different-subject" } };
      fetchMock.mockResolvedValueOnce(Response.json(body));
      expect(await submit({ nickname: "mine" })).toEqual({ status: 200, body, mode: "dual-write" });
      expect(write).not.toHaveBeenCalled();
      expect(update.mock.calls[0][0]).toMatchObject({
        status: "failed", identityStatus: "skipped", compensationStatus: "required",
        metadata: { compensation: { reason: "legacy-response-target-mismatch" } }
      });
      expect(JSON.stringify(update.mock.calls)).not.toContain("different-subject");
    }
  );

  it("distinguishes a profile HTTP rejection from an unavailable upstream", async () => {
    const { submit, write, update } = fixture(403);
    await expect(submit({ nickname: "no change" })).rejects.toMatchObject({ status: 403, response: { success: false } });
    expect(update).toHaveBeenCalledWith(expect.objectContaining({
      status: "failed", legacyStatus: "403", errorCode: "LegacyRejected"
    }));
    expect(write).not.toHaveBeenCalled();
  });

  it.each([
    { info: '{"lang":"中文","nested":{"empty":null}}', expected: { lang: "中文", nested: { empty: null } } },
    { info: JSON.stringify({ name: "O'Reilly" }), expected: { name: "O'Reilly" } },
    { info: JSON.stringify(["first','last"]), expected: ["first','last"] },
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
    await submit({ info: JSON.stringify({ details: [{ name: "user's name", token: "private-value" }] }) });
    expect(JSON.stringify(begin.mock.calls)).not.toContain("private-value");
    expect(write.mock.calls[0][0].metadata.profile).toEqual({
      info: { details: [{ name: "user's name", token: "[redacted]" }] }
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

  it("forwards invalid structured info without making the pending JSON column fail first", async () => {
    const { submit, begin, fetchMock, write } = fixture(400);
    const body = { nickname: "valid", info: { nested: ["\ud900"] } };
    await expect(submit(body)).rejects.toMatchObject({ status: 400 });
    expect(fetchMock.mock.calls[0][1].body).toBe(JSON.stringify(body));
    const op = begin.mock.calls[0][0];
    expect(op.operationKey).toContain(profileWriteRequestFingerprint(body).slice(0, 48));
    expect(op.metadata).toMatchObject({ redactedBody: { nickname: "valid" } });
    expect(JSON.stringify(op.metadata)).not.toContain("\\ud900");
    expect(write).not.toHaveBeenCalled();
  });

  it("keeps storable fields and ignores malformed extra evidence without changing the original payload", async () => {
    const { submit, begin, fetchMock, write } = fixture();
    const info = { language: "中文", text: "🧡", password: "private-value" };
    const body = { info, ["a".repeat(65536)]: 1, company: { ["🧡".repeat(16384)]: 2 }, extra: "\udc00" };
    await submit(body);
    expect(fetchMock.mock.calls[0][1].body).toBe(JSON.stringify(body));
    const expected = { info: { ...info, password: "[redacted]" } };
    expect((begin.mock.calls[0][0].metadata as { redactedBody: unknown }).redactedBody).toEqual(expected);
    expect(write.mock.calls[0][0].metadata.profile).toEqual(expected);
  });

  it.each(["legacy-proxy", "dual-write"])("rejects overflowing profile numbers before %s can serialize them as null", async mode => {
    const { submit, begin, fetchMock, write } = fixture(200, mode);
    for (const value of [Infinity, -Infinity]) {
      await expect(submit({ info: [{ value }] })).rejects.toMatchObject({
        status: 400, response: { status: 400, name: "Bad Request", code: 0, message: "用户资料无效" }
      });
    }
    expect(begin).not.toHaveBeenCalled();
    expect(fetchMock).not.toHaveBeenCalled();
    expect(write).not.toHaveBeenCalled();
    await expect(submit({ info: [null, 1e200] })).resolves.toMatchObject({ status: 200 });
  });
});
