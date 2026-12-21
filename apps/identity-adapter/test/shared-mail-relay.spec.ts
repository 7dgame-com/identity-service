import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { EmailDeliveryService } from "../src/email-delivery.service.js";

const input = { code: "120043", email: "test@example.invalid", locale: "zh-CN", i18n: { untrusted: "custom" } };
const send = vi.fn<typeof fetch>();
beforeEach(() => {
  vi.stubEnv("IDENTITY_SHARED_WRITE_PHASE", "accounts");
  vi.stubEnv("IDENTITY_SHARED_MAIL_RELAY_ENABLED", "true");
  vi.stubEnv("IDENTITY_EMAIL_WEBHOOK_URL", "");
  vi.stubEnv("IDENTITY_LEGACY_SESSION_REVOKE_ENABLED", "true");
  vi.stubEnv("IDENTITY_LEGACY_SESSION_REVOKE_URL", "http://api-d/v1/internal-identity/revoke-sessions");
  vi.stubEnv("IDENTITY_LEGACY_SESSION_REVOKE_TOKEN", "internal-test");
  vi.stubGlobal("fetch", send);
});
afterEach(() => {
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
  send.mockReset();
});

describe("shared email delivery", () => {
  it.each(["accounts", "access"])("uses the existing internal callback origin in %s", async phase => {
    vi.stubEnv("IDENTITY_SHARED_WRITE_PHASE", phase);
    send.mockResolvedValueOnce(Response.json({ success: true }));
    await new EmailDeliveryService().sendPasswordResetCode(input);
    const [url, init] = send.mock.calls[0];
    expect(url).toBe("http://api-d/v1/internal-identity/send-code-email");
    expect(init?.redirect).toBe("error");
    const headers = new Headers(init?.headers);
    expect(headers.get("X-Identity-Internal-Token")).toBe("internal-test");
    expect(headers.has("Authorization")).toBe(false);
    expect(JSON.parse(String(init?.body))).toEqual({
      code: input.code, email: input.email, locale: input.locale, type: "password_reset_code"
    });
  });
  it.each([
    ["IDENTITY_SHARED_MAIL_RELAY_ENABLED", undefined],
    ["IDENTITY_SHARED_WRITE_PHASE", "off"],
    ["IDENTITY_LEGACY_SESSION_REVOKE_ENABLED", "false"],
    ["IDENTITY_LEGACY_SESSION_REVOKE_TOKEN", ""],
    ["IDENTITY_LEGACY_SESSION_REVOKE_URL", "https://elsewhere.invalid/"]
  ] as const)("disables unconfigured relay %s", async (key, value) => {
    vi.stubEnv(key, value);
    const service = new EmailDeliveryService();
    expect(service.isConfigured()).toBe(false);
    await expect(service.sendEmailVerificationCode(input)).rejects.toMatchObject({ status: 503 });
    expect(send).not.toHaveBeenCalled();
  });
  it("keeps a configured webhook separate from the internal service", async () => {
    vi.stubEnv("IDENTITY_EMAIL_WEBHOOK_URL", "http://mail.test/send");
    vi.stubEnv("IDENTITY_EMAIL_WEBHOOK_TOKEN", "test-webhook");
    send.mockResolvedValueOnce(new Response(null, { status: 204 }));
    await new EmailDeliveryService().sendEmailVerificationCode(input);
    const [url, init] = send.mock.calls[0];
    expect(url).toBe("http://mail.test/send");
    expect(new Headers(init?.headers).has("X-Identity-Internal-Token")).toBe(false);
    expect(new Headers(init?.headers).get("Authorization")).toBe("Bearer test-webhook");
  });
  it("requires a positive acknowledgement and does not retry", async () => {
    send.mockResolvedValueOnce(new Response("no"));
    await expect(new EmailDeliveryService().sendEmailVerificationCode(input)).rejects.toMatchObject({ status: 503 });
    expect(send).toHaveBeenCalledTimes(1);
  });
});
