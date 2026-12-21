import { Injectable, ServiceUnavailableException } from "@nestjs/common";
import { loadConfig } from "./config.js";

export interface PasswordResetCodeEmail {
  email: string;
  code: string;
  locale?: string;
  i18n?: Record<string, unknown>;
}

export interface EmailVerificationCodeEmail {
  email: string;
  code: string;
  locale?: string;
  i18n?: Record<string, unknown>;
}

@Injectable()
export class EmailDeliveryService {
  private readonly config = loadConfig();

  private transport() {
    const { emailDelivery, legacySessionRevoke, sharedWritePhase } = this.config;
    if (emailDelivery.webhookUrl) {
      return { url: emailDelivery.webhookUrl, relay: false, token: emailDelivery.webhookToken };
    }
    // Only reuse the explicitly configured, trusted session callback. Do not
    // attach this credential to an email webhook or a URL supplied by a client.
    if (sharedWritePhase === "off" || !emailDelivery.sharedRelay || !legacySessionRevoke.enabled ||
        !legacySessionRevoke.url || !legacySessionRevoke.token) return;
    try {
      const url = new URL(legacySessionRevoke.url);
      if (!["http:", "https:"].includes(url.protocol) || url.username || url.password || url.search || url.hash ||
          url.pathname !== "/v1/internal-identity/revoke-sessions") return;
      url.pathname = "/v1/internal-identity/send-code-email";
      return { url: url.href, relay: true, token: legacySessionRevoke.token };
    } catch {
      return;
    }
  }

  isConfigured(): boolean {
    return Boolean(this.transport());
  }

  async sendPasswordResetCode(input: PasswordResetCodeEmail): Promise<void> {
    return this.sendCodeEmail("password_reset_code", input);
  }

  async sendEmailVerificationCode(input: EmailVerificationCodeEmail): Promise<void> {
    return this.sendCodeEmail("email_verification_code", input);
  }

  private async sendCodeEmail(type: "password_reset_code" | "email_verification_code", input: PasswordResetCodeEmail | EmailVerificationCodeEmail): Promise<void> {
    const target = this.transport();
    if (!target) {
      throw new ServiceUnavailableException({
        code: "EMAIL_WEBHOOK_NOT_CONFIGURED",
        message: "Email delivery webhook is not configured."
      });
    }

    const headers = new Headers({
      Accept: "application/json",
      "Content-Type": "application/json"
    });
    if (target.relay) {
      headers.set("X-Identity-Internal-Token", target.token!);
    } else if (target.token) {
      headers.set("Authorization", `Bearer ${target.token}`);
    }

    let response: Response;
    try {
      response = await fetch(target.url, {
        method: "POST",
        redirect: "error",
        headers,
        body: JSON.stringify({
          type,
          email: input.email,
          code: input.code,
          locale: input.locale ?? "en-US",
          i18n: target.relay ? undefined : input.i18n ?? {}
        }),
        signal: AbortSignal.timeout(target.relay ? 26000 : 3000)
      });
    } catch (error) {
      throw new ServiceUnavailableException({
        code: "EMAIL_WEBHOOK_UNAVAILABLE",
        message: "Email delivery webhook is unavailable.",
        detail: error instanceof Error ? error.message : String(error)
      });
    }

    const receipt: unknown = response.ok && target.relay ? await response.json().catch(() => null) : null;
    if (!response.ok || (target.relay && (!receipt || typeof receipt !== "object" ||
        !("success" in receipt) || receipt.success !== true))) {
      throw new ServiceUnavailableException({
        code: "EMAIL_WEBHOOK_REJECTED",
        message: "Email delivery webhook rejected the request.",
        status: response.status
      });
    }
  }
}
