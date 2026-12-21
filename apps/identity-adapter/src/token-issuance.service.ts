import { createHash, randomBytes } from "node:crypto";
import { BadRequestException, Injectable, NotFoundException, UnauthorizedException } from "@nestjs/common";
import { z } from "zod";
import { loadConfig } from "./config.js";
import { IdentitySessionRepository, InvalidRefreshTokenError } from "./identity-session.repository.js";
import { JwtIssuerService } from "./jwt-issuer.service.js";
import { LegacyIdentityReader, LegacyUserReadModel } from "./legacy-identity.reader.js";
import { verifyLegacyPassword } from "./legacy-password.js";
import { LoginAuditService } from "./login-audit.service.js";
import { assertDeviceSnAccount, deviceSnSource, throwDeviceSnFailure, type DeviceSnSource } from "./device-sn-source.js";
import { sharedSessionVersion, storedSessionVersion } from "./shared-session-version.js";

const loginSchema = z.object({
  username: z.string().min(1).max(255),
  password: z.string().min(1).max(1024)
});

const refreshSchema = z.object({
  refreshToken: z.string().min(1).max(4096)
});

const logoutSchema = z.object({
  refreshToken: z.string().min(1).max(4096).optional().nullable()
});

const issueUserTokenSchema = z.object({
  legacyUserId: z.coerce.number().int().positive(),
  auth_method: z.literal("device_sn").optional(),
  device_sn_id: z.number().int().positive().optional()
}).strict();

const sharedIssueUserTokenSchema = issueUserTokenSchema.extend({
  sessionVersion: z.number().int().nonnegative().max(Number.MAX_SAFE_INTEGER).optional()
});

export interface RequestContext {
  ip?: string | null;
  userAgent?: string | null;
}

export interface AuthTokenResponse {
  success: true;
  message: "login" | "refresh" | "register";
  token: {
    token: string;
    accessToken: string;
    refreshToken: string;
    expires: string;
    tokenType: "Bearer";
  };
}

@Injectable()
export class TokenIssuanceService {
  private readonly config = loadConfig();

  constructor(
    private readonly legacyReader: LegacyIdentityReader,
    private readonly sessions: IdentitySessionRepository,
    private readonly jwtIssuer: JwtIssuerService,
    private readonly loginAudit: LoginAuditService
  ) {}

  async login(payload: unknown, context: RequestContext = {}): Promise<AuthTokenResponse> {
    this.assertEnabled();
    const parsed = parseBody(loginSchema, payload);

    const credential = await this.legacyReader.getUserCredentialByUsername(parsed.username);
    if (!credential?.passwordHash || !(await verifyLegacyPassword(parsed.password, credential.passwordHash))) {
      throw new UnauthorizedException({
        code: "INVALID_CREDENTIALS",
        message: "Username or password is invalid."
      });
    }

    const sessionId = await this.newSessionId(credential.id);
    if (this.config.sharedWritePhase !== "off") {
      // A password reset could have committed during bcrypt. Never upgrade a
      // successful check of the old hash to a session in the new version.
      const current = await this.legacyReader.getUserCredentialByUsername(parsed.username);
      if (current?.id !== credential.id || current.passwordHash !== credential.passwordHash || current.status !== 10) {
        throw new UnauthorizedException({ code: "INVALID_CREDENTIALS", message: "Username or password is invalid." });
      }
    }
    const user = await this.requireLegacyUser(credential.id);
    const response = await this.issueForUser(user, sessionId, context, "login");

    await this.recordLoginAudit(user, sessionId, context);

    return response;
  }

  async refresh(payload: unknown, context: RequestContext = {}): Promise<AuthTokenResponse> {
    this.assertEnabled();
    const parsed = parseBody(refreshSchema, payload);

    let source: DeviceSnSource | null = null;
    try {
      const current = await this.sessions.findValidSession(parsed.refreshToken);
      source = deviceSnSource(current.authMethod, current.deviceSnId);
      const nextSessionId = await this.newSessionId(current.legacyUserId,
        this.config.sharedWritePhase === "off" ? undefined : storedSessionVersion(current.sessionId));
      const user = await this.requireLegacyUser(current.legacyUserId);
      await this.assertDeviceSource(user, source);
      const refreshExpiresAt = this.refreshExpiresAt();
      const rotated = await this.sessions.rotate(parsed.refreshToken, {
        legacyUserId: user.id,
        username: user.username,
        sessionId: nextSessionId,
        expiresAt: refreshExpiresAt,
        ipAddressHash: hashMaybe(context.ip),
        userAgentHash: hashMaybe(context.userAgent),
        ...(source ?? {})
      });
      // Recheck after rotation as well: disabling may race with the identity DB write.
      await this.assertDeviceSource(user, source);
      await this.checkIssuedSession(user.id, rotated);
      const token = this.jwtIssuer.issue(user, rotated.sessionId, source);

      return tokenResponse("refresh", token.accessToken, rotated.refreshToken, token.expiresAt);
    } catch (error) {
      if (error instanceof InvalidRefreshTokenError) {
        throw new UnauthorizedException({
          code: source ? "DEVICE_SN_REFRESH_INVALID" : "REFRESH_TOKEN_INVALID",
          message: "Refresh token is invalid."
        });
      }
      if (source) throwDeviceSnFailure(error);
      throw error;
    }
  }

  async logout(payload: unknown): Promise<{ success: true; message: "logout"; revoked: boolean }> {
    this.assertEnabled();
    const parsed = parseBody(logoutSchema, payload ?? {});
    const revoked = await this.sessions.revoke(parsed.refreshToken);

    return { success: true, message: "logout", revoked };
  }

  async issueRegisteredUser(user: LegacyUserReadModel, context: RequestContext = {}): Promise<AuthTokenResponse> {
    this.assertEnabled();
    const sessionId = await this.newSessionId(user.id);

    return this.issueForUser(user, sessionId, context, "register");
  }

  async issueLegacyUserToken(payload: unknown, context: RequestContext = {}): Promise<AuthTokenResponse> {
    this.assertEnabled();
    const parsed: z.infer<typeof sharedIssueUserTokenSchema> = this.config.sharedWritePhase === "off"
      ? parseBody(issueUserTokenSchema, payload) : parseBody(sharedIssueUserTokenSchema, payload);
    const source = deviceSnSource(parsed.auth_method, parsed.device_sn_id);
    try {
      const sessionId = await this.newSessionId(parsed.legacyUserId, parsed.sessionVersion);
      const user = await this.requireLegacyUser(parsed.legacyUserId);
      return await this.issueForUser(user, sessionId, context, "login", source);
    } catch (error) {
      if (source) throwDeviceSnFailure(error);
      throw error;
    }
  }

  private async newSessionId(uid: number, expected?: number): Promise<string> {
    if (this.config.sharedWritePhase === "off") return randomId();
    const version = await sharedSessionVersion(this.config, uid, expected);
    return "sv1." + version + "." + randomId();
  }

  private async checkIssuedSession(uid: number, session: { sessionId: string; refreshToken: string }) {
    if (this.config.sharedWritePhase === "off") return;
    try {
      await sharedSessionVersion(this.config, uid, storedSessionVersion(session.sessionId));
    } catch (error) {
      // A concurrent reset may have revoked sessions before this INSERT.
      // Even if cleanup fails, refresh always checks the stored version.
      try { await this.sessions.revoke(session.refreshToken); } catch { /* no tokens returned */ }
      throw error;
    }
  }

  private async issueForUser(
    user: LegacyUserReadModel,
    sessionId: string,
    context: RequestContext,
    message: "login" | "refresh" | "register",
    source?: DeviceSnSource | null
  ): Promise<AuthTokenResponse> {
    if (!this.sessions.isConfigured()) {
      throw new BadRequestException({
        code: "IDENTITY_DB_NOT_CONFIGURED",
        message: "Identity database is required for token issuance."
      });
    }

    const refreshExpiresAt = this.refreshExpiresAt();
    await this.assertDeviceSource(user, source);
    const session = await this.sessions.issue({
      legacyUserId: user.id,
      username: user.username,
      sessionId,
      expiresAt: refreshExpiresAt,
      ipAddressHash: hashMaybe(context.ip),
      userAgentHash: hashMaybe(context.userAgent),
      ...(source ?? {})
    });
    await this.assertDeviceSource(user, source);
    await this.checkIssuedSession(user.id, session);
    const token = this.jwtIssuer.issue(user, session.sessionId, source);

    return tokenResponse(message, token.accessToken, session.refreshToken, token.expiresAt);
  }

  private async assertDeviceSource(user: LegacyUserReadModel, source?: DeviceSnSource | null): Promise<void> {
    if (!source) return;
    assertDeviceSnAccount(user);
    await this.legacyReader.assertDeviceSnAuthorized(source.deviceSnId, user.id);
  }

  private async requireLegacyUser(id: number): Promise<LegacyUserReadModel> {
    const user = await this.legacyReader.getUserById(id);
    if (!user || (this.config.sharedWritePhase !== "off" && user.status !== 10)) {
      throw new UnauthorizedException({
        code: "LEGACY_USER_NOT_FOUND",
        message: "Legacy user was not found."
      });
    }

    return user;
  }

  private async recordLoginAudit(user: LegacyUserReadModel, sessionId: string, context: RequestContext): Promise<void> {
    if (!this.config.loginAudit.enabled) {
      return;
    }

    try {
      await this.loginAudit.record({
        eventKey: `identity-login:${user.id}:${sessionId}`,
        legacyUserId: user.id,
        username: user.username,
        eventType: "login",
        success: true,
        occurredAt: new Date().toISOString(),
        ipAddress: context.ip ?? null,
        userAgent: context.userAgent ?? null,
        source: "identity-adapter",
        traceId: sessionId,
        metadata: {
          provider: "identity"
        }
      });
    } catch {
      // Login audit remains bypass-only and must not block token issuance.
    }
  }

  private refreshExpiresAt(): Date {
    return new Date(Date.now() + this.config.tokenIssuance.refreshTokenTtlSeconds * 1000);
  }

  private assertEnabled(): void {
    if (!this.config.tokenIssuance.enabled) {
      throw new NotFoundException({
        code: "TOKEN_ISSUANCE_DISABLED",
        message: "Identity token issuance is disabled."
      });
    }
  }
}

function tokenResponse(
  message: "login" | "refresh" | "register",
  accessToken: string,
  refreshToken: string,
  expiresAt: Date
): AuthTokenResponse {
  return {
    success: true,
    message,
    token: {
      token: accessToken,
      accessToken,
      refreshToken,
      expires: expiresAt.toISOString(),
      tokenType: "Bearer"
    }
  };
}

function parseBody<T extends z.ZodTypeAny>(schema: T, payload: unknown): z.infer<T> {
  const parsed = schema.safeParse(payload);
  if (!parsed.success) {
    throw new BadRequestException({
      code: "INVALID_AUTH_PAYLOAD",
      message: "Auth request payload is invalid.",
      details: parsed.error.flatten()
    });
  }

  return parsed.data;
}

function randomId(): string {
  return randomBytes(24).toString("base64url");
}

function hashMaybe(value: string | null | undefined): string | null {
  const normalized = value?.trim();
  if (!normalized) {
    return null;
  }

  return createHash("sha256").update(normalized).digest("hex");
}
